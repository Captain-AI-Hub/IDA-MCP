"""Debugger API - debugger controls (unsafe).

Written against the IDA 9 debugger SDK: breakpoints are ``ida_dbg.bpt_t``
objects (``getn_bpt``/``get_bpt``/``add_bpt``/``enable_bpt``/``del_bpt``),
register names and process memory come from the ``ida_idd`` wrappers, the
call stack from ``ida_dbg.collect_stack_trace`` and the process id from
``DBG_Hooks`` notifications.

Provides tools:
    - dbg_regs  get registers
    - dbg_callstack  get call stack
    - dbg_list_bps  list breakpoints
    - dbg_start  start debugger
    - dbg_exit  exit debugger
    - dbg_continue  continue execution
    - dbg_run_to  run to address
    - dbg_add_bp  add breakpoint
    - dbg_delete_bp  delete breakpoint
    - dbg_enable_bp  enable/disable breakpoint
    - dbg_step_into  step into
    - dbg_step_over  step over
    - dbg_read_mem  read debug memory
    - dbg_write_mem  write debug memory
    - dbg_status  get debugger status
    - dbg_thread_regs  read per-thread registers
"""
from __future__ import annotations

from typing import Annotated, Optional, List, Dict, Any, Union

from .rpc import tool
from .sync import idaread, idawrite
from .utils import parse_address, resolve_address, normalize_list_input, hex_addr
from . import ida_shims

# IDA module imports
try:
    import idaapi  # type: ignore
    import ida_funcs  # type: ignore
    import ida_dbg  # type: ignore
    import ida_ida  # type: ignore
    import ida_idd  # type: ignore
except ImportError:
    idaapi = None
    ida_funcs = None
    ida_dbg = None
    ida_ida = None
    ida_idd = None

_MAX_DEBUG_REGIONS = 64
_MAX_DEBUG_MEMORY_BYTES = 4096
_MAX_DEBUG_TOTAL_BYTES = 1024 * 1024

# Local debugger module per platform (remote names like "gdb"/"windbg" can
# be passed to dbg_start explicitly).
_PLATFORM_DEBUGGERS = {"win32": "win32", "darwin": "macos", "linux": "linux"}


def _default_debugger_name() -> str:
    import sys

    return _PLATFORM_DEBUGGERS.get(sys.platform, "linux")


def _read_dbg_memory(ea: int, size: int) -> Optional[bytes]:
    """Read memory of the debugged process; returns bytes or None.

    ``ida_idd.dbg_read_memory`` is the IDAPython wrapper around the raw
    ``read_dbg_memory(ea, buffer, size)`` SDK call.
    """
    if ida_idd is None:
        return None
    try:
        data = ida_idd.dbg_read_memory(ea, size)
    except Exception:  # noqa: BLE001
        return None
    return bytes(data) if data is not None else None


def _register_names() -> List[str]:
    """Register names of the loaded debugger; empty when none is loaded."""
    if ida_idd is None:
        return []
    try:
        info = ida_idd.dbg_get_registers()
        if info:
            return [str(entry[0]) for entry in info]
    except Exception:  # noqa: BLE001
        pass
    return []


def _format_reg_value(value: Any) -> str:
    """Hex string for integers and vector register bytes, repr otherwise."""
    if isinstance(value, (bytes, bytearray)):
        return " ".join(f"{byte:02X}" for byte in value)
    return repr(value)


def _reg_width_bits(value: int) -> int:
    """Hex digit width for an integer register value (8/16/32/64 bits)."""
    if value > 0xFFFFFFFF:
        return 64
    if value > 0xFFFF:
        return 32
    if value > 0xFF:
        return 16
    return 8


def _entry_point_ea() -> Optional[int]:
    try:
        import ida_entry  # type: ignore

        qty = ida_entry.get_entry_qty()
        if qty:
            ordinal = ida_entry.get_entry_ordinal(0)
            ea = int(ida_entry.get_entry(ordinal))
            if ea and ea != getattr(idaapi, "BADADDR", -1):
                return ea
    except Exception:  # noqa: BLE001
        pass
    try:
        ea = int(ida_ida.inf_get_start_ea())
        if ea and ea != getattr(idaapi, "BADADDR", -1):
            return ea
    except Exception:  # noqa: BLE001
        pass
    return None


def _get_breakpoint(address: int):
    """bpt_t describing the breakpoint at address, or None."""
    try:
        bpt = ida_dbg.bpt_t()
        if ida_dbg.get_bpt(address, bpt):
            return bpt
    except Exception:  # noqa: BLE001
        pass
    return None


def _breakpoint_exists(address: int) -> bool:
    try:
        return bool(ida_dbg.exist_bpt(address))
    except Exception:
        pass
    return False


def _delete_breakpoint(address: int) -> bool:
    try:
        return bool(ida_dbg.del_bpt(address))
    except Exception:
        pass
    return False


# Process/thread id of the debugged process. IDA 9 has no get_pid(); the ids
# only arrive as DBG_Hooks notifications, so dbg_start installs the hook
# below before launching the process.
_process_ids: Dict[str, Optional[int]] = {"pid": None, "tid": None}
_process_hooks: Any = None


def _ensure_process_hooks() -> Any:
    """Install the hook that records process/thread ids (once per worker)."""
    global _process_hooks
    if _process_hooks is not None or ida_dbg is None:
        return _process_hooks
    try:

        class _ProcessHooks(ida_dbg.DBG_Hooks):  # type: ignore[misc]
            def dbg_process_start(self, pid, tid, ea, modinfo_name, modinfo_base, modinfo_size):
                _process_ids.update(pid=int(pid), tid=int(tid))
                return 0

            def dbg_process_attach(self, pid, tid, ea, modinfo_name, modinfo_base, modinfo_size):
                _process_ids.update(pid=int(pid), tid=int(tid))
                return 0

            def dbg_process_exit(self, pid, tid, ea, exit_code):
                _process_ids.update(pid=None, tid=None)
                return 0

        _process_hooks = _ProcessHooks()
        _process_hooks.hook()
    except Exception:  # noqa: BLE001 - ids stay unknown
        _process_hooks = None
    return _process_hooks


def _wait_for_debugger_event(timeout_ms: int = 1000) -> bool:
    """Wait for debugger events and handle them. Returns whether the debugger is suspended."""
    import time
    
    start = time.time()
    timeout_sec = timeout_ms / 1000.0
    
    while (time.time() - start) < timeout_sec:
        try:
            # briefly wait for a suspended event (10ms)
            event = ida_dbg.wait_for_next_event(ida_dbg.WFNE_SUSP, 10)
            if event:
                return True
            
            # check debugger state
            if ida_dbg.is_debugger_on():
                # try reading a register to verify the debugger is actually usable
                try:
                    rip = ida_dbg.get_reg_val("RIP")
                    if rip is not None:
                        return True
                    rip = ida_dbg.get_reg_val("EIP")
                    if rip is not None:
                        return True
                except Exception:
                    pass
            
            time.sleep(0.05)
        except Exception:
            time.sleep(0.05)
    
    return False


# ============================================================================
# Registers
# ============================================================================

@tool
@idaread
def dbg_regs() -> dict:
    """Get all debugger registers (requires active debugger)."""
    try:
        if not ida_dbg.is_debugger_on():
            return {"error": "debugger not active"}
    except Exception:
        return {"error": "cannot determine debugger state"}
    
    regs: List[dict] = []
    
    # register names of the loaded debugger
    names = _register_names()
    
    # if no names available, fall back to common x64 registers
    if not names:
        names = ["RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "RSP", 
                 "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15",
                 "RIP", "RFLAGS", "CS", "SS", "DS", "ES", "FS", "GS"]
    
    for n in names:
        try:
            v = ida_dbg.get_reg_val(n)
            if v is None:
                continue
            if isinstance(v, int):
                width = _reg_width_bits(v) // 4
                regs.append({"name": n, "value": f"0x{v:0{width}X}"})
            else:
                regs.append({"name": n, "value": _format_reg_value(v)})
        except Exception:
            continue
    
    result: dict = {"registers": regs}
    if not regs:
        result["note"] = "no registers retrieved (process may be running)"
    
    return result


# ============================================================================
# Call stack
# ============================================================================

def _arch_frame_regs():
    """(pc_reg, fp_reg, sp_reg, ptr_size) for frame-pointer walking, or None."""
    try:
        procname = str(ida_ida.inf_get_procname()).lower()
        is64 = bool(ida_ida.inf_is_64bit())
    except Exception:  # noqa: BLE001
        return None
    if procname == "metapc":
        return ("RIP", "RBP", "RSP", 8) if is64 else ("EIP", "EBP", "ESP", 4)
    if procname in ("arm", "aarch64") and is64:
        return ("PC", "X29", "SP", 8)
    return None


def _stack_frame(idx: int, ea: int) -> dict:
    """One call stack frame: its address and the function containing it."""
    entry = {"index": idx, "ea": hex_addr(ea)}
    try:
        fstart = ida_shims.func_start(ea)
        if fstart is not None:
            entry["func"] = idaapi.get_func_name(fstart)
    except Exception:  # noqa: BLE001
        pass
    return entry


def _collect_stack_trace(max_frames: int = 64) -> List[dict]:
    """Call stack through ida_dbg.collect_stack_trace(); empty on failure."""
    if ida_idd is None:
        return []
    try:
        trace = ida_idd.call_stack_t()
        if not ida_dbg.collect_stack_trace(ida_dbg.get_current_thread(), trace):
            return []
    except Exception:  # noqa: BLE001
        return []
    frames: List[dict] = []
    for idx, info in enumerate(trace):
        if idx >= max_frames:
            break
        frames.append(_stack_frame(idx, int(info.callea)))
    return frames


def _walk_fp_chain(max_frames: int = 64) -> List[dict]:
    """Rebuild the call stack by following the frame-pointer chain.

    Fallback for debuggers that cannot unwind (collect_stack_trace came
    back empty): on a suspended process we read [fp] = saved fp and
    [fp+ptr] = return address ourselves. Sanity checks (chain must move up
    monotonically and stay near the stack pointer) filter binaries compiled
    with omitted frame pointers.
    """
    regs = _arch_frame_regs()
    if regs is None:
        return []
    pc_reg, fp_reg, sp_reg, ptr = regs
    badaddr = getattr(idaapi, "BADADDR", None)
    try:
        if not ida_dbg.is_debugger_on():
            return []
        pc = int(ida_dbg.get_reg_val(pc_reg))
        fp = int(ida_dbg.get_reg_val(fp_reg))
        sp = int(ida_dbg.get_reg_val(sp_reg))
    except Exception:  # noqa: BLE001
        return []

    def _scalar(ea: int) -> Optional[int]:
        data = _read_dbg_memory(ea, ptr)
        if data is None or len(data) < ptr:
            return None
        return int.from_bytes(data, "little")

    stack_ceiling = sp + 8 * 1024 * 1024
    addresses = [pc]
    try:
        at_func_entry = ida_shims.func_start(pc) == pc
    except Exception:  # noqa: BLE001
        at_func_entry = False
    if at_func_entry:
        # Prologue not executed yet (e.g. breakpoint on the entry
        # instruction): RBP still belongs to the caller's frame and this
        # call's return address sits at [RSP].
        ret0 = _scalar(sp)
        if ret0 is not None and ret0 != 0 and ret0 != badaddr:
            addresses.append(ret0)
    seen: set = set()
    for _ in range(max_frames):
        if fp in seen or fp < sp or fp > stack_ceiling or (fp % ptr) != 0:
            break
        seen.add(fp)
        saved_fp = _scalar(fp)
        ret = _scalar(fp + ptr)
        if saved_fp is None or ret is None or ret == 0 or ret == badaddr:
            break
        addresses.append(ret)
        if saved_fp <= fp:
            break
        fp = saved_fp

    return [_stack_frame(idx, ea) for idx, ea in enumerate(addresses)]


@tool
@idaread
def dbg_callstack() -> dict:
    """Get current call stack (requires active debugger).

    Collected with the SDK's ``collect_stack_trace``; a debugger that cannot
    unwind falls back to walking the frame-pointer chain."""
    try:
        if not ida_dbg.is_debugger_on():
            return {"frames": [], "note": "debugger not active"}
    except Exception:
        return {"error": "cannot determine debugger state"}
    
    frames = _collect_stack_trace()
    note = None
    if not frames:
        frames = _walk_fp_chain()
        if frames:
            note = "debugger could not unwind; rebuilt from frame pointers"
    
    if not frames:
        return {"frames": [], "note": "call stack unavailable or empty"}

    result = {"frames": frames}
    if note:
        result["note"] = note
    return result


# ============================================================================
# Breakpoints
# ============================================================================

@tool
@idaread
def dbg_list_bps() -> dict:
    """List all breakpoints (works without active debugger)."""
    # note: breakpoints can exist while the debugger is not running, so skip is_debugger_on() check
    bps: List[dict] = []
    
    try:
        qty = ida_dbg.get_bpt_qty()
    except Exception:
        qty = 0
    
    for i in range(qty):
        try:
            bpt = ida_dbg.bpt_t()
            if not ida_dbg.getn_bpt(i, bpt):
                continue
        except Exception:
            continue
        ea = int(bpt.ea)
        if ea == idaapi.BADADDR:
            continue  # e.g. a source-level breakpoint without an address
        
        info: dict = {'ea': hex_addr(ea), 'enabled': bool(bpt.enabled())}
        
        # size (0 for software breakpoints)
        size = int(bpt.size)
        if size > 0:
            info['size'] = size
        
        # type (ida_idd.BPT_SOFT / BPT_EXEC / BPT_WRITE / ...)
        info['type'] = int(bpt.type)
        
        bps.append(info)
    
    return {"total": len(bps), "breakpoints": bps}


# ============================================================================
# Debug control
# ============================================================================

@tool
@idawrite
def dbg_start(
    debugger: Annotated[
        Optional[str],
        "Debugger module name; default is the local debugger for this "
        "platform ('linux'/'win32'/'macos'). Pass e.g. 'gdb' for remote debugging.",
    ] = None,
) -> dict:
    """Start the debugger on the current input file. The local debugger is
    loaded automatically; without any existing breakpoints a temporary
    entry-point breakpoint suspends the process at a deterministic point.
    For PIE images the database is rebased to the runtime load address when
    the process starts, so addresses taken before dbg_start are stale
    afterwards: pass symbol names, or re-read addresses."""
    try:
        if ida_dbg.is_debugger_on():
            return {"started": False, "note": "debugger already running"}
    except Exception:
        pass

    # The process id arrives as a dbg_process_start notification, so the
    # hook must be in place before the process is launched.
    _ensure_process_hooks()
    _process_ids.update(pid=None, tid=None)

    name = str(debugger or "").strip() or _default_debugger_name()
    try:
        if not ida_dbg.load_debugger(name, False):
            return {
                "error": f"load_debugger('{name}') failed; pass an installed debugger name",
                "debugger": name,
            }
    except Exception as e:
        return {"error": f"load_debugger('{name}') failed: {e}"}

    try:
        path = idaapi.get_input_file_path()
    except Exception:
        path = None
    if not path:
        return {"error": "cannot determine input file path"}

    # Without a UI there is no "suspend at entry" option: place a one-shot
    # breakpoint on the entry point so the process suspends predictably.
    entry_bpt = False
    try:
        if ida_dbg.get_bpt_qty() == 0:
            entry = _entry_point_ea()
            if entry is not None:
                entry_bpt = bool(ida_dbg.add_bpt(entry))
    except Exception:  # noqa: BLE001 - entry bpt is best effort
        pass

    # start process
    try:
        started = ida_dbg.start_process(path, '', '')  # type: ignore
    except Exception as e:
        return {"error": f"start_process failed: {e}"}

    ok = bool(started)
    pid = None
    suspended = False

    if ok:
        # wait for debugger to suspend
        suspended = _wait_for_debugger_event(2000)

        if not suspended:
            try:
                if ida_dbg.is_debugger_on():
                    suspended = True
            except Exception:
                pass

        pid = _process_ids["pid"]

    result = {"started": ok, "pid": pid, "suspended": suspended, "debugger": name}
    if entry_bpt:
        result["entry_breakpoint"] = True
    return result


@tool
@idawrite
def dbg_exit() -> dict:
    """Exit debugger."""
    try:
        if not ida_dbg.is_debugger_on():
            return {"exited": False, "note": "debugger not active"}
    except Exception:
        return {"error": "cannot determine debugger state"}
    
    try:
        ida_dbg.exit_process()
    except Exception as e:
        return {"error": f"exit_process failed: {e}"}
    
    return {"exited": True}


@tool
@idawrite
def dbg_continue() -> dict:
    """Continue execution."""
    try:
        if not ida_dbg.is_debugger_on():
            return {"continued": False, "note": "debugger not active"}
    except Exception:
        return {"error": "cannot determine debugger state"}
    
    cont_ok = False
    errors: List[str] = []
    
    try:
        cont_ok = bool(ida_dbg.continue_process())
    except Exception as e:
        errors.append(f"continue_process: {e}")
    
    if not cont_ok and errors:
        return {"continued": False, "note": "; ".join(errors)[:200]}
    
    return {"continued": bool(cont_ok)}


@tool
@idawrite
def dbg_run_to(
    addr: Annotated[Union[int, str], "Target address to run to"],
) -> dict:
    """Run debugger to specific address."""
    parsed = resolve_address(addr)
    if not parsed["ok"] or parsed["value"] is None:
        return {"error": "invalid address"}
    
    address = parsed["value"]
    
    try:
        if not ida_dbg.is_debugger_on():
            return {"error": "debugger not active"}
    except Exception:
        return {"error": "cannot determine debugger state"}
    
    if int(address) == idaapi.BADADDR:
        return {"error": "BADADDR"}
    
    requested = False
    used_temp_bpt = False
    notes: List[str] = []
    
    # try request_run_to
    try:
        requested = bool(ida_dbg.request_run_to(address))
        if not requested:
            notes.append('request_run_to returned False')
    except Exception as e:
        notes.append(f'request_run_to error: {e}')
    
    # fallback: set temporary breakpoint (add_bpt defaults to BPT_DEFAULT)
    if not requested:
        try:
            if not _breakpoint_exists(address):
                used_temp_bpt = bool(ida_dbg.add_bpt(address))
        except Exception as e:
            notes.append(f'add_bpt error: {e}')
    
    # continue execution
    continued = False
    suspended = False
    cleaned_temp_bpt = None
    try:
        continued = bool(ida_dbg.continue_process())
    except Exception as e:
        notes.append(f'continue error: {e}')

    if used_temp_bpt:
        if continued:
            suspended = _wait_for_debugger_event(2000)
            if not suspended:
                notes.append('timed out waiting for temporary breakpoint to trigger')
        else:
            notes.append('continue failed after creating temporary breakpoint')
        cleaned_temp_bpt = _delete_breakpoint(address)
        if not cleaned_temp_bpt and _breakpoint_exists(address):
            notes.append('failed to clean temporary breakpoint')
    
    result: dict = {
        'requested': requested,
        'continued': continued,
        'suspended': suspended if used_temp_bpt else None,
        'used_temp_bpt': used_temp_bpt,
        'cleaned_temp_bpt': cleaned_temp_bpt,
    }
    if not (requested or used_temp_bpt):
        result['error'] = 'run_to failed'
    if notes:
        result['note'] = '; '.join(notes)[:300]
    
    return result


# ============================================================================
# Breakpoint operations
# ============================================================================

@tool
@idawrite
def dbg_add_bp(
    addr: Annotated[Union[int, str], "Address(es) for breakpoint - single or comma-separated"],
) -> List[dict]:
    """Add breakpoint(s) at address(es)."""
    queries = normalize_list_input(addr)
    results = []
    
    for query in queries:
        result = _set_breakpoint_single(query)
        results.append(result)
    
    return results


def _set_breakpoint_single(query: str) -> dict:
    """Set a single breakpoint."""
    parsed = resolve_address(query)
    if not parsed["ok"] or parsed["value"] is None:
        return {"error": "invalid address", "query": query}
    
    address = parsed["value"]
    if int(address) == idaapi.BADADDR:
        return {"error": "BADADDR", "query": query}
    
    notes: List[str] = []
    existed = False
    
    try:
        existed = _breakpoint_exists(address)
    except Exception:
        existed = False
    
    added = False
    if not existed:
        try:
            added = bool(ida_dbg.add_bpt(address))
        except Exception as e:
            notes.append(f'add_bpt error: {e}')
    
    ok = existed or added
    result: dict = {
        'ea': hex_addr(address),
        'existed': bool(existed and not added),
        'added': bool(added),
    }
    if not ok:
        result['error'] = 'failed to add breakpoint'
    if notes:
        result['note'] = '; '.join(notes)[:300]
    
    return result


@tool
@idawrite
def dbg_delete_bp(
    addr: Annotated[Union[int, str], "Address(es) - single or comma-separated"],
) -> List[dict]:
    """Delete breakpoint(s) at address(es)."""
    queries = normalize_list_input(addr)
    results = []
    
    for query in queries:
        result = _delete_breakpoint_single(query)
        results.append(result)
    
    return results


def _delete_breakpoint_single(query: str) -> dict:
    """Delete a single breakpoint."""
    parsed = resolve_address(query)
    if not parsed["ok"] or parsed["value"] is None:
        return {"error": "invalid address", "query": query}
    
    address = parsed["value"]
    if int(address) == idaapi.BADADDR:
        return {"error": "BADADDR", "query": query}
    
    notes: List[str] = []
    existed = False
    
    try:
        existed = _breakpoint_exists(address)
    except Exception:
        existed = False
    
    deleted = False
    if existed:
        try:
            deleted = _delete_breakpoint(address)
        except Exception as e:
            notes.append(f'del_bpt error: {e}')
    
    ok = not existed or deleted
    result: dict = {
        'ea': hex_addr(address),
        'existed': bool(existed),
        'deleted': bool(deleted),
    }
    if not ok:
        result['error'] = 'failed to delete breakpoint'
    if notes:
        result['note'] = '; '.join(notes)[:300]
    
    return result


@tool
@idawrite
def dbg_enable_bp(
    items: Annotated[List[Dict[str, Any]], "List of {address, enable: bool}"],
) -> List[dict]:
    """Enable or disable breakpoint(s)."""
    results = []
    
    for item in items:
        addr = item.get("address")
        enable = item.get("enable", True)
        
        if addr is None:
            results.append({"error": "invalid address"})
            continue
        
        parsed = resolve_address(addr)
        if not parsed["ok"] or parsed["value"] is None:
            results.append({"error": "invalid address"})
            continue
        
        address = parsed["value"]
        result = _enable_breakpoint_single(address, enable)
        results.append(result)
    
    return results


def _enable_breakpoint_single(address: int, enable: bool) -> dict:
    """Enable or disable a single breakpoint."""
    if int(address) == idaapi.BADADDR:
        return {"error": "BADADDR"}
    
    notes: List[str] = []
    existed = _breakpoint_exists(address)
    
    changed = False
    
    # if enabling and breakpoint does not exist -> create it
    if enable and not existed:
        try:
            if ida_dbg.add_bpt(address):
                existed = True
                changed = True
        except Exception as e:
            notes.append(f'add_bpt error: {e}')
    
    # toggle enabled state
    if existed:
        try:
            if ida_dbg.enable_bpt(address, enable):
                changed = True
        except Exception as e:
            notes.append(f'enable_bpt error: {e}')
    
    # read final state from the breakpoint itself
    bpt = _get_breakpoint(address) if existed else None
    enabled_now = bool(bpt.enabled()) if bpt is not None else False
    
    result: dict = {
        'ea': hex_addr(address),
        'existed': bool(existed),
        'enabled': bool(enabled_now),
        'changed': bool(changed),
    }
    if not existed:
        result['error'] = 'breakpoint not found'
    if notes:
        result['note'] = '; '.join(notes)[:300]
    
    return result


# ============================================================================
# Single stepping
# ============================================================================

@tool
@idawrite
def dbg_step_into() -> dict:
    """Step into instruction."""
    try:
        if not ida_dbg.is_debugger_on():
            return {"stepped": False, "note": "debugger not active"}
    except Exception:
        return {"error": "cannot determine debugger state"}
    
    step_ok = False
    errors: List[str] = []
    
    try:
        step_ok = bool(ida_dbg.step_into())
    except Exception as e:
        errors.append(f"step_into: {e}")
    
    if not step_ok and errors:
        return {"stepped": False, "note": "; ".join(errors)[:200]}
    
    return {"stepped": bool(step_ok)}


@tool
@idawrite
def dbg_step_over() -> dict:
    """Step over instruction."""
    try:
        if not ida_dbg.is_debugger_on():
            return {"stepped": False, "note": "debugger not active"}
    except Exception:
        return {"error": "cannot determine debugger state"}
    
    step_ok = False
    errors: List[str] = []
    
    try:
        step_ok = bool(ida_dbg.step_over())
    except Exception as e:
        errors.append(f"step_over: {e}")
    
    if not step_ok and errors:
        return {"stepped": False, "note": "; ".join(errors)[:200]}
    
    return {"stepped": bool(step_ok)}


# ============================================================================
# Debug memory operations
# ============================================================================

@tool
@idaread
def dbg_read_mem(
    regions: Annotated[List[Dict[str, Any]], "List of {address, size}"],
) -> List[dict]:
    """Read memory from debugged process."""
    try:
        if not ida_dbg.is_debugger_on():
            return [{"error": "debugger not active"}]
    except Exception:
        return [{"error": "cannot determine debugger state"}]
    
    if not isinstance(regions, list):
        return [{"error": "regions must be a list"}]
    if len(regions) > _MAX_DEBUG_REGIONS:
        return [{"error": f"too many regions (max {_MAX_DEBUG_REGIONS})"}]

    results = []
    total_requested = 0
    
    for region in regions:
        if not isinstance(region, dict):
            results.append({"error": "region must be an object", "region": region})
            continue
        addr = region.get("address")
        size = region.get("size", 16)
        
        if addr is None:
            results.append({"error": "invalid address", "region": region})
            continue
        
        parsed = resolve_address(addr)
        if not parsed["ok"] or parsed["value"] is None:
            results.append({"error": "invalid address", "region": region})
            continue
        
        address = parsed["value"]
        if not isinstance(size, int):
            results.append({"error": "size must be an integer", "address": hex_addr(address)})
            continue
        if size <= 0:
            results.append({"error": "size must be > 0", "address": hex_addr(address)})
            continue
        if size > _MAX_DEBUG_MEMORY_BYTES:
            results.append({"error": f"size too large (max {_MAX_DEBUG_MEMORY_BYTES})", "address": hex_addr(address)})
            continue
        total_requested += size
        if total_requested > _MAX_DEBUG_TOTAL_BYTES:
            results.append({"error": f"total read too large (max {_MAX_DEBUG_TOTAL_BYTES})", "address": hex_addr(address)})
            continue
        
        try:
            data = _read_dbg_memory(address, size)
            if data is None:
                results.append({"error": "failed to read", "address": hex_addr(address)})
                continue
            
            byte_list = list(data)
            hex_str = ' '.join(f'{b:02X}' for b in byte_list)
            
            results.append({
                "address": hex_addr(address),
                "size": len(byte_list),
                "hex": hex_str,
            })
        except Exception as e:
            results.append({"error": str(e), "address": hex_addr(address)})
    
    return results


@tool
@idawrite
def dbg_write_mem(
    regions: Annotated[List[Dict[str, Any]], "List of {address, bytes: [int,...]}"],
) -> List[dict]:
    """Write memory to debugged process."""
    try:
        if not ida_dbg.is_debugger_on():
            return [{"error": "debugger not active"}]
    except Exception:
        return [{"error": "cannot determine debugger state"}]
    
    if not isinstance(regions, list):
        return [{"error": "regions must be a list"}]
    if len(regions) > _MAX_DEBUG_REGIONS:
        return [{"error": f"too many regions (max {_MAX_DEBUG_REGIONS})"}]

    results = []
    total_requested = 0
    
    for region in regions:
        if not isinstance(region, dict):
            results.append({"error": "region must be an object", "region": region})
            continue
        addr = region.get("address")
        data = region.get("bytes", [])
        
        if addr is None:
            results.append({"error": "invalid address", "region": region})
            continue
        
        parsed = resolve_address(addr)
        if not parsed["ok"] or parsed["value"] is None:
            results.append({"error": "invalid address", "region": region})
            continue
        
        address = parsed["value"]
        if not isinstance(data, list):
            results.append({"error": "bytes must be a list", "address": hex_addr(address)})
            continue
        if len(data) > _MAX_DEBUG_MEMORY_BYTES:
            results.append({"error": f"bytes too long (max {_MAX_DEBUG_MEMORY_BYTES})", "address": hex_addr(address)})
            continue
        total_requested += len(data)
        if total_requested > _MAX_DEBUG_TOTAL_BYTES:
            results.append({"error": f"total write too large (max {_MAX_DEBUG_TOTAL_BYTES})", "address": hex_addr(address)})
            continue
        
        try:
            byte_data = bytes(data)
            # IDAPython's wrapper returns the number of bytes written (-1 or
            # None when the write failed).
            written = ida_dbg.write_dbg_memory(address, byte_data)
            if written is None or (isinstance(written, int) and written < 0):
                results.append({"error": "failed to write", "address": hex_addr(address)})
                continue

            results.append({
                "address": hex_addr(address),
                "size": len(byte_data),
                "written": written,
            })
        except Exception as e:
            results.append({"error": str(e), "address": hex_addr(address)})

    return results


# ============================================================================
# Status and per-thread registers
# ============================================================================


@tool
@idaread
def dbg_status() -> dict:
    """Get debugger status: state, pid, threads, current instruction pointer."""
    try:
        if not ida_dbg.is_debugger_on():
            return {"debugger_on": False, "note": "debugger not active"}
    except Exception:
        return {"error": "cannot determine debugger state"}

    result: Dict[str, Any] = {"debugger_on": True}

    try:
        state_code = ida_dbg.get_process_state()
        state_names = {
            getattr(ida_dbg, "DSTATE_SUSP", -1): "suspended",
            getattr(ida_dbg, "DSTATE_RUN", -2): "running",
            getattr(ida_dbg, "DSTATE_NOTASK", -3): "no_process",
        }
        result["state"] = state_names.get(state_code, f"unknown({state_code})")
    except Exception as e:
        result["state"] = None
        result.setdefault("notes", []).append(f"get_process_state: {e}")

    # the id was recorded by the dbg_process_start hook installed in dbg_start
    pid = _process_ids["pid"]
    result["pid"] = int(pid) if pid is not None else None

    try:
        threads = []
        for i in range(ida_dbg.get_thread_qty()):
            threads.append(int(ida_dbg.getn_thread(i)))
        result["threads"] = threads
        result["current_thread"] = int(ida_dbg.get_current_thread())
    except Exception as e:
        result["threads"] = []
        result.setdefault("notes", []).append(f"thread list: {e}")

    try:
        ip = ida_dbg.get_ip_val()
        result["ip"] = hex_addr(int(ip)) if ip is not None else None
    except Exception:
        result["ip"] = None

    try:
        sp = ida_dbg.get_sp_val()
        result["sp"] = hex_addr(int(sp)) if sp is not None else None
    except Exception:
        result["sp"] = None

    return result


@tool
@idawrite
def dbg_thread_regs(
    thread_ids: Annotated[Optional[Union[int, str, List[int]]], "Thread ID(s) in decimal (comma-separated ok); omit for all threads"] = None,
    names: Annotated[Optional[str], "Comma-separated register names to read; omit for all registers"] = None,
) -> dict:
    """Read registers of one or more debug threads (temporarily selects each thread, then restores)."""
    try:
        if not ida_dbg.is_debugger_on():
            return {"threads": [], "note": "debugger not active"}
    except Exception:
        return {"error": "cannot determine debugger state"}

    susp = getattr(ida_dbg, "DSTATE_SUSP", None)
    try:
        if susp is not None and ida_dbg.get_process_state() != susp:
            return {"threads": [], "note": "process is not suspended"}
    except Exception:
        pass

    # resolve target threads
    tids: List[int] = []
    if thread_ids is None:
        try:
            for i in range(ida_dbg.get_thread_qty()):
                tids.append(int(ida_dbg.getn_thread(i)))
        except Exception as e:
            return {"error": f"cannot enumerate threads: {e}"}
    else:
        for raw in normalize_list_input(thread_ids):
            try:
                tids.append(int(str(raw), 0))
            except ValueError:
                return {"error": f"invalid thread id: {raw}"}

    # register name filter
    wanted: Optional[List[str]] = None
    if names:
        wanted = [n.strip() for n in str(names).split(",") if n.strip()]

    def _read_current_thread_regs() -> List[dict]:
        reg_names = wanted
        if reg_names is None:
            reg_names = _register_names()
        if not reg_names:
            reg_names = ["RAX", "RBX", "RCX", "RDX", "RSI", "RDI", "RBP", "RSP",
                         "R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15",
                         "RIP", "RFLAGS"]

        regs: List[dict] = []
        for reg_name in reg_names:
            try:
                v = ida_dbg.get_reg_val(reg_name)
            except Exception:
                continue
            if v is None:
                continue
            if isinstance(v, int):
                width = 16 if v > 0xFFFFFFFF else 8
                regs.append({"name": reg_name, "value": f"0x{v:0{width}X}"})
            else:
                regs.append({"name": reg_name, "value": repr(v)})
        return regs

    try:
        current = int(ida_dbg.get_current_thread())
    except Exception:
        current = None

    threads: List[dict] = []
    try:
        for tid in tids:
            try:
                if current is not None and tid != current:
                    if not ida_dbg.select_thread(tid):
                        threads.append({"tid": tid, "error": "select_thread failed"})
                        continue
                threads.append({"tid": tid, "registers": _read_current_thread_regs()})
            except Exception as e:
                threads.append({"tid": tid, "error": str(e)})
    finally:
        if current is not None:
            try:
                ida_dbg.select_thread(current)
            except Exception:
                pass

    return {"threads": threads}
