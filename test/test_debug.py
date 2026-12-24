"""Tests for debugger-related tools.

The dbg_* tools run inside a headless idalib worker on a locally built ELF
sample with an explicit call chain (main → level1 → level2 → level3, compiled
with frame pointers). dbg_start loads the platform's local debugger itself.

Debugging requires an ELF target on Linux (the PE sample used by the other
test files cannot be debugged by the local linux debugger); the fixture
compiles one with cc and skips when no compiler is available.

Run with:
    pytest -m debug         # Run only debug module tests
    pytest test_debug.py    # Run all tests in this file
"""
import platform
import shutil
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any, Dict, Optional

import pytest
import time

from ida_mcp import api_debug, bridge_client, lifecycle

pytestmark = pytest.mark.debug

_SAMPLE_SOURCE = textwrap.dedent(
    """
    static volatile int sink;
    static void level3(void) { sink += 3; }
    static void level2(void) { level3(); sink += 2; }
    static void level1(void) { level2(); sink += 1; }
    int main(void) { level1(); return 0; }
    """
)


@pytest.fixture(scope="session")
def debug_sample(tmp_path_factory) -> Path:
    """Build a tiny frame-pointer ELF with a known call chain."""
    workdir = tmp_path_factory.mktemp("ida-mcp-debug")
    source = workdir / "chain.c"
    binary = workdir / "chain"
    source.write_text(_SAMPLE_SOURCE, encoding="utf-8")
    cc = shutil.which("cc") or shutil.which("gcc")
    if not cc:
        pytest.skip("no C compiler available to build the ELF debug sample")
    completed = subprocess.run(
        [cc, "-O0", "-g", "-fno-omit-frame-pointer", "-o", str(binary), str(source)],
        capture_output=True,
        timeout=60,
    )
    if completed.returncode != 0 or not binary.is_file():
        pytest.skip(f"failed to compile debug sample: {completed.stderr!r}")
    return binary


@pytest.fixture(scope="session")
def debug_ida_instance(debug_sample, request) -> Dict[str, Any]:
    """Open the ELF sample in its own headless worker."""
    result = lifecycle.open_database(
        str(debug_sample),
        wait_for_analysis=True,
        timeout=request.config.getoption("--ida-open-timeout"),
    )
    if "error" in result:
        pytest.skip(f"headless open of debug sample failed: {result['error']}")
    entry = result["instance"]
    yield entry
    try:
        lifecycle.close_database(entry, terminate=True, save=False)
    except Exception:  # noqa: BLE001 - teardown is best effort
        pass


@pytest.fixture
def debug_tool_caller(debug_ida_instance):
    """Call backend tools directly on the debug-sample worker."""

    def caller(tool_name: str, params: Optional[dict] = None, **kwargs) -> Any:
        call_params = {**(params or {}), **kwargs}
        timeout = call_params.pop("timeout", None)
        call_params.pop("instance_id", None)
        try:
            return bridge_client.call_tool(
                debug_ida_instance, tool_name, call_params, timeout=timeout
            )
        except Exception as exc:  # noqa: BLE001 - tests expect error dicts
            described = bridge_client.describe_error(exc)
            if "error" in described:
                return described
            raise

    return caller


class DebugState:
    """Debugger state tracking."""
    breakpoint_address: Optional[int] = None
    breakpoint_name: Optional[str] = None
    debugger_started: bool = False


class _FakeBpt:
    """ida_dbg.bpt_t stand-in, filled in by the fake get_bpt()/getn_bpt()."""

    def __init__(self):
        self.ea = -1
        self.size = 0
        self.type = 0
        self._enabled = False

    def enabled(self):
        return self._enabled

    def _fill(self, ea, props):
        self.ea = ea
        self.size = props["size"]
        self.type = props["type"]
        self._enabled = props["enabled"]


class _FakeDbg:
    """ida_dbg stand-in for a suspended process with the IDA 9 bpt_t API.

    Breakpoints are kept as ``{ea: {"enabled": bool, "size": int, "type": int}}``.
    """

    bpt_t = _FakeBpt

    def __init__(self, bpts=None):
        self.bpts = dict(bpts or {})

    def is_debugger_on(self):
        return True

    # breakpoints
    def get_bpt_qty(self):
        return len(self.bpts)

    def getn_bpt(self, n, bpt):
        if not 0 <= n < len(self.bpts):
            return False
        ea = sorted(self.bpts)[n]
        bpt._fill(ea, self.bpts[ea])
        return True

    def get_bpt(self, ea, bpt):
        if ea not in self.bpts:
            return False
        bpt._fill(ea, self.bpts[ea])
        return True

    def exist_bpt(self, ea):
        return ea in self.bpts

    def add_bpt(self, ea, *_args):
        if ea in self.bpts:
            return False
        self.bpts[ea] = {"enabled": True, "size": 0, "type": 4}
        return True

    def del_bpt(self, ea):
        return self.bpts.pop(ea, None) is not None

    def enable_bpt(self, ea, enable):
        if ea not in self.bpts:
            return False
        self.bpts[ea]["enabled"] = bool(enable)
        return True


class _FakeFrame:
    """ida_idd.call_stack_info_t stand-in."""

    def __init__(self, callea):
        self.callea = callea


class TestDebug0_Breakpoints:
    """Phase 0: Breakpoint management."""

    def test_00_list_breakpoints(self, debug_tool_caller):
        """A fresh database lists no breakpoints."""
        result = debug_tool_caller("dbg_list_bps")
        assert isinstance(result, dict)
        assert result.get("total") == 0, result
        assert result.get("breakpoints") == [], result

    def test_01_set_breakpoint(self, debug_tool_caller):
        """Set breakpoint on level3 (symbolic address resolution)."""
        DebugState.breakpoint_name = "level3"
        result = debug_tool_caller("dbg_add_bp", {"addr": "level3"})
        assert isinstance(result, list), result
        item = result[0] if result else {}
        assert not item.get("error"), item
        assert item.get("added") is True, item
        assert item.get("existed") is False, item
        DebugState.breakpoint_address = item.get("ea")

    def test_02_list_breakpoints_after_set(self, debug_tool_caller):
        """The breakpoint set above is listed as enabled."""
        assert DebugState.breakpoint_address, "test_01 did not record a breakpoint"
        result = debug_tool_caller("dbg_list_bps")
        assert isinstance(result, dict), result
        assert result.get("total") == 1, result
        listed = result.get("breakpoints")[0]
        assert listed.get("ea") == DebugState.breakpoint_address, listed
        assert listed.get("enabled") is True, listed
        assert isinstance(listed.get("type"), int), listed

    def test_03_enable_breakpoint(self, debug_tool_caller):
        """Disable, verify, and re-enable the breakpoint."""
        if not DebugState.breakpoint_address:
            pytest.skip("No breakpoint")

        def enable(flag: bool):
            result = debug_tool_caller("dbg_enable_bp", {
                "items": [{"address": DebugState.breakpoint_address, "enable": flag}]
            })
            assert isinstance(result, list)
            return result[0]

        disabled = enable(False)
        assert disabled.get("existed") is True, disabled
        assert disabled.get("enabled") is False, disabled
        listing = debug_tool_caller("dbg_list_bps")["breakpoints"][0]
        assert listing.get("enabled") is False, listing

        # leave it enabled so dbg_start suspends on it
        enabled = enable(True)
        assert enabled.get("enabled") is True, enabled
        listing = debug_tool_caller("dbg_list_bps")["breakpoints"][0]
        assert listing.get("enabled") is True, listing


class TestDebug1_Start:
    """Phase 1: Start debugger."""

    def test_10_start_debugger(self, debug_tool_caller):
        """Start debugger; suspends at the level3 breakpoint."""
        result = debug_tool_caller("dbg_start")
        assert isinstance(result, dict), result
        assert result.get("started") is True, result
        assert result.get("suspended") is True, result
        # the process id is captured from the dbg_process_start notification
        assert isinstance(result.get("pid"), int) and result["pid"] > 0, result
        DebugState.debugger_started = True
        print(f"Start: {result}")

    def test_11_verify_state(self, debug_tool_caller):
        """Verify debugger state."""
        result = debug_tool_caller("dbg_regs")
        assert isinstance(result, dict)
        names = {str(item.get("name", "")).upper() for item in result.get("registers") or []}
        assert names & {"RIP", "EIP", "PC"}, names
        # names come from the loaded debugger, not the 24-entry hardcoded
        # x64 fallback the tool used before IDAPython exposed the register set
        assert len(result.get("registers") or []) > 24, names
        if sys.platform == "linux" and platform.machine() == "x86_64":
            assert {"RIP", "RSP", "R8", "XMM0"} <= names, names
        status = debug_tool_caller("dbg_status")
        assert isinstance(status.get("pid"), int) and status["pid"] > 0, status
        print(f"Registers: {result}")


class TestDebug2_Inspection:
    """Phase 2: State inspection."""

    def test_20_get_registers(self, debug_tool_caller):
        """Get registers."""
        if not DebugState.debugger_started:
            pytest.skip("Debugger not started")

        result = debug_tool_caller("dbg_regs")
        assert isinstance(result, dict)
        print(f"Registers: {result}")

    def test_21_get_call_stack(self, debug_tool_caller):
        """The known call chain is reported innermost first."""
        if not DebugState.debugger_started:
            pytest.skip("Debugger not started")

        result = debug_tool_caller("dbg_callstack")
        assert isinstance(result, dict), result
        frames = result.get("frames")
        assert frames, "call stack should contain at least the current frame"
        assert [f.get("index") for f in frames] == list(range(len(frames))), frames
        funcs = [str(f.get("func")) for f in frames]
        # innermost first: level3 <- level2 <- level1 <- main
        assert "level3" in funcs[0], funcs
        assert any(f.startswith("level2") for f in funcs), funcs
        assert any(f.startswith("level1") for f in funcs), funcs
        assert any(f.startswith("main") for f in funcs), funcs
        if sys.platform == "linux" and platform.machine() == "x86_64":
            # the local linux debugger unwinds itself; the frame-pointer
            # fallback (which adds a note) must not have been needed
            assert result.get("note") is None, result
        print(f"Call stack: {frames}")

    def test_22_read_mem(self, debug_tool_caller):
        """Read memory at the current instruction pointer."""
        if not DebugState.debugger_started:
            pytest.skip("Debugger not started")
        regs = debug_tool_caller("dbg_regs")
        rip = None
        if isinstance(regs, dict):
            for item in regs.get("registers") or []:
                if str(item.get("name", "")).upper() in ("RIP", "EIP", "PC"):
                    rip = item.get("value")
                    break
        if rip is None:
            pytest.skip("no instruction pointer in regs")
        result = debug_tool_caller("dbg_read_mem", {"regions": [{"address": rip, "size": 16}]})
        assert isinstance(result, list)
        assert not result[0].get("error"), result[0]
        assert result[0]["size"] == 16


class TestDebug3_Stepping:
    """Phase 3: Stepping."""

    def test_30_step_into(self, debug_tool_caller):
        """Step into."""
        if not DebugState.debugger_started:
            pytest.skip("Debugger not started")

        result = debug_tool_caller("dbg_step_into")
        assert isinstance(result, dict)
        print(f"Step into: {result}")
        time.sleep(0.1)

    def test_31_step_over(self, debug_tool_caller):
        """Step over."""
        if not DebugState.debugger_started:
            pytest.skip("Debugger not started")

        result = debug_tool_caller("dbg_step_over")
        assert isinstance(result, dict)
        print(f"Step over: {result}")
        time.sleep(0.1)


class TestDebug9_Cleanup:
    """Phase 9: Cleanup."""

    def test_90_delete_breakpoint(self, debug_tool_caller):
        """Delete the breakpoint; it disappears from the list."""
        if not DebugState.breakpoint_name:
            pytest.skip("No breakpoint")

        # The sample is PIE: starting the process rebased the database, so
        # the address recorded before dbg_start is stale. Resolve by name.
        result = debug_tool_caller("dbg_delete_bp", {
            "addr": DebugState.breakpoint_name
        })
        assert isinstance(result, list)
        assert result[0].get("existed") is True, result[0]
        assert result[0].get("deleted") is True, result[0]
        listing = debug_tool_caller("dbg_list_bps")
        assert listing.get("total") == 0, listing
        print(f"Delete: {result}")

    def test_99_exit_debugger(self, debug_tool_caller):
        """Exit debugger."""
        if not DebugState.debugger_started:
            pytest.skip("Debugger not started")

        result = debug_tool_caller("dbg_exit")
        assert isinstance(result, dict)
        print(f"Exit: {result}")

        DebugState.debugger_started = False
        DebugState.breakpoint_address = None


class TestDebugHelpers:
    def test_walk_fp_chain_reconstructs_frames(self, monkeypatch):
        """On IDA 9 the stack is rebuilt from RBP: [fp]=saved fp, [fp+8]=ret."""
        ptr = 8
        memory = {
            # Frame pointers ascend toward callers (stack grows down).
            # [sp]: return into the direct caller, used when stopped at a
            # function's entry instruction (prologue not executed yet).
            0x7000: (0x400f00).to_bytes(ptr, "little"),
            0x7ff0: (0x8f00).to_bytes(ptr, "little"),   # saved fp
            0x7ff8: (0x401010).to_bytes(ptr, "little"),  # return -> frame 1
            0x8f00: (0x9f00).to_bytes(ptr, "little"),
            0x8f08: (0x402020).to_bytes(ptr, "little"),  # return -> frame 2
            # [0x9f00] unreadable -> chain ends after frame 2
        }

        class FakeDbg:
            @staticmethod
            def is_debugger_on():
                return True

            @staticmethod
            def get_reg_val(name):
                return {"RIP": 0x400000, "RBP": 0x7ff0, "RSP": 0x7000}[name]

        monkeypatch.setattr(api_debug, "ida_dbg", FakeDbg())
        monkeypatch.setattr(
            api_debug, "_arch_frame_regs", lambda: ("RIP", "RBP", "RSP", ptr)
        )
        monkeypatch.setattr(
            api_debug, "_read_dbg_memory", lambda ea, size: memory.get(ea)
        )
        monkeypatch.setattr(api_debug, "idaapi", type("F", (), {"BADADDR": -1, "get_func_name": staticmethod(lambda ea: f"sub_{ea:x}")})())
        monkeypatch.setattr(api_debug.ida_shims, "func_start", lambda ea: ea)

        frames = api_debug._walk_fp_chain()
        assert [f["ea"].lower() for f in frames] == [
            "0x400000",  # pc at the entry instruction
            "0x400f00",  # [sp]: direct caller (prologue not executed)
            "0x401010",  # fp chain frame 1
            "0x402020",  # fp chain frame 2
        ]
        assert frames[0]["func"] == "sub_400000"

    def test_walk_fp_chain_rejects_non_monotonic_chain(self, monkeypatch):
        """A garbage (non-ascending) fp chain must stop instead of looping."""
        ptr = 8
        memory = {
            0x7ff0: (0x7ff0).to_bytes(ptr, "little"),  # fp points to itself
            0x7ff8: (0x401010).to_bytes(ptr, "little"),
        }

        class FakeDbg:
            @staticmethod
            def is_debugger_on():
                return True

            @staticmethod
            def get_reg_val(name):
                return {"RIP": 0x400000, "RBP": 0x7ff0, "RSP": 0x7000}[name]

        monkeypatch.setattr(api_debug, "ida_dbg", FakeDbg())
        monkeypatch.setattr(
            api_debug, "_arch_frame_regs", lambda: ("RIP", "RBP", "RSP", ptr)
        )
        monkeypatch.setattr(
            api_debug, "_read_dbg_memory", lambda ea, size: memory.get(ea)
        )
        monkeypatch.setattr(api_debug, "idaapi", type("F", (), {"BADADDR": -1})())

        frames = api_debug._walk_fp_chain()
        assert [f["ea"] for f in frames] == ["0x400000", "0x401010"]

    def test_dbg_start_loads_debugger_and_entry_bpt(self, monkeypatch):
        calls = {"load": [], "bpt": [], "start": 0}

        class FakeDbg:
            @staticmethod
            def is_debugger_on():
                return False

            @staticmethod
            def load_debugger(name, remote):
                calls["load"].append((name, remote))
                return True

            @staticmethod
            def get_bpt_qty():
                return 0

            @staticmethod
            def add_bpt(ea, *args):
                calls["bpt"].append(ea)
                return True

            @staticmethod
            def start_process(path, args, sdir):
                calls["start"] += 1
                return 1

            @staticmethod
            def get_process_state():
                return None

        monkeypatch.setattr(api_debug, "ida_dbg", FakeDbg())
        monkeypatch.setattr(api_debug, "idaapi", type("F", (), {
            "BADADDR": -1, "get_input_file_path": staticmethod(lambda: "/tmp/t"),
        })())
        monkeypatch.setattr(api_debug, "_entry_point_ea", lambda: 0x4017a0)
        monkeypatch.setattr(api_debug, "_wait_for_debugger_event", lambda *_a, **_k: True)
        monkeypatch.setattr(api_debug, "_default_debugger_name", lambda: "linux")

        result = api_debug.dbg_start.__wrapped__()

        assert result["started"] is True
        assert result["debugger"] == "linux"
        assert result["entry_breakpoint"] is True
        assert calls["load"] == [("linux", False)]
        assert calls["bpt"] == [0x4017a0]
        assert calls["start"] == 1

    def test_dbg_run_to_cleans_temporary_breakpoint(self, monkeypatch):
        calls = {"added": 0, "deleted": 0, "continued": 0}

        class FakeDbg:
            BPT_DEFAULT = 0

            @staticmethod
            def is_debugger_on():
                return True

            @staticmethod
            def add_bpt(_addr, *_args):
                calls["added"] += 1
                return True

            @staticmethod
            def continue_process():
                calls["continued"] += 1
                return True

            @staticmethod
            def del_bpt(_addr):
                calls["deleted"] += 1
                return True

        monkeypatch.setattr(api_debug, "ida_dbg", FakeDbg())
        monkeypatch.setattr(api_debug, "idaapi", type("FakeIdaApi", (), {"BADADDR": -1})())
        monkeypatch.setattr(api_debug, "_wait_for_debugger_event", lambda _timeout=1000: True)
        monkeypatch.setattr(api_debug, "_breakpoint_exists", lambda _addr: False)

        result = api_debug.dbg_run_to.__wrapped__("0x401000")

        assert result["used_temp_bpt"] is True
        assert result["cleaned_temp_bpt"] is True
        assert calls == {"added": 1, "deleted": 1, "continued": 1}

    def test_dbg_read_mem_reports_integer_size(self, monkeypatch):
        class FakeIdd:
            @staticmethod
            def dbg_read_memory(_addr, size):
                return b"\x90\x91"[:size]

        monkeypatch.setattr(api_debug, "ida_dbg", _FakeDbg())
        monkeypatch.setattr(api_debug, "ida_idd", FakeIdd())

        result = api_debug.dbg_read_mem.__wrapped__([{"address": "0x401000", "size": 2}])

        assert result[0]["size"] == 2
        assert isinstance(result[0]["size"], int)
        assert result[0]["hex"] == "90 91"

    def test_dbg_write_mem_reports_integer_size(self, monkeypatch):
        class FakeDbg(_FakeDbg):
            def write_dbg_memory(self, _addr, data):
                return len(data)

        monkeypatch.setattr(api_debug, "ida_dbg", FakeDbg())

        result = api_debug.dbg_write_mem.__wrapped__([{"address": "0x401000", "bytes": [0x90, 0x91]}])

        assert result[0]["size"] == 2
        assert isinstance(result[0]["size"], int)
        assert result[0]["written"] == 2

    def test_dbg_write_mem_reports_failed_write(self, monkeypatch):
        """IDAPython's write_dbg_memory returns -1 when the write fails."""
        class FakeDbg(_FakeDbg):
            def write_dbg_memory(self, _addr, _data):
                return -1

        monkeypatch.setattr(api_debug, "ida_dbg", FakeDbg())

        result = api_debug.dbg_write_mem.__wrapped__([{"address": "0x401000", "bytes": [0x90]}])

        assert result == [{"error": "failed to write", "address": "0x401000"}]


class TestBreakpointApi:
    """Breakpoint tools over the IDA 9 bpt_t API (getn_bpt/get_bpt/exist_bpt)."""

    @staticmethod
    def _install(monkeypatch, bpts=None):
        fake = _FakeDbg(bpts=bpts)
        monkeypatch.setattr(api_debug, "ida_dbg", fake)
        monkeypatch.setattr(api_debug, "idaapi", type("FakeIdaApi", (), {"BADADDR": -1})())
        return fake

    def test_dbg_list_bps_reports_breakpoints(self, monkeypatch):
        """Regression: listing went through ida_dbg.get_bpt_ea(), removed in
        IDA 9, so every database listed zero breakpoints."""
        self._install(monkeypatch, bpts={
            0x401000: {"enabled": True, "size": 0, "type": 4},
            0x402000: {"enabled": False, "size": 4, "type": 1},
        })

        result = api_debug.dbg_list_bps.__wrapped__()

        assert result["total"] == 2
        assert result["breakpoints"] == [
            {"ea": "0x401000", "enabled": True, "type": 4},
            {"ea": "0x402000", "enabled": False, "size": 4, "type": 1},
        ]

    def test_dbg_list_bps_when_empty(self, monkeypatch):
        self._install(monkeypatch)

        assert api_debug.dbg_list_bps.__wrapped__() == {"total": 0, "breakpoints": []}

    def test_dbg_delete_bp_removes_existing_breakpoint(self, monkeypatch):
        """Regression: existence was probed with the removed get_bpt_flags(),
        so del_bpt() was never reached and nothing was deleted."""
        fake = self._install(monkeypatch, bpts={0x401000: {"enabled": True, "size": 0, "type": 4}})

        result = api_debug.dbg_delete_bp.__wrapped__("0x401000")

        assert result == [{"ea": "0x401000", "existed": True, "deleted": True}]
        assert fake.bpts == {}

    def test_dbg_delete_bp_reports_missing_breakpoint(self, monkeypatch):
        self._install(monkeypatch)

        result = api_debug.dbg_delete_bp.__wrapped__("0x409000")

        assert result == [{"ea": "0x409000", "existed": False, "deleted": False}]

    def test_dbg_add_bp_keeps_existing_breakpoint(self, monkeypatch):
        self._install(monkeypatch, bpts={0x401000: {"enabled": True, "size": 0, "type": 4}})

        result = api_debug.dbg_add_bp.__wrapped__("0x401000")

        assert result == [{"ea": "0x401000", "existed": True, "added": False}]

    def test_dbg_add_bp_creates_new_breakpoint(self, monkeypatch):
        fake = self._install(monkeypatch)

        result = api_debug.dbg_add_bp.__wrapped__("0x401000")

        assert result == [{"ea": "0x401000", "existed": False, "added": True}]
        assert fake.bpts[0x401000]["enabled"] is True

    def test_dbg_enable_bp_disables_existing_breakpoint(self, monkeypatch):
        """Regression: disabling never worked because the breakpoint was
        never found."""
        fake = self._install(monkeypatch, bpts={0x401000: {"enabled": True, "size": 0, "type": 4}})

        result = api_debug.dbg_enable_bp.__wrapped__([
            {"address": "0x401000", "enable": False}
        ])

        assert result == [
            {"ea": "0x401000", "existed": True, "enabled": False, "changed": True}
        ]
        assert fake.bpts[0x401000]["enabled"] is False

    def test_dbg_enable_bp_creates_missing_breakpoint_when_enabling(self, monkeypatch):
        fake = self._install(monkeypatch)

        result = api_debug.dbg_enable_bp.__wrapped__([
            {"address": "0x409000", "enable": True}
        ])

        assert result == [
            {"ea": "0x409000", "existed": True, "enabled": True, "changed": True}
        ]
        assert 0x409000 in fake.bpts

    def test_dbg_enable_bp_cannot_disable_missing_breakpoint(self, monkeypatch):
        self._install(monkeypatch)

        result = api_debug.dbg_enable_bp.__wrapped__([
            {"address": "0x409000", "enable": False}
        ])

        assert result[0]["existed"] is False
        assert result[0]["enabled"] is False
        assert result[0]["error"] == "breakpoint not found"


class TestDebuggerIntrospection:
    """Registers, call stack and process id through the IDA 9 API."""

    def test_dbg_regs_uses_debugger_register_set(self, monkeypatch):
        """Register names come from ida_idd.dbg_get_registers()."""
        class FakeIdd:
            @staticmethod
            def dbg_get_registers():
                return [("RAX", 0, 4, 5, None, 0), ("XMM0", 0, 4, 16, None, 0)]

        class FakeDbg(_FakeDbg):
            def get_reg_val(self, name):
                return {"RAX": 0x41, "XMM0": bytes(range(16))}[name]

        monkeypatch.setattr(api_debug, "ida_dbg", FakeDbg())
        monkeypatch.setattr(api_debug, "ida_idd", FakeIdd())

        result = api_debug.dbg_regs.__wrapped__()

        assert result["registers"] == [
            {"name": "RAX", "value": "0x41"},
            {"name": "XMM0", "value": "00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F"},
        ]

    def test_dbg_regs_falls_back_without_loaded_debugger(self, monkeypatch):
        class FakeDbg(_FakeDbg):
            def get_reg_val(self, name):
                return {"RIP": 0x401000}.get(name)

        monkeypatch.setattr(api_debug, "ida_dbg", FakeDbg())
        monkeypatch.setattr(api_debug, "ida_idd", None)

        result = api_debug.dbg_regs.__wrapped__()

        # the fallback list is used; integers are zero-padded to the
        # narrowest plausible register width (32 bits here)
        assert result["registers"] == [{"name": "RIP", "value": "0x00401000"}]

    @staticmethod
    def _patch_stack(monkeypatch, frames):
        """Debugger that reports ``frames`` from collect_stack_trace()."""
        class FakeIdd:
            @staticmethod
            def call_stack_t():
                return []

        class FakeDbg(_FakeDbg):
            def get_current_thread(self):
                return 7

            def collect_stack_trace(self, tid, trace):
                assert tid == 7
                trace.extend(frames)
                return bool(frames)

        monkeypatch.setattr(api_debug, "ida_dbg", FakeDbg())
        monkeypatch.setattr(api_debug, "ida_idd", FakeIdd())
        monkeypatch.setattr(api_debug.ida_shims, "func_start", lambda ea: ea)
        monkeypatch.setattr(api_debug, "idaapi", type("FakeIdaApi", (), {
            "BADADDR": -1, "get_func_name": staticmethod(lambda ea: f"sub_{ea:x}"),
        })())

    def test_dbg_callstack_uses_collect_stack_trace(self, monkeypatch):
        self._patch_stack(monkeypatch, [_FakeFrame(0x401000), _FakeFrame(0x402000)])
        monkeypatch.setattr(
            api_debug, "_walk_fp_chain",
            lambda *_a, **_k: pytest.fail("frame-pointer fallback must not run"),
        )

        result = api_debug.dbg_callstack.__wrapped__()

        assert result == {"frames": [
            {"index": 0, "ea": "0x401000", "func": "sub_401000"},
            {"index": 1, "ea": "0x402000", "func": "sub_402000"},
        ]}

    def test_dbg_callstack_falls_back_when_debugger_cannot_unwind(self, monkeypatch):
        """A debugger that cannot unwind yields an empty trace."""
        self._patch_stack(monkeypatch, [])
        monkeypatch.setattr(
            api_debug, "_walk_fp_chain", lambda: [{"index": 0, "ea": "0x401000"}]
        )

        result = api_debug.dbg_callstack.__wrapped__()

        assert result["frames"] == [{"index": 0, "ea": "0x401000"}]
        assert result["note"] == "debugger could not unwind; rebuilt from frame pointers"

    def test_dbg_callstack_empty_without_frames(self, monkeypatch):
        self._patch_stack(monkeypatch, [])
        monkeypatch.setattr(api_debug, "_walk_fp_chain", lambda: [])

        assert api_debug.dbg_callstack.__wrapped__() == {
            "frames": [], "note": "call stack unavailable or empty"
        }

    def test_dbg_start_records_pid_from_process_start_hook(self, monkeypatch):
        """IDA 9 has no get_pid(); the id is captured from DBG_Hooks."""
        hooked = []

        class FakeDbg(_FakeDbg):
            DBG_Hooks = None  # set below

            def is_debugger_on(self):
                return False

            def load_debugger(self, name, remote):
                return True

            def start_process(self, path, args, sdir):
                # the dbg_process_start notification arrives right after launch
                hooked[0].dbg_process_start(4242, 4242, 0x401000, "chain", 0x555555554000, 0x2000)
                return 1

        class FakeHooks:
            def __init__(self):
                hooked.append(self)
                self.hooked = False

            def hook(self):
                self.hooked = True
                return True

        FakeDbg.DBG_Hooks = FakeHooks
        monkeypatch.setattr(api_debug, "ida_dbg", FakeDbg())
        monkeypatch.setattr(api_debug, "idaapi", type("FakeIdaApi", (), {
            "BADADDR": -1, "get_input_file_path": staticmethod(lambda: "/tmp/t"),
        })())
        monkeypatch.setattr(api_debug, "_entry_point_ea", lambda: 0x4017a0)
        monkeypatch.setattr(api_debug, "_wait_for_debugger_event", lambda *_a, **_k: True)
        monkeypatch.setattr(api_debug, "_default_debugger_name", lambda: "linux")
        monkeypatch.setattr(api_debug, "_process_hooks", None)
        monkeypatch.setattr(api_debug, "_process_ids", {"pid": None, "tid": None})

        result = api_debug.dbg_start.__wrapped__()

        assert hooked and hooked[0].hooked is True
        assert result["pid"] == 4242
        assert api_debug._process_ids == {"pid": 4242, "tid": 4242}

    def test_dbg_start_installs_hook_once(self, monkeypatch):
        installed = []

        class FakeHooks:
            def hook(self):
                installed.append(self)
                return True

        class FakeDbg(_FakeDbg):
            DBG_Hooks = FakeHooks

            def is_debugger_on(self):
                return False

            def load_debugger(self, _name, _remote):
                return True

            def start_process(self, _path, _args, _sdir):
                return 1

        monkeypatch.setattr(api_debug, "ida_dbg", FakeDbg())
        monkeypatch.setattr(api_debug, "idaapi", type("FakeIdaApi", (), {
            "BADADDR": -1, "get_input_file_path": staticmethod(lambda: "/tmp/t"),
        })())
        monkeypatch.setattr(api_debug, "_entry_point_ea", lambda: 0x4017a0)
        monkeypatch.setattr(api_debug, "_wait_for_debugger_event", lambda *_a, **_k: True)
        monkeypatch.setattr(api_debug, "_default_debugger_name", lambda: "linux")
        monkeypatch.setattr(api_debug, "_process_hooks", None)
        monkeypatch.setattr(api_debug, "_process_ids", {"pid": None, "tid": None})

        api_debug.dbg_start.__wrapped__()
        api_debug.dbg_start.__wrapped__()

        assert len(installed) == 1

    def test_dbg_status_reports_hooked_pid(self, monkeypatch):
        class FakeDbg(_FakeDbg):
            DSTATE_SUSP = -1

            def get_process_state(self):
                return -1

            def get_thread_qty(self):
                return 1

            def getn_thread(self, n):
                return 4242

            def get_current_thread(self):
                return 4242

            def get_ip_val(self):
                return 0x401000

            def get_sp_val(self):
                return 0x7ffd0000

        monkeypatch.setattr(api_debug, "ida_dbg", FakeDbg())
        monkeypatch.setattr(api_debug, "_process_ids", {"pid": 4242, "tid": 4242})

        result = api_debug.dbg_status.__wrapped__()

        assert result["pid"] == 4242
        assert result["state"] == "suspended"
        assert result["ip"] == "0x401000"
