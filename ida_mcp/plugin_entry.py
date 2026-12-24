"""IDA-side plugin: runs the JSON-RPC bridge inside the IDA GUI process.

IDA's plugin loader loads the shim ``ida_mcp.py`` (repository root or the
installed plugin directory), which imports :func:`PLUGIN_ENTRY` from here.

Behaviour:
- When IDA opens a database, the bridge starts automatically on 127.0.0.1
  (port 13337 and up) and registers the instance in the shared registry, so
  the standalone MCP server (``uvx idamcp-hub stdio``) can attach to it.
- Running the plugin again (Edit > Plugins > IDA-MCP-Hub) toggles it.
- Inside a headless idalib worker the plugin stays inactive: that process
  has its own bridge, and ``idapro`` is already imported there.
"""

from __future__ import annotations

import os
import site as _site
import sys
import threading
import time

# Ensure the ida-python site-packages directory is on sys.path.  When IDA is
# launched with -A (autonomous mode) the embedded Python may not include it;
# the launcher can pass the path via IDAMCP_PYTHONPATH.
_sp = os.environ.get("IDAMCP_PYTHONPATH")
if not _sp:
    _sp = os.path.join(
        os.path.dirname(os.path.abspath(sys.executable)),
        "ida-python",
        "Lib",
        "site-packages",
    )
if os.path.isdir(_sp) and _sp not in sys.path:
    _site.addsitedir(_sp)

import idaapi  # type: ignore  # noqa: E402
import ida_kernwin  # type: ignore  # noqa: E402

from ida_mcp import plugin_runtime  # noqa: E402
from ida_mcp.bridge_server import BRIDGE_HOST  # noqa: E402
from ida_mcp.config import initialize_runtime_settings  # noqa: E402


def _idalib_worker_running() -> bool:
    """True inside a headless idalib worker (it runs its own bridge)."""
    return "idapro" in sys.modules or bool(os.environ.get("IDA_MCP_WORKER"))


def _warmup_caches() -> None:
    """Build the string cache in the background (first list_strings call)."""

    def _do_warmup() -> None:
        try:
            from ida_mcp.api_core import init_caches

            ida_kernwin.execute_sync(lambda: (init_caches(), 0)[1], ida_kernwin.MFF_READ)
        except Exception as exc:  # noqa: BLE001
            plugin_runtime._info(f"Cache warmup failed (non-fatal): {exc}")

    threading.Thread(target=_do_warmup, name="IDA-MCP-CacheWarmup", daemon=True).start()


def _prime_path_caches() -> None:
    """Capture the input/IDB paths on the IDA main thread."""

    def _capture() -> int:
        input_file = None
        idb_path = None
        try:
            input_file = idaapi.get_input_file_path()
        except Exception:  # noqa: BLE001
            pass
        try:
            idb_path = idaapi.get_path(idaapi.PATH_TYPE_IDB)
        except Exception:  # noqa: BLE001
            pass
        plugin_runtime.set_path_cache(input_file, idb_path)
        return 0

    try:
        if ida_kernwin and hasattr(ida_kernwin, "execute_sync"):
            ida_kernwin.execute_sync(_capture, ida_kernwin.MFF_READ)
        else:
            _capture()
    except Exception:  # noqa: BLE001
        try:
            _capture()
        except Exception:  # noqa: BLE001
            pass


plugin_runtime.register_host_callbacks(prime_paths_fn=_prime_path_caches)


def PLUGIN_ENTRY():  # IDA looks for this symbol
    return IDAMCPPlugin()


class IDAMCPPlugin(idaapi.plugin_t if idaapi else object):  # type: ignore
    flags = 0
    comment = "JSON-RPC bridge for IDA-MCP-Hub"
    help = "Expose this IDA database through the IDA-MCP bridge"
    wanted_name = "IDA-MCP-Hub"
    wanted_hotkey = ""

    def init(self):  # type: ignore
        if idaapi is None:
            return 0
        if _idalib_worker_running():
            # Headless idalib workers have their own bridge; stay out of the way.
            return idaapi.PLUGIN_SKIP
        try:
            runtime_settings = initialize_runtime_settings()
            detected_python = runtime_settings.get("ida_python")
            if detected_python:
                plugin_runtime._info(f"Effective IDAPython interpreter: {detected_python}")
        except Exception as exc:  # noqa: BLE001 - never block plugin load
            plugin_runtime._warn(f"runtime settings unavailable: {exc}")

        # Delay a little so the IDA core is ready before binding the bridge.
        def _auto() -> None:
            time.sleep(1)
            if not plugin_runtime.is_running():
                _prime_path_caches()
                plugin_runtime.start_server_async(BRIDGE_HOST)

        threading.Thread(target=_auto, name="IDA-MCP-AutoStart", daemon=True).start()
        return idaapi.PLUGIN_KEEP

    def run(self, arg):  # type: ignore
        # Toggle: running -> stop; otherwise start.
        if not idaapi:
            return
        if plugin_runtime.is_running():
            plugin_runtime._info("Bridge running -> toggling to stop.")
            plugin_runtime.stop_server()
            return
        plugin_runtime._info(
            f"Preparing bridge startup on {BRIDGE_HOST} (toggle again to stop)"
        )
        _prime_path_caches()
        plugin_runtime.start_server_async(BRIDGE_HOST)
        _warmup_caches()

    def term(self):  # type: ignore
        plugin_runtime._info("Plugin terminating.")
        if plugin_runtime.is_running():
            plugin_runtime.stop_server()