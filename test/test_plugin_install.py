"""Tests for the IDA-side plugin manifest/packaging and ``idamcp-hub install``."""

from __future__ import annotations

import importlib
import json
import sys
import time
import types
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ida_mcp import __version__, command, install_plugin, plugin_manifest  # noqa: E402


def test_repo_manifest_matches_generated_manifest():
    declared = json.loads((ROOT / "ida-plugin.json").read_text(encoding="utf-8"))
    assert declared == plugin_manifest.manifest()
    assert declared["plugin"]["version"] == __version__
    assert declared["plugin"]["entryPoint"] == "ida_mcp.py"
    assert declared["plugin"]["pythonDependencies"] == []


def test_repo_entry_shim_matches_generated_shim():
    assert (ROOT / "ida_mcp.py").read_text(encoding="utf-8") == plugin_manifest.entry_shim_source()


def test_install_copies_plugin_into_idausr_plugins(monkeypatch, tmp_path):
    monkeypatch.setenv("IDAUSR", str(tmp_path))
    result = install_plugin.install()
    target = tmp_path / "plugins" / "IDA-MCP-Hub"
    assert result["status"] == "installed"
    assert Path(result["target"]) == target
    assert result["version"] == __version__
    manifest = json.loads((target / "ida-plugin.json").read_text(encoding="utf-8"))
    assert manifest == plugin_manifest.manifest()
    assert (target / "ida_mcp.py").read_text(encoding="utf-8") == plugin_manifest.entry_shim_source()
    for relative in (
        "ida_mcp/__init__.py",
        "ida_mcp/plugin_entry.py",
        "ida_mcp/plugin_runtime.py",
        "ida_mcp/bridge_server.py",
        "ida_mcp/plugin_manifest.py",
    ):
        assert (target / relative).is_file(), relative
    assert not any("__pycache__" in path.parts for path in target.rglob("*"))


def test_install_is_idempotent_and_uninstall_removes(monkeypatch, tmp_path):
    monkeypatch.setenv("IDAUSR", str(tmp_path))
    first = install_plugin.install()
    second = install_plugin.install()
    assert second["files"] == first["files"]
    removed = install_plugin.uninstall()
    assert removed["status"] == "uninstalled"
    assert not (tmp_path / "plugins" / "IDA-MCP-Hub").exists()
    assert install_plugin.uninstall()["status"] == "absent"


def test_install_plugins_dir_override(monkeypatch, tmp_path):
    monkeypatch.setenv("IDAUSR", str(tmp_path / "unused"))
    result = install_plugin.install(plugins_dir=str(tmp_path / "custom-plugins"))
    target = tmp_path / "custom-plugins" / "IDA-MCP-Hub"
    assert Path(result["target"]) == target
    assert (target / "ida-plugin.json").is_file()


def test_cli_install_and_uninstall(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("IDAUSR", str(tmp_path))
    assert command.main(["install"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "installed"
    assert command.main(["install", "--uninstall"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "uninstalled"


def test_plugin_runtime_imports_without_ida():
    runtime = importlib.import_module("ida_mcp.plugin_runtime")
    assert runtime.is_running() is False


def _fake_ida_modules(monkeypatch):
    idaapi = types.ModuleType("idaapi")

    class _PluginBase:
        pass

    idaapi.plugin_t = _PluginBase
    idaapi.PLUGIN_SKIP = 0
    idaapi.PLUGIN_KEEP = 2

    kernwin = types.ModuleType("ida_kernwin")
    kernwin.MFF_READ = 1
    kernwin.execute_sync = lambda callback, flags=0: (callback(), 0)[1]

    monkeypatch.setitem(sys.modules, "idaapi", idaapi)
    monkeypatch.setitem(sys.modules, "ida_kernwin", kernwin)
    monkeypatch.delitem(sys.modules, "ida_mcp.plugin_entry", raising=False)
    return idaapi


def _load_plugin_entry(monkeypatch):
    entry = importlib.import_module("ida_mcp.plugin_entry")
    monkeypatch.setattr(
        entry,
        "initialize_runtime_settings",
        lambda: {"ida_python": None, "ida_python_detected": False},
    )
    return entry


def test_plugin_entry_skips_inside_idalib_workers(monkeypatch):
    idaapi = _fake_ida_modules(monkeypatch)
    monkeypatch.setitem(sys.modules, "idapro", types.ModuleType("idapro"))
    entry = _load_plugin_entry(monkeypatch)
    try:
        assert entry.PLUGIN_ENTRY().init() == idaapi.PLUGIN_SKIP
    finally:
        monkeypatch.delitem(sys.modules, "ida_mcp.plugin_entry", raising=False)


def test_plugin_entry_starts_bridge_in_gui(monkeypatch):
    idaapi = _fake_ida_modules(monkeypatch)
    monkeypatch.delitem(sys.modules, "idapro", raising=False)
    started: list = []
    entry = _load_plugin_entry(monkeypatch)
    runtime = entry.plugin_runtime
    monkeypatch.setattr(
        runtime,
        "start_server_async",
        lambda host=None, port=None: started.append(host),
    )
    monkeypatch.setattr(entry, "time", types.SimpleNamespace(sleep=lambda seconds: None))
    try:
        assert entry.PLUGIN_ENTRY().init() == idaapi.PLUGIN_KEEP
        for _ in range(200):
            if started:
                break
            time.sleep(0.01)
        assert started == [entry.BRIDGE_HOST]
    finally:
        monkeypatch.delitem(sys.modules, "ida_mcp.plugin_entry", raising=False)