"""Install (or remove) the IDA-side bridge plugin from an installed package.

``idamcp-hub install`` is the HCLI-free counterpart of
``hcli plugin install <release>/main.zip``: it copies this plugin into the
IDA user plugins directory for the current platform:

- ``$IDAUSR`` (first path entry) when set
- Windows: ``%APPDATA%\\Hex-Rays\\IDA Pro\\plugins\\IDA-MCP-Hub``
- Linux/macOS: ``~/.idapro/plugins/IDA-MCP-Hub``
"""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import Any, Dict, Optional

from . import plugin_manifest

_IGNORED = ("__pycache__", "*.pyc", "*.pyo")


def ida_user_dir() -> Path:
    """IDA's writable user directory (IDAUSR first entry, platform default)."""
    idausr = os.environ.get("IDAUSR", "").strip()
    if idausr:
        first = idausr.split(os.pathsep)[0].strip()
        if first:
            return Path(first).expanduser()
    if os.name == "nt":
        appdata = os.environ.get("APPDATA", "").strip()
        if appdata:
            return Path(appdata) / "Hex-Rays" / "IDA Pro"
    return Path.home() / ".idapro"


def default_target(plugins_dir: Optional[str] = None) -> Path:
    """``<plugins_dir or <IDAUSR>/plugins>/IDA-MCP-Hub``."""
    base = Path(plugins_dir).expanduser() if plugins_dir else ida_user_dir() / "plugins"
    return base / plugin_manifest.PLUGIN_DIR_NAME


def _package_dir() -> Path:
    return Path(__file__).resolve().parent


def install(plugins_dir: Optional[str] = None) -> Dict[str, Any]:
    """Copy the plugin (entry shim, manifest, package) into the plugins dir."""
    target = default_target(plugins_dir)
    target.mkdir(parents=True, exist_ok=True)
    package_target = target / "ida_mcp"
    if package_target.exists():
        shutil.rmtree(package_target)
    shutil.copytree(
        _package_dir(),
        package_target,
        ignore=shutil.ignore_patterns(*_IGNORED),
    )
    (target / plugin_manifest.ENTRY_POINT).write_text(
        plugin_manifest.entry_shim_source(), encoding="utf-8"
    )
    (target / "ida-plugin.json").write_text(
        json.dumps(plugin_manifest.manifest(), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    files = sum(1 for path in target.rglob("*") if path.is_file())
    return {
        "status": "installed",
        "target": str(target),
        "version": plugin_manifest.__version__,
        "files": files,
    }


def uninstall(plugins_dir: Optional[str] = None) -> Dict[str, Any]:
    """Remove a previously installed plugin directory."""
    target = default_target(plugins_dir)
    removed = False
    if target.is_dir():
        shutil.rmtree(target)
        removed = True
    elif target.exists():
        target.unlink()
        removed = True
    return {
        "status": "uninstalled" if removed else "absent",
        "target": str(target),
    }