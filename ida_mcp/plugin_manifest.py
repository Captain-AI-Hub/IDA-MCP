"""HCLI plugin manifest (``ida-plugin.json``) and the plugin entry shim.

Single source of truth for ``idamcp-hub install`` and the packaging script.
The repository copy ``ida-plugin.json`` and the repository root ``ida_mcp.py``
must stay identical to what this module generates (a test enforces it, and
the manifest version tracks ``ida_mcp.__version__``).
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from . import __version__

PLUGIN_NAME = "IDA-MCP-Hub"
PLUGIN_DIR_NAME = "IDA-MCP-Hub"
ENTRY_POINT = "ida_mcp.py"


def manifest(version: Optional[str] = None) -> Dict[str, Any]:
    """The parsed content of ``ida-plugin.json``."""
    return {
        "IDAMetadataDescriptorVersion": 1,
        "plugin": {
            "name": PLUGIN_NAME,
            "version": version or __version__,
            "entryPoint": ENTRY_POINT,
            "urls": {"repository": "https://github.com/Captain-AI-Hub/IDA-MCP"},
            "description": (
                "IDA-side JSON-RPC bridge for the IDA-MCP server "
                "(uvx idamcp-hub stdio): makes the open IDA database visible to "
                "MCP clients; headless idalib workers complement it."
            ),
            "categories": [
                "disassembly-and-processor-modules",
                "decompilation",
                "debugging-and-tracing",
                "api-scripting-and-automation",
            ],
            "keywords": ["mcp", "automation", "reverse-engineering", "debugging"],
            "license": "GPL-3.0-only",
            "authors": [
                {
                    "name": "Jelasin",
                    "email": "97788570+jelasin@users.noreply.github.com",
                }
            ],
            "idaVersions": ">=9.0",
            "pythonDependencies": [],
            "settings": [
                {
                    "key": "ida_python",
                    "type": "string",
                    "required": False,
                    "default": "auto",
                    "name": "IDAPython interpreter path",
                    "documentation": (
                        "Python runtime used by this IDA installation; it also "
                        "drives headless idalib workers. auto resolves it from "
                        "the running IDA process on first launch."
                    ),
                    "prompt": True,
                },
                {
                    "key": "request_timeout",
                    "type": "string",
                    "required": False,
                    "default": "30",
                    "name": "Request timeout",
                    "documentation": "Tool request timeout in seconds.",
                    "validation_pattern": "[0-9]+",
                    "prompt": False,
                },
                {
                    "key": "debug",
                    "type": "boolean",
                    "required": False,
                    "default": False,
                    "name": "Debug logging",
                    "documentation": "Enable verbose IDA-MCP diagnostic logging.",
                    "prompt": True,
                },
            ],
        },
    }


def entry_shim_source() -> str:
    """The ``ida_mcp.py`` plugin entry file (repo root and installed dir)."""
    return (
        '"""IDA plugin entry point: delegates to :mod:`ida_mcp.plugin_entry`."""\n'
        "\n"
        "from __future__ import annotations\n"
        "\n"
        "import os\n"
        "import sys\n"
        "\n"
        "_here = os.path.dirname(os.path.abspath(__file__))\n"
        "if _here and _here not in sys.path:\n"
        "    sys.path.insert(0, _here)\n"
        "\n"
        "from ida_mcp.plugin_entry import PLUGIN_ENTRY  # noqa: E402,F401\n"
    )