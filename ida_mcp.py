"""IDA plugin entry point: delegates to :mod:`ida_mcp.plugin_entry`."""

from __future__ import annotations

import os
import sys

_here = os.path.dirname(os.path.abspath(__file__))
if _here and _here not in sys.path:
    sys.path.insert(0, _here)

from ida_mcp.plugin_entry import PLUGIN_ENTRY  # noqa: E402,F401
