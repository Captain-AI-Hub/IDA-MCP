"""Tests for py_eval / py_exec_file: the IDAPython namespace (unit) and its
use inside a live idalib worker (skipped without IDA)."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ida_mcp import api_python

# The 54 ida_* modules of the IDA 9.5 SDK (src/plugins/idapython).
IDA_95_SDK_MODULES = {
    "ida_allins", "ida_auto", "ida_bitrange", "ida_bytes", "ida_dbg", "ida_dirtree",
    "ida_diskio", "ida_dscu", "ida_entry", "ida_expr", "ida_fixup", "ida_fpro",
    "ida_frame", "ida_funcs", "ida_gdl", "ida_graph", "ida_hexrays", "ida_ida",
    "ida_idaapi", "ida_idc", "ida_idd", "ida_idp", "ida_ieee", "ida_indexer", "ida_kcu",
    "ida_kernwin", "ida_libfuncs", "ida_license", "ida_lines", "ida_loader", "ida_lumina",
    "ida_merge", "ida_mergemod", "ida_moves", "ida_nalt", "ida_name", "ida_netnode",
    "ida_offset", "ida_pro", "ida_problems", "ida_range", "ida_regfinder", "ida_registry",
    "ida_search", "ida_segment", "ida_segregs", "ida_srclang", "ida_strlist",
    "ida_tryblks", "ida_typeinf", "ida_ua", "ida_uefi", "ida_undo", "ida_xref",
}


def test_idapython_module_list_matches_the_ida_95_sdk():
    modules = api_python._IDAPYTHON_MODULES

    assert set(modules) == IDA_95_SDK_MODULES | {"idaapi", "idautils", "idc"}
    # ida_enum was never an IDAPython module (the enum API lives in ida_typeinf)
    assert "ida_enum" not in modules
    assert len(modules) == len(set(modules))


def test_idapython_namespace_binds_modules_under_their_own_names():
    namespace = api_python._idapython_namespace()

    assert set(namespace) <= set(api_python._IDAPYTHON_MODULES)
    for name, module in namespace.items():
        assert module.__name__ == name


def test_py_eval_keeps_trailing_expression_result():
    result = api_python.py_eval.__wrapped__("1 + 2")

    assert result["result"] == 3
    assert result["stderr"] == ""


def test_py_eval_reports_statement_errors():
    result = api_python.py_eval.__wrapped__("raise ValueError('boom')")

    assert "ValueError: boom" in result["stderr"]


def test_py_eval_does_not_bind_modules_that_do_not_exist():
    """ida_enum was never an IDAPython module. It used to be bound to None,
    hiding the typo; now the NameError reports it."""
    result = api_python.py_eval.__wrapped__("ida_enum")

    assert "NameError" in result["stderr"]


def test_py_exec_file_missing_file(tmp_path):
    result = api_python.py_exec_file.__wrapped__(str(tmp_path / "missing.py"))

    assert "File not found" in result["stderr"]


def test_py_exec_file_runs_script(tmp_path):
    script = tmp_path / "script.py"
    script.write_text("print('hello')\nresult = 6 * 7\n", encoding="utf-8")

    result = api_python.py_exec_file.__wrapped__(str(script))

    assert result["result"] == 42
    assert result["stdout"] == "hello\n"


@pytest.mark.core
def test_py_eval_exposes_ida_95_modules_in_worker(tool_caller):
    """Inside a worker every importable SDK module is pre-bound by name."""
    result = tool_caller("py_eval", {
        # dir() is evaluated in the eval frame itself (not inside a
        # comprehension, which has its own scope before Python 3.12)
        "code": "sorted(set(dir()) & {'ida_regfinder', 'ida_kcu', 'ida_range', 'idc', 'ida_enum'})"
    })

    assert "error" not in result, result
    assert result["result"] == ["ida_kcu", "ida_range", "ida_regfinder", "idc"]
