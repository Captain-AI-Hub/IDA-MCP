"""Python execution API - execute arbitrary Python code in the IDA context.

Provides tools:
    - py_eval    execute Python code in the IDA context
"""
from __future__ import annotations

import ast
import contextlib
import io
import os
import traceback
from typing import Annotated

from .rpc import tool
from .sync import idawrite


def _lazy_import(module_name: str):
    """Lazily import an IDA module, returning None on failure."""
    try:
        return __import__(module_name)
    except Exception:
        return None


# The IDAPython module set of the IDA 9.5 SDK, pre-bound in the py_eval
# namespace. Modules absent from an older runtime are simply left out.
_IDAPYTHON_MODULES = (
    "idaapi",
    "idautils",
    "idc",
    "ida_allins",
    "ida_auto",
    "ida_bitrange",
    "ida_bytes",
    "ida_dbg",
    "ida_dirtree",
    "ida_diskio",
    "ida_dscu",
    "ida_entry",
    "ida_expr",
    "ida_fixup",
    "ida_fpro",
    "ida_frame",
    "ida_funcs",
    "ida_gdl",
    "ida_graph",
    "ida_hexrays",
    "ida_ida",
    "ida_idaapi",
    "ida_idc",
    "ida_idd",
    "ida_idp",
    "ida_ieee",
    "ida_indexer",
    "ida_kcu",
    "ida_kernwin",
    "ida_libfuncs",
    "ida_license",
    "ida_lines",
    "ida_loader",
    "ida_lumina",
    "ida_merge",
    "ida_mergemod",
    "ida_moves",
    "ida_nalt",
    "ida_name",
    "ida_netnode",
    "ida_offset",
    "ida_pro",
    "ida_problems",
    "ida_range",
    "ida_regfinder",
    "ida_registry",
    "ida_search",
    "ida_segment",
    "ida_segregs",
    "ida_srclang",
    "ida_strlist",
    "ida_tryblks",
    "ida_typeinf",
    "ida_ua",
    "ida_uefi",
    "ida_undo",
    "ida_xref",
)


def _idapython_namespace() -> dict:
    """Bind every importable IDAPython module under its own name."""
    namespace: dict = {}
    for module_name in _IDAPYTHON_MODULES:
        module = _lazy_import(module_name)
        if module is not None:
            namespace[module_name] = module
    return namespace


@tool
@idawrite
def py_eval(
    code: Annotated[str, "Python code to execute in IDA context"],
) -> dict:
    """Execute Python code in IDA context.
    Returns dict with result/stdout/stderr.
    Has access to all IDA API modules.
    result = value of the trailing expression (Jupyter-style), or the
    'result' variable for statement-style code; null when neither
    applies. Values keep their JSON types; non-JSON values are stringified
    at the transport layer."""
    stdout_capture = io.StringIO()
    stderr_capture = io.StringIO()

    try:
        with contextlib.redirect_stdout(stdout_capture), contextlib.redirect_stderr(stderr_capture):
            from .utils import parse_address, hex_addr

            exec_globals: dict = {"__builtins__": __builtins__}
            exec_globals.update(_idapython_namespace())
            exec_globals.update({"parse_address": parse_address, "hex_addr": hex_addr})

            result_value = None
            exec_locals = {}

            def _statement_result() -> object:
                # Statement-style code: honor an explicit `result` variable;
                # never guess from arbitrary locals.
                return exec_locals.get("result")

            try:
                tree = ast.parse(code)
            except SyntaxError:
                exec(code, exec_globals, exec_locals)
                exec_globals.update(exec_locals)
                result_value = _statement_result()
            else:
                if not tree.body:
                    pass
                elif len(tree.body) == 1 and isinstance(tree.body[0], ast.Expr):
                    result_value = eval(code, exec_globals)
                elif isinstance(tree.body[-1], ast.Expr):
                    if len(tree.body) > 1:
                        exec_tree = ast.Module(body=tree.body[:-1], type_ignores=[])
                        exec(
                            compile(exec_tree, "<string>", "exec"),
                            exec_globals,
                            exec_locals,
                        )
                        exec_globals.update(exec_locals)
                    eval_tree = ast.Expression(body=tree.body[-1].value)
                    result_value = eval(
                        compile(eval_tree, "<string>", "eval"), exec_globals
                    )
                else:
                    exec(code, exec_globals, exec_locals)
                    exec_globals.update(exec_locals)
                    result_value = _statement_result()

        stdout_text = stdout_capture.getvalue()
        stderr_text = stderr_capture.getvalue()

        return {
            "result": result_value,
            "stdout": stdout_text,
            "stderr": stderr_text,
        }

    except Exception:
        return {
            "result": "",
            "stdout": stdout_capture.getvalue(),
            "stderr": traceback.format_exc(),
        }


@tool
@idawrite
def py_exec_file(
    file_path: Annotated[str, "Absolute path to a Python script to execute"],
) -> dict:
    """Execute a Python script file in IDA context and capture output."""
    if not os.path.isfile(file_path):
        return {"result": "", "stdout": "", "stderr": f"File not found: {file_path}"}
    try:
        with open(file_path, "r", encoding="utf-8") as handle:
            code = handle.read()
    except Exception as exc:
        return {"result": "", "stdout": "", "stderr": str(exc)}
    return py_eval.__wrapped__(code)
