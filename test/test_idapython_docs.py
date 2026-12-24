"""Unit tests for the IDAPython reference snapshot (no live IDA).

The snapshot walks the namespaces of the IDAPython modules at runtime, so
its filters are exercised against synthetic modules here.
"""

from __future__ import annotations

import sys
import types
import typing
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ida_mcp import idapython_docs


def _module(name: str, **attrs) -> types.ModuleType:
    module = types.ModuleType(name)
    module.__dict__.update(attrs)
    return module


def test_snapshot_skips_typing_aliases_leaked_into_modules(monkeypatch):
    """IDAPython 9.5 generates every ida_* module with ``from typing import
    List, Tuple, Union`` for annotations. Those names are not API and used
    to be indexed under each of the ~55 modules."""
    def get_func(ea):
        """Get pointer to function structure by address."""
        return ea

    get_func.__module__ = "ida_fake"
    module = _module(
        "ida_fake",
        List=typing.List,
        Tuple=typing.Tuple,
        Union=typing.Union,
        get_func=get_func,
    )
    monkeypatch.setitem(sys.modules, "ida_fake", module)

    snapshot = idapython_docs.snapshot_module("ida_fake")

    assert [entry["qualname"] for entry in snapshot["entries"]] == ["ida_fake.get_func"]


def test_snapshot_keeps_classes_and_unrecognised_callables(monkeypatch):
    """Only known non-API origins are dropped: classes always qualify (SWIG
    proxies, ``ea_t`` aliases) and a callable with an unfamiliar origin is
    kept rather than risk emptying the reference on another IDAPython."""

    class func_t:
        """Function."""

        def is_visible(self):
            """Whether the function is visible."""

            return True

    def swig_wrapper(ea):
        """Wrapped by SWIG (origin: the _ida_* extension module)."""

        return ea

    swig_wrapper.__module__ = "_ida_fake"

    def reexported(ea):
        """Re-exported through idaapi."""

        return ea

    reexported.__module__ = "idaapi"

    def foreign(value):
        """Defined by some plugin; not ours to judge by origin alone."""

        return value

    foreign.__module__ = "some_plugin"

    class ea_t:
        """Address (a typedef alias)."""

    module = _module(
        "ida_fake",
        func_t=func_t,
        ea_t=ea_t,
        get_func=swig_wrapper,
        get_name_ea=reexported,
        helper=foreign,
    )
    monkeypatch.setitem(sys.modules, "ida_fake", module)

    snapshot = idapython_docs.snapshot_module("ida_fake")

    qualnames = [entry["qualname"] for entry in snapshot["entries"]]
    assert qualnames == [
        "ida_fake.ea_t",
        "ida_fake.func_t",
        "ida_fake.func_t.is_visible",
        "ida_fake.get_func",
        "ida_fake.get_name_ea",
        "ida_fake.helper",
    ]


def test_list_modules_counts_only_reference_entries(monkeypatch):
    def get_func(ea):
        """Get pointer to function structure by address."""

        return ea

    get_func.__module__ = "ida_fake"
    module = _module("ida_fake", List=typing.List, get_func=get_func)
    monkeypatch.setitem(sys.modules, "ida_fake", module)

    listed = {info["module"]: info for info in idapython_docs.list_modules()}

    assert listed["ida_fake"]["entries"] == 1
    assert listed["ida_fake"]["description"] == ""


def test_list_modules_excludes_the_ida_mcp_package(monkeypatch):
    """``ida_mcp`` matches the ida_* name pattern but is this project, not
    IDAPython; its helpers used to show up in the official reference."""
    def tool(func):
        """Register a tool."""

        return func

    tool.__module__ = "ida_mcp.rpc"
    monkeypatch.setitem(sys.modules, "ida_mcp", _module("ida_mcp", tool=tool))

    names = [info["module"] for info in idapython_docs.list_modules()]

    assert "ida_mcp" not in names


def test_signature_uses_inspect_signature(monkeypatch):
    def get_func(ea, flags=0):
        """Get a function."""

        return ea

    assert idapython_docs._signature_of(get_func, "") == "(ea, flags=0)"


def _reject_inspect_signature(monkeypatch):
    def _no_signature(_obj):
        raise ValueError("no signature found for builtin function")

    monkeypatch.setattr(idapython_docs.inspect, "signature", _no_signature)


def test_signature_falls_back_to_docstring_signature_line(monkeypatch):
    """SWIG docstrings before IDAPython 9.5 start with the prototype."""
    _reject_inspect_signature(monkeypatch)

    def obj():
        pass

    obj.__doc__ = "get_func(ea) -> func_t *\n\n:param ea: any address in a function"

    assert idapython_docs._signature_of(obj, obj.__doc__) == "get_func(ea) -> func_t *"


def test_signature_rejects_prose_first_line(monkeypatch):
    """IDAPython 9.5 docstrings start with prose; a sentence that happens to
    contain a parenthesis is not a signature."""
    _reject_inspect_signature(monkeypatch)

    def obj():
        pass

    obj.__doc__ = (
        "Add a new function. If the function end address is BADADDR, then IDA "
        "will try to determine the function bounds by calling "
        "find_func_bounds(..., FIND_FUNC_DEFINE).\n\n:param ea1: start address"
    )

    assert idapython_docs._signature_of(obj, obj.__doc__) == ""
