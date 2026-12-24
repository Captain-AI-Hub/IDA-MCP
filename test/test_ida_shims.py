"""Unit tests for ida_shims (no live IDA).

ida_shims prefers the entry points IDA 9.4 introduced (``segment_info_t``,
``func_entry_info_t``, ``*_ea`` frame functions) and falls back to the
deprecated pointer-based API on 9.0-9.3. Both sides are exercised here
against stand-in modules.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from ida_mcp import ida_shims

# (start_ea, end_ea, name, sclass, perm, bitness)
_SEGMENTS = [
    (0x400000, 0x401000, ".text", "CODE", 5, 1),
    (0x401000, 0x402000, ".data", "DATA", 6, 1),
    (0x7FF00000, 0x7FF01000, "extern", "XTRN", 4, 0),
]


def _expected(index: int) -> dict:
    start, end, name, sclass, perm, bitness = _SEGMENTS[index]
    return {
        "start_ea": start,
        "end_ea": end,
        "name": name,
        "sclass": sclass,
        "perm": perm,
        "bitness": bitness,
    }


class _FakeSegmentInfo:
    """ida_segment.segment_info_t stand-in."""

    def __init__(self):
        self.start_ea = 0
        self.end_ea = 0
        self._name = None
        self._sclass = None
        self._perm = 0
        self._bitness = 0

    def _load(self, index: int) -> None:
        self.start_ea, self.end_ea, name, sclass, perm, bitness = _SEGMENTS[index]
        self._name = name
        self._sclass = sclass
        self._perm = perm
        self._bitness = bitness

    def get_name(self):
        return self._name

    def get_sclass(self):
        return self._sclass

    def get_perm(self):
        return self._perm

    def get_bitness(self):
        return self._bitness


class _ModernSegmentModule:
    """ida_segment on IDA 9.4+ (segment_info_t based API)."""

    GSI_NAME = 1
    GSI_SCLASS = 2
    segment_info_t = _FakeSegmentInfo

    def get_segm_qty(self):
        return len(_SEGMENTS)

    @staticmethod
    def _index_of(ea):
        for index, (start, end, *_rest) in enumerate(_SEGMENTS):
            if start <= ea < end:
                return index
        return None

    def get_segment_info(self, si, ea, flags):
        index = self._index_of(ea)
        if index is None:
            return False
        si._load(index)
        return True

    def get_segment_info_by_num(self, si, n, flags):
        if not 0 <= n < len(_SEGMENTS):
            return False
        si._load(n)
        return True


class _LegacySegment:
    def __init__(self, index: int):
        self.start_ea, self.end_ea, name, sclass, self.perm, self.bitness = _SEGMENTS[index]
        self._name = name
        self._sclass = sclass


class _LegacySegmentModule:
    """ida_segment before 9.4 (segment_t pointers)."""

    def get_segm_qty(self):
        return len(_SEGMENTS)

    @staticmethod
    def getnseg(n):
        if not 0 <= n < len(_SEGMENTS):
            return None
        return _LegacySegment(n)

    @classmethod
    def getseg(cls, ea):
        for index, (start, end, *_rest) in enumerate(_SEGMENTS):
            if start <= ea < end:
                return _LegacySegment(index)
        return None

    @staticmethod
    def get_segm_name(seg):
        return seg._name

    @staticmethod
    def get_segm_class(seg):
        return seg._sclass


@pytest.fixture
def modern_segment(monkeypatch):
    fake = _ModernSegmentModule()
    monkeypatch.setattr(ida_shims, "ida_segment", fake)
    monkeypatch.setattr(ida_shims, "_HAS_SEGMENT_INFO", True)
    monkeypatch.setattr(ida_shims, "_HAS_SEGMENT_INFO_BY_NUM", True)
    return fake


@pytest.fixture
def legacy_segment(monkeypatch):
    fake = _LegacySegmentModule()
    monkeypatch.setattr(ida_shims, "ida_segment", fake)
    monkeypatch.setattr(ida_shims, "_HAS_SEGMENT_INFO", False)
    monkeypatch.setattr(ida_shims, "_HAS_SEGMENT_INFO_BY_NUM", False)
    return fake


def test_iter_segment_infos_uses_get_segment_info_by_num(modern_segment):
    """One get_segment_info_by_num() call per segment, in order."""
    assert list(ida_shims.iter_segment_infos()) == [_expected(i) for i in range(3)]


def test_iter_segment_infos_legacy_falls_back_to_getnseg(legacy_segment):
    assert list(ida_shims.iter_segment_infos()) == [_expected(i) for i in range(3)]


def test_iter_segment_infos_without_ida(monkeypatch):
    monkeypatch.setattr(ida_shims, "ida_segment", None)

    assert list(ida_shims.iter_segment_infos()) == []


def test_segment_info_modern(modern_segment):
    assert ida_shims.segment_info(0x401800) == _expected(1)


def test_segment_info_modern_unknown_address(modern_segment):
    assert ida_shims.segment_info(0x1000) is None


def test_segment_info_legacy(legacy_segment):
    assert ida_shims.segment_info(0x400010) == _expected(0)
    assert ida_shims.segment_info(0x1000) is None


def test_segment_exists(modern_segment):
    assert ida_shims.segment_exists(0x7FF00010) is True
    assert ida_shims.segment_exists(0x1000) is False
