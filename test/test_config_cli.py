"""CLI tests for ``idamcp-hub config set / unset / path`` (isolated state dir)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ida_mcp import command, config  # noqa: E402


def _isolate(monkeypatch, tmp_path):
    monkeypatch.setenv("IDA_MCP_STATE_DIR", str(tmp_path))
    monkeypatch.delenv("IDA_MCP_CONFIG_IDA_PYTHON", raising=False)
    monkeypatch.setattr(config, "_cached_config", None)


def test_config_set_ida_python_persists(monkeypatch, tmp_path, capsys):
    _isolate(monkeypatch, tmp_path)
    fake_python = tmp_path / "bin" / "python3"
    fake_python.parent.mkdir()
    fake_python.write_text("#!/bin/sh\n", encoding="utf-8")

    assert command.main(["config", "set", "ida_python", str(fake_python)]) == 0
    payload = json.loads(capsys.readouterr().out)
    expected = str(fake_python.resolve())
    assert payload["status"] == "set"
    assert payload["key"] == "ida_python"
    assert payload["value"] == expected
    assert payload["config"] == str(tmp_path / "config.conf")
    text = (tmp_path / "config.conf").read_text(encoding="utf-8")
    assert f'ida_python = "{expected}"' in text
    assert config.load_config(reload=True)["ida_python"] == expected
    monkeypatch.setattr(config, "_cached_config", None)


def test_config_set_ida_python_rejects_missing_file(monkeypatch, tmp_path, capsys):
    _isolate(monkeypatch, tmp_path)
    missing = tmp_path / "bin" / "python3.14"
    assert command.main(["config", "set", "ida_python", str(missing)]) == command.EXIT_ERROR
    assert "not a file" in capsys.readouterr().err
    assert not (tmp_path / "config.conf").exists()


def test_config_set_ida_python_accepts_auto(monkeypatch, tmp_path, capsys):
    _isolate(monkeypatch, tmp_path)
    assert command.main(["config", "set", "ida_python", "auto"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["value"] == "auto"
    assert config.get_ida_python() is None
    monkeypatch.setattr(config, "_cached_config", None)


def test_config_set_validates_timeout_and_debug(monkeypatch, tmp_path, capsys):
    _isolate(monkeypatch, tmp_path)
    assert command.main(["config", "set", "request_timeout", "45"]) == 0
    capsys.readouterr()
    assert command.main(["config", "set", "request_timeout", "0"]) == command.EXIT_USAGE
    assert command.main(["config", "set", "request_timeout", "abc"]) == command.EXIT_USAGE
    assert command.main(["config", "set", "debug", "true"]) == 0
    capsys.readouterr()
    assert command.main(["config", "set", "debug", "maybe"]) == command.EXIT_USAGE
    settings = config.load_config(reload=True)
    assert int(settings["request_timeout"]) == 45
    assert bool(settings["debug"]) is True
    monkeypatch.setattr(config, "_cached_config", None)


def test_config_unknown_key_rejected(monkeypatch, tmp_path, capsys):
    _isolate(monkeypatch, tmp_path)
    assert command.main(["config", "set", "bogus", "x"]) == command.EXIT_USAGE
    assert "unknown config key" in capsys.readouterr().err
    assert command.main(["config", "unset", "bogus"]) == command.EXIT_USAGE


def test_config_unset_removes_key(monkeypatch, tmp_path, capsys):
    _isolate(monkeypatch, tmp_path)
    fake_python = tmp_path / "bin" / "python3"
    fake_python.parent.mkdir()
    fake_python.write_text("#!/bin/sh\n", encoding="utf-8")
    assert command.main(["config", "set", "ida_python", str(fake_python)]) == 0
    capsys.readouterr()
    assert command.main(["config", "unset", "ida_python"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "unset"
    assert config.get_ida_python() is None
    assert command.main(["config", "unset", "ida_python"]) == 0
    assert json.loads(capsys.readouterr().out)["status"] == "absent"
    monkeypatch.setattr(config, "_cached_config", None)


def test_config_path_reports_user_config(monkeypatch, tmp_path, capsys):
    _isolate(monkeypatch, tmp_path)
    assert command.main(["config", "path"]) == 0
    assert json.loads(capsys.readouterr().out)["user_config"] == str(tmp_path / "config.conf")