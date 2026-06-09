"""Unit tests for the Windows-safe process-liveness check (L5).

The old `os.kill(pid, 0)` idiom crashes on Windows for foreign/recycled PIDs
(uncatchable SystemError). These tests pin the safe behavior and that
`_read_port_map` prunes a stale entry instead of blowing up.
"""

import json
import os

from notebooklm_tools.utils import cdp


def test_pid_is_running_true_for_self():
    assert cdp._pid_is_running(os.getpid()) is True


def test_pid_is_running_false_for_bogus_pid():
    # A PID that cannot plausibly exist — must return False, never raise.
    assert cdp._pid_is_running(999999) is False


def test_read_port_map_prunes_stale_pid(tmp_path, monkeypatch):
    map_file = tmp_path / "chrome-port-map.json"
    map_file.write_text(
        json.dumps({"9222": {"profile": "default", "pid": 999999}}), encoding="utf-8"
    )
    monkeypatch.setattr(cdp, "_get_port_map_file", lambda: map_file)

    # The dead PID must be pruned and the call must not raise (the §2.1 crash).
    assert cdp._read_port_map() == {}


def test_read_port_map_keeps_live_pid(tmp_path, monkeypatch):
    map_file = tmp_path / "chrome-port-map.json"
    map_file.write_text(
        json.dumps({"9222": {"profile": "default", "pid": os.getpid()}}), encoding="utf-8"
    )
    monkeypatch.setattr(cdp, "_get_port_map_file", lambda: map_file)

    result = cdp._read_port_map()
    assert "9222" in result
    assert result["9222"]["pid"] == os.getpid()
