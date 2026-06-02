"""TDD: deterministic synthetic Windows-only hashes on the simulator emitter path."""
from datetime import datetime, timezone

from augur.simulator.intents import EventIntent
from augur.simulator.emitters import emit


def _win_pc(path="C:\\Windows\\System32\\rundll32.exe", name="rundll32.exe"):
    return EventIntent(kind="process_create", host="HR_User_PC",
                       timestamp=datetime(2026, 1, 1, 9, 0, tzinfo=timezone.utc),
                       pid=1234, ppid=1, user="alice",
                       process_name=name, process_path=path,
                       command_line=name, parent_process_name="explorer.exe")


def test_eventintent_accepts_hashes_field():
    intent = _win_pc()
    intent.hashes = {"sha256": "deadbeef"}
    assert intent.hashes == {"sha256": "deadbeef"}
