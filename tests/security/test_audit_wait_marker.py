# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""A writer stalled on an audit chain's lock is visible to the SLI report.

The wait on ``audit.log.lock`` has no deadline, and since #382 a slow one is
logged by the waiting process. A process log is read by whoever is looking at
that process. This is the second report: a writer that has waited past
``SLOW_LOCK_WARNING_SECONDS`` posts a marker beside its chain and holds a lock
on it, ``AuditLogger.waiting_writers`` reads the markers, and the
``audit-writers-stalled`` objective counts them on the SLI's schedule.

Two things the report needed besides the marker, both tested here. The marker
must not become part of the chain's family, which decides what a backup copies
and what a restore refuses. And the report's own chain verification must not
wait for ever behind the same stuck holder, or the tool that should say
"stalled" says nothing: a reader may now give the lock a deadline.

The holder is a second open file description in this process, which ``flock``
excludes exactly as it would another process. Thresholds are shortened.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

import agents.policies.audit as audit_module
import sli.indicators as indicators
from agents.policies.audit import AuditLogger
from sli import BY_ID, MEASURERS, Status

_RECORD = {
    "actor": "t",
    "action": "a",
    "action_class": "read_only",
    "decision": "allow",
    "reason": "r",
}
_CHAIN = Path("data") / "pipeline" / "audit.log"
_OBJECTIVE = "audit-writers-stalled"


@pytest.fixture
def root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A lab root with one declared chain, one entry in it, and short thresholds."""
    monkeypatch.setattr(audit_module, "SLOW_LOCK_WARNING_SECONDS", 0.05)
    monkeypatch.setattr(audit_module, "SLOW_LOCK_REPEAT_SECONDS", 0.05)
    monkeypatch.setattr(indicators, "SLOW_LOCK_WARNING_SECONDS", 0.2)
    AuditLogger(tmp_path / _CHAIN).record(**_RECORD)
    return tmp_path


def _markers(root: Path) -> list[Path]:
    return sorted((root / _CHAIN).parent.glob(".waiting.*"))


@contextlib.contextmanager
def _held(root: Path, operation: int = fcntl.LOCK_EX) -> Iterator[None]:
    lock = (root / _CHAIN).with_name("audit.log.lock")
    descriptor = os.open(lock, os.O_RDONLY)
    try:
        fcntl.flock(descriptor, operation)
        yield
    finally:
        os.close(descriptor)


def _in_thread(call: Callable[[], object]) -> tuple[threading.Thread, list[BaseException]]:
    errors: list[BaseException] = []

    def run() -> None:
        try:
            call()
        except BaseException as exc:
            errors.append(exc)

    thread = threading.Thread(target=run)
    thread.start()
    return thread, errors


def _wait_for(condition: Callable[[], bool], what: str) -> None:
    deadline = time.monotonic() + 10.0
    while not condition():
        if time.monotonic() > deadline:
            pytest.fail(f"timed out waiting for {what}")
        time.sleep(0.01)


def _stalled(root: Path) -> indicators.Measurement:
    return MEASURERS[_OBJECTIVE](root, time.time())


@pytest.mark.security
def test_a_stalled_writer_is_counted_named_and_then_cleared(root: Path) -> None:
    logger = AuditLogger(root / _CHAIN)
    assert _stalled(root).value == 0.0
    assert BY_ID[_OBJECTIVE].evaluate(_stalled(root).value) is Status.MET

    with _held(root):
        writer, errors = _in_thread(lambda: AuditLogger(root / _CHAIN).record(**_RECORD))
        _wait_for(lambda: bool(_markers(root)), "the writer's marker")
        waiting = logger.waiting_writers()
        measured = _stalled(root)
        assert writer.is_alive()

    writer.join(10.0)
    assert not writer.is_alive() and not errors, errors

    assert [w.pid for w in waiting] == [os.getpid()]
    assert waiting[0].since is not None and abs(time.time() - waiting[0].since) < 60
    assert measured.value == 1.0
    assert BY_ID[_OBJECTIVE].evaluate(measured.value) is Status.BREACHED
    assert str(_CHAIN) in measured.detail and f"pid {os.getpid()}" in measured.detail

    assert not _markers(root), "the marker outlived the wait"
    assert logger.waiting_writers() == []
    assert _stalled(root).value == 0.0
    assert logger.verify_report().entries == 2, "the waiting record was lost"


@pytest.mark.security
def test_the_marker_is_owner_only_and_outside_the_chains_family(root: Path) -> None:
    """Family rules key on names that start with the chain's name. This one does not."""
    logger = AuditLogger(root / _CHAIN)
    with _held(root):
        writer, errors = _in_thread(lambda: AuditLogger(root / _CHAIN).record(**_RECORD))
        _wait_for(lambda: bool(_markers(root)), "the writer's marker")
        (marker,) = _markers(root)
        mode = marker.stat().st_mode & 0o777
        name = marker.name
        archives = logger._archive_paths()
        segments = logger._segments_in_order()
    writer.join(10.0)
    assert not errors, errors

    assert mode == 0o600, oct(mode)
    assert not name.startswith(_CHAIN.name), name
    assert marker not in archives and marker not in segments
    assert logger.verify_report().intact


@pytest.mark.security
def test_a_waiting_reader_posts_nothing(root: Path) -> None:
    """A reader creates nothing, whatever it is waiting behind."""
    before = sorted(p.name for p in (root / _CHAIN).parent.iterdir())
    seen: list[list[str]] = []

    with _held(root):
        reader, errors = _in_thread(lambda: AuditLogger(root / _CHAIN).verify_report())
        time.sleep(0.3)
        seen.append(sorted(p.name for p in (root / _CHAIN).parent.iterdir()))
    reader.join(10.0)

    assert not reader.is_alive() and not errors, errors
    assert seen == [before]


@pytest.mark.security
def test_a_marker_nobody_holds_is_stale_not_a_stall_and_is_left_alone(root: Path) -> None:
    """A writer killed mid-wait leaves its file; the kernel has dropped its lock."""
    stale = (root / _CHAIN).with_name(".waiting.audit.log.lock.4242.1")
    stale.write_text(json.dumps({"pid": 4242, "since": 1.0}), encoding="ascii")

    assert AuditLogger(root / _CHAIN).waiting_writers() == []
    assert _stalled(root).value == 0.0
    assert stale.exists(), "a reader removed a file"


@pytest.mark.security
@pytest.mark.parametrize(
    "content",
    [b"", b"not json", b"[1, 2]", b'{"since": "soon"}', b'{"since": NaN}', b'{"since": true}'],
)
def test_a_held_marker_with_unusable_content_still_counts(root: Path, content: bytes) -> None:
    """The lock says a writer is waiting. The content only says since when."""
    marker = (root / _CHAIN).with_name(".waiting.audit.log.lock.4242.1")
    marker.write_bytes(content)
    descriptor = os.open(marker, os.O_RDONLY)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        waiting = AuditLogger(root / _CHAIN).waiting_writers()
        measured = _stalled(root)
    finally:
        os.close(descriptor)

    assert [(w.pid, w.since) for w in waiting] == [(4242, None)]
    assert measured.value == 1.0 and "unreadable time" in measured.detail


@pytest.mark.security
@pytest.mark.parametrize("kind", ["fifo", "symlink", "directory"])
def test_something_that_is_not_a_file_at_a_marker_name_is_unknown_not_zero(
    root: Path, kind: str
) -> None:
    """Fail closed: a marker that cannot be inspected is not "nobody is waiting"."""
    marker = (root / _CHAIN).with_name(".waiting.audit.log.lock.4242.1")
    if kind == "fifo":
        os.mkfifo(marker)
    elif kind == "symlink":
        marker.symlink_to(root / _CHAIN)
    else:
        marker.mkdir()

    with pytest.raises(OSError):
        AuditLogger(root / _CHAIN).waiting_writers()
    measured = _stalled(root)
    assert measured.value is None, measured.detail
    assert BY_ID[_OBJECTIVE].evaluate(measured.value) is Status.UNKNOWN


@pytest.mark.security
def test_a_root_with_no_chain_directory_is_unknown(tmp_path: Path) -> None:
    measured = MEASURERS[_OBJECTIVE](tmp_path, time.time())
    assert measured.value is None and measured.detail


@pytest.mark.security
def test_the_record_is_written_when_the_marker_cannot_be_posted(
    root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The lock is the control. The marker is a report, and its failure is not the record's."""
    blocked = (root / _CHAIN).parent / "blocked"
    blocked.mkdir()
    (blocked / "keep").write_text("x", encoding="ascii")
    monkeypatch.setattr(audit_module, "_wait_marker_path", lambda lock: blocked)

    with _held(root):
        writer, errors = _in_thread(lambda: AuditLogger(root / _CHAIN).record(**_RECORD))
        time.sleep(0.3)
        assert writer.is_alive()
    writer.join(10.0)

    assert not writer.is_alive() and not errors, errors
    assert AuditLogger(root / _CHAIN).verify_report().entries == 2
    assert (blocked / "keep").exists(), "a failed post removed something that was not a marker"


@pytest.mark.security
def test_a_reader_with_a_deadline_gives_up_and_says_why(root: Path) -> None:
    logger = AuditLogger(root / _CHAIN)

    with _held(root):
        started = time.monotonic()
        with pytest.raises(TimeoutError, match="still held exclusively"):
            logger.verify_report(lock_timeout=0.2)
        waited = time.monotonic() - started
    assert 0.2 <= waited < 5.0, waited

    with _held(root, fcntl.LOCK_SH):
        assert logger.verify_report(lock_timeout=0.2).intact, "readers must share the lock"
    assert logger.verify_report(lock_timeout=0.0).intact


@pytest.mark.security
@pytest.mark.parametrize("bad", [-1.0, float("nan"), float("inf")])
def test_a_deadline_that_is_not_a_duration_is_refused(root: Path, bad: float) -> None:
    with pytest.raises(ValueError, match="lock_timeout"):
        AuditLogger(root / _CHAIN).verify_report(lock_timeout=bad)


@pytest.mark.security
def test_the_sli_report_returns_while_a_writer_holds_the_lock_for_ever(root: Path) -> None:
    """The report that should say "stalled" must not stall with it."""
    with _held(root):
        started = time.monotonic()
        intact = MEASURERS["audit-chains-intact"](root, time.time())
        waited = time.monotonic() - started

    assert waited < 5.0, f"the chain verification waited {waited:.1f}s behind the holder"
    assert intact.value == 0.0, intact.detail
    assert "TimeoutError" in intact.detail
    assert BY_ID["audit-chains-intact"].evaluate(intact.value) is Status.BREACHED
