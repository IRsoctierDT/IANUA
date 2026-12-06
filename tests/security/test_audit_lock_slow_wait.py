# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""A wait on the audit chain's lock is reported, and still never abandoned.

``AuditLogger.record`` waits on ``audit.log.lock`` without a deadline, on
purpose: a deadline would refuse records a wait would have written. Before
this, a writer behind a stuck holder was a process that printed nothing, and
since a gated action does not run without its record, so was everything gated
on that chain. The wait now logs a warning to ``ianua.audit.lock`` once it
outlasts ``SLOW_LOCK_WARNING_SECONDS``, repeats it, and keeps waiting.

The holder in these tests is a second open file description in the same
process: ``flock`` is scoped to the description, so it excludes exactly as
another process would. The thresholds are shortened so the tests take
fractions of a second; the shipped values are asserted separately.
"""

from __future__ import annotations

import contextlib
import fcntl
import logging
import os
import threading
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

import agents.policies.audit as audit_module
from agents.policies.audit import AuditLogger

_RECORD = {
    "actor": "t",
    "action": "a",
    "action_class": "read_only",
    "decision": "allow",
    "reason": "r",
}
_LOGGER = "ianua.audit.lock"


@pytest.fixture
def chain(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A chain with one entry and its lock, and thresholds short enough to test."""
    monkeypatch.setattr(audit_module, "SLOW_LOCK_WARNING_SECONDS", 0.05)
    monkeypatch.setattr(audit_module, "SLOW_LOCK_REPEAT_SECONDS", 0.05)
    log = tmp_path / "audit.log"
    AuditLogger(log).record(**_RECORD)
    return log


@contextlib.contextmanager
def _held(log: Path, operation: int = fcntl.LOCK_EX) -> Iterator[None]:
    descriptor = os.open(log.with_name(log.name + ".lock"), os.O_RDONLY)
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


def _warnings(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.name == _LOGGER]


def _wait_for(condition: Callable[[], bool], what: str) -> None:
    deadline = time.monotonic() + 10.0
    while not condition():
        if time.monotonic() > deadline:
            pytest.fail(f"timed out waiting for {what}")
        time.sleep(0.01)


@pytest.mark.security
def test_a_slow_wait_is_reported_repeated_and_the_record_is_still_written(
    chain: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger=_LOGGER)
    lock = str(chain.with_name("audit.log.lock"))

    with _held(chain):
        writer, errors = _in_thread(lambda: AuditLogger(chain).record(**_RECORD))
        _wait_for(lambda: len(_warnings(caplog)) >= 2, "the warning and one repeat")
        assert writer.is_alive(), "the writer gave up instead of waiting"
        assert AuditLogger(chain).path.read_text().count("\n") == 1, "written while locked out"
    writer.join(10.0)

    assert not writer.is_alive() and not errors, errors
    assert AuditLogger(chain).verify_report().entries == 2, "the waiting record was lost"
    messages = _warnings(caplog)
    assert all(lock in message for message in messages), messages
    assert "still waiting" in messages[0] and f"pid {os.getpid()}" in messages[0]
    assert "was taken" in messages[-1], "the log never shows the wait ending"


@pytest.mark.security
def test_a_reader_behind_a_writer_is_reported_too(
    chain: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger=_LOGGER)

    with _held(chain):
        reader, errors = _in_thread(lambda: AuditLogger(chain).verify_report())
        _wait_for(lambda: bool(_warnings(caplog)), "the reader's warning")
    reader.join(10.0)

    assert not reader.is_alive() and not errors, errors


@pytest.mark.security
def test_an_uncontended_lock_starts_no_thread_and_logs_nothing(
    chain: Path, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    caplog.set_level(logging.DEBUG, logger=_LOGGER)

    def refuse(*args: object, **kwargs: object) -> None:
        raise AssertionError("a thread was created for an uncontended lock")

    monkeypatch.setattr(audit_module.threading, "Thread", refuse)

    logger = AuditLogger(chain)
    logger.record(**_RECORD)
    assert logger.verify_report().entries == 2
    assert not _warnings(caplog)


@pytest.mark.security
def test_readers_sharing_the_lock_do_not_report_each_other(
    chain: Path, caplog: pytest.LogCaptureFixture
) -> None:
    caplog.set_level(logging.WARNING, logger=_LOGGER)

    with _held(chain, fcntl.LOCK_SH):
        assert AuditLogger(chain).verify_report().intact
        time.sleep(0.15)

    assert not _warnings(caplog)


@pytest.mark.security
def test_a_wait_shorter_than_the_threshold_is_not_reported(
    chain: Path, caplog: pytest.LogCaptureFixture, monkeypatch: pytest.MonkeyPatch
) -> None:
    caplog.set_level(logging.WARNING, logger=_LOGGER)
    monkeypatch.setattr(audit_module, "SLOW_LOCK_WARNING_SECONDS", 30.0)

    with _held(chain):
        writer, errors = _in_thread(lambda: AuditLogger(chain).record(**_RECORD))
        time.sleep(0.2)
    writer.join(10.0)

    assert not writer.is_alive() and not errors, errors
    assert AuditLogger(chain).verify_report().entries == 2
    assert not _warnings(caplog)


@pytest.mark.security
def test_the_wait_goes_ahead_when_the_watcher_cannot_start(
    chain: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The lock is the control; the report is not. No watcher must not mean no record."""

    def cannot_start(self: threading.Thread) -> None:
        if self.name == "audit-lock-watch":
            raise RuntimeError("can't start new thread")
        original(self)

    original = threading.Thread.start
    monkeypatch.setattr(threading.Thread, "start", cannot_start)

    with _held(chain):
        writer, errors = _in_thread(lambda: AuditLogger(chain).record(**_RECORD))
        time.sleep(0.2)
        assert writer.is_alive()
    writer.join(10.0)

    assert not writer.is_alive() and not errors, errors
    assert AuditLogger(chain).verify_report().entries == 2


@pytest.mark.security
def test_a_real_flock_failure_still_raises(chain: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Only contention is waited on: any other ``flock`` error is the caller's, as before."""

    def broken(descriptor: int, operation: int) -> None:
        raise OSError(37, "No locks available")

    monkeypatch.setattr(audit_module.fcntl, "flock", broken)

    with pytest.raises(OSError, match="No locks available"):
        AuditLogger(chain).record(**_RECORD)


@pytest.mark.security
def test_the_shipped_thresholds_are_the_measured_ones() -> None:
    """Changing either is a decision with a measurement behind it (DESIGN.md §11)."""
    assert audit_module.SLOW_LOCK_WARNING_SECONDS == 10.0
    assert audit_module.SLOW_LOCK_REPEAT_SECONDS == 60.0
