# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""The audit chain's lock is its owner's alone, enforced before the writer waits on it.

``AuditLogger.record`` takes a *blocking* ``LOCK_EX`` on ``audit.log.lock``, and
``flock`` keys on the open file description rather than the access mode: whoever
can open the lock for reading can hold it. The lock is created ``0o600``, but a
pre-existing wider one was left as found. Measured with two unprivileged users,
the directory at ``0o755`` and the lock at ``0o644``: the second user held
``LOCK_EX`` through an ``O_RDONLY`` open and the owner's ``record()`` blocked
until the holder was killed. Gated actions do not run without their record, so
that was a denial of every action gated on the chain.

The writer now removes the lock's group and other bits and refuses a lock it
does not own. Measured against the version without that, ten of these twelve
cases fail; the two that pass are the controls (an owner-only lock is left as
found, and a reader changes nothing), which must hold on both.

Which assertions need which privilege, since the two are opposite:

* The mode and ownership cases need none. ``stat`` and ``fchmod`` behave the
  same for root, and the foreign owner is produced by changing what the module
  reads as its own uid rather than by ``chown``, which only root may call.
* The two-user case needs to *become* two users, so it runs only where the
  process may change uid (probed, not read off ``geteuid()``) and is skipped
  everywhere else, CI included. It is the only test here that exercises the
  kernel's permission check, and root would bypass that check, so both actors
  drop privileges first.
"""

from __future__ import annotations

import contextlib
import fcntl
import os
import shutil
import signal
import stat
import tempfile
import time
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest

import agents.policies.audit as audit_module
from agents.policies import PolicyEngine
from agents.policies.audit import AuditLogger
from agents.tools.guarded import GuardedCapability

_RECORD = {
    "actor": "t",
    "action": "a",
    "action_class": "read_only",
    "decision": "allow",
    "reason": "r",
}

#: Two unprivileged uids for the two-user case. Neither needs a passwd entry.
_OWNER_UID = 64001
_OTHER_UID = 64002


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def _chain_with_lock(directory: Path, lock_mode: int) -> tuple[Path, Path]:
    """One recorded entry, then the lock left at ``lock_mode`` as an operator might."""
    log = directory / "audit.log"
    AuditLogger(log).record(**_RECORD)
    lock = directory / "audit.log.lock"
    lock.chmod(lock_mode)
    return log, lock


@pytest.mark.security
@pytest.mark.parametrize("planted", [0o644, 0o640, 0o604, 0o666, 0o660, 0o755])
def test_a_wider_lock_is_narrowed_to_its_owner_before_the_wait(
    tmp_path: Path, planted: int
) -> None:
    log, lock = _chain_with_lock(tmp_path, planted)

    AuditLogger(log).record(**_RECORD)

    assert _mode(lock) & 0o077 == 0, f"{oct(planted)} was left at {oct(_mode(lock))}"
    assert _mode(lock) == planted & 0o700, "the owner's own bits were changed"
    assert AuditLogger(log).verify_report().entries == 2


@pytest.mark.security
def test_retention_narrows_the_lock_too(tmp_path: Path) -> None:
    """``apply_retention`` is the other caller of the exclusive lock."""
    log, lock = _chain_with_lock(tmp_path, 0o644)

    AuditLogger(log, max_bytes=1, retain_segments=4).apply_retention()

    assert _mode(lock) == 0o600


@pytest.mark.security
def test_an_owner_only_lock_is_left_exactly_as_found(tmp_path: Path) -> None:
    """Nothing is widened: a ``0o400`` lock still opens ``O_RDONLY`` and stays ``0o400``."""
    log, lock = _chain_with_lock(tmp_path, 0o400)

    AuditLogger(log).record(**_RECORD)

    assert _mode(lock) == 0o400
    assert AuditLogger(log).verify_report().entries == 2


@pytest.mark.security
def test_a_reader_never_changes_the_lock(tmp_path: Path) -> None:
    """A reader modifies nothing, the lock's mode included."""
    log, lock = _chain_with_lock(tmp_path, 0o644)

    logger = AuditLogger(log)
    assert logger.verify_report().intact
    with logger.reading():
        pass

    assert _mode(lock) == 0o644


@pytest.mark.security
def test_a_lock_owned_by_someone_else_is_refused_and_nothing_is_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Its owner can hold it or widen it at will, so it is not waited on at all."""
    log, lock = _chain_with_lock(tmp_path, 0o644)
    before = log.read_bytes()
    monkeypatch.setattr(audit_module.os, "geteuid", lambda: lock.stat().st_uid + 1)

    with pytest.raises(PermissionError, match="owned by uid"):
        AuditLogger(log).record(**_RECORD)

    assert log.read_bytes() == before, "a refused record still reached the chain"
    assert _mode(lock) == 0o644, "a lock this process does not own was chmodded"


@pytest.mark.security
def test_a_refused_lock_stops_the_gated_action(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No record, no action: the refusal surfaces as ``OSError`` before the call runs."""
    log, lock = _chain_with_lock(tmp_path, 0o600)
    ran: list[str] = []
    gated = GuardedCapability(
        lambda: ran.append("ran"),
        name="probe",
        action_class="read_only",
        engine=PolicyEngine(),
        audit=AuditLogger(log),
    )
    gated()
    assert ran == ["ran"], "the control case did not run; the test proves nothing"

    monkeypatch.setattr(audit_module.os, "geteuid", lambda: lock.stat().st_uid + 1)
    with pytest.raises(OSError, match="refusing to wait"):
        gated()

    assert ran == ["ran"], "the gated action ran without its audit record"


# ----------------------------------------------------------------- two users


def _become(uid: int) -> None:
    os.setgroups([])
    os.setgid(uid)
    os.setuid(uid)


def _fork(body: Callable[[], int]) -> int:
    """Run ``body`` in a child and return its pid; the child never returns here."""
    pid = os.fork()
    if pid:
        return pid
    code = 70
    try:
        code = body()
    finally:
        os._exit(code)


def _wait(pid: int, timeout: float) -> int | None:
    """The child's exit code, or ``None`` if it is still running at the deadline."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        done, status = os.waitpid(pid, os.WNOHANG)
        if done:
            return os.waitstatus_to_exitcode(status)
        time.sleep(0.02)
    return None


def _reap(pid: int) -> None:
    with contextlib.suppress(ProcessLookupError):
        os.kill(pid, signal.SIGKILL)
    with contextlib.suppress(ChildProcessError):
        os.waitpid(pid, 0)


def _can_change_uid() -> bool:
    def probe() -> int:
        try:
            _become(_OTHER_UID)
        except OSError:
            return 1
        return 0

    return _wait(_fork(probe), 10.0) == 0


@contextlib.contextmanager
def _shared_directory() -> Iterator[Path]:
    """A directory a second user can traverse; pytest's ``tmp_path`` is ``0o700`` above."""
    directory = Path(tempfile.mkdtemp(prefix="ianua-audit-lock-"))
    try:
        os.chown(directory, _OWNER_UID, _OWNER_UID)
        directory.chmod(0o755)
        yield directory
    finally:
        shutil.rmtree(directory, ignore_errors=True)


def _record_as_owner(log: Path) -> int:
    def body() -> int:
        _become(_OWNER_UID)
        AuditLogger(log).record(**_RECORD)
        return 0

    return _fork(body)


@pytest.mark.security
def test_another_user_cannot_hold_the_lock_against_the_writer() -> None:
    """The measured denial, end to end, with both actors unprivileged.

    The other user tries to take ``LOCK_EX`` *after* the owner has written
    once, which is the order the fix can do something about: a descriptor
    opened while the lock was still wide stays open whatever the mode becomes.
    """
    if not _can_change_uid():
        pytest.skip("needs to become two unprivileged users, so it runs only as root")

    with _shared_directory() as directory:
        log = directory / "audit.log"
        lock = directory / "audit.log.lock"
        assert _wait(_record_as_owner(log), 20.0) == 0
        lock.chmod(0o644)  # the planted state: wider than the module creates it
        assert _wait(_record_as_owner(log), 20.0) == 0

        ready_read, ready_write = os.pipe()

        def hold() -> int:
            _become(_OTHER_UID)
            try:
                descriptor = os.open(lock, os.O_RDONLY)
            except PermissionError:
                os.write(ready_write, b"d")
                return 0
            fcntl.flock(descriptor, fcntl.LOCK_EX)
            os.write(ready_write, b"h")
            time.sleep(120)
            return 0

        holder = _fork(hold)
        writer = None
        try:
            outcome = os.read(ready_read, 1)
            writer = _record_as_owner(log)
            finished = _wait(writer, 5.0)
        finally:
            _reap(holder)
            if writer is not None:
                _reap(writer)
            os.close(ready_read)
            os.close(ready_write)

        assert outcome == b"d", "another user opened the lock and took LOCK_EX on it"
        assert finished == 0, "the owner's record() was still blocked after 5s"
        assert _mode(lock) == 0o600
