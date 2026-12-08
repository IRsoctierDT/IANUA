# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Structured, tamper-evident audit log — implements AGENTS.md §3 auditability.

Security-relevant decisions (e.g. policy-gate evaluations) are appended as JSON
lines with a **hash chain**: each entry's ``entry_hash`` covers the previous
entry's hash, so any insertion, deletion, or edit breaks the chain and is caught
by :meth:`AuditLogger.verify`.

Retention & rotation (AGENTS.md §3; Hardening Roadmap #2)
--------------------------------------------------------
Set ``max_bytes`` to roll the active log into a numbered archive
(``audit.log.1``, ``audit.log.2``, …) once it reaches that size, and
``retain_segments`` to keep only the most recent *N* archives. **The hash chain
is continuous across rotation**: the first entry of a new segment carries the
previous segment's last hash and the next sequence number, so a whole archive
cannot be silently dropped without breaking the chain. When retention prunes old
segments, a ``.checkpoint`` sidecar records the last pruned ``(seq, hash)`` so
the oldest *retained* entry is still anchored — truncating the retained window is
therefore detectable. Verifying the whole retained set is a single call to
:meth:`AuditLogger.verify`.

> Residual limit: history that retention has *legitimately* pruned cannot be
> re-verified (it is gone by design). Set ``retain_segments`` to cover the
> window your compliance posture requires, or ``None`` to never prune.

Security notes:
- **Append-only.** The logger only ever appends or rotates; it never rewrites
  the contents of a segment.
- **No sensitive payloads.** Callers pass decisions and short reasons — never
  secrets, credentials, or raw log/PII content (AGENTS.md §5).
- **Deterministic for tests.** The timestamp source is injectable.
"""

from __future__ import annotations

import contextlib
import errno
import fcntl
import hashlib
import json
import logging
import math
import os
import re
import stat
import threading
import time
from collections.abc import Callable, Iterator, Mapping
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path

from agents.policies.signing import (
    HmacSigner,
    Signer,
    ed25519_signer_from_env,
    ed25519_verifier_from_env,
)

_GENESIS_HASH = "0" * 64
#: Default environment variable holding the audit-log HMAC signing key.
_SIGNING_KEY_ENV = "AUDIT_HMAC_KEY"
#: Signed once and verified once, to prove a configured Ed25519 pair is one pair.
_PAIR_PROBE = b"ianua-audit-ed25519-pair-check"


def signing_key_from_env(var: str = _SIGNING_KEY_ENV) -> bytes | None:
    """Return the HMAC signing key from ``var``, or ``None`` if unset/empty.

    Keys live only in the environment (AGENTS.md §5) — never in source or the
    repo. Pass the result to :class:`AuditLogger(signing_key=...)`.
    """
    value = os.environ.get(var, "")
    return value.encode("utf-8") if value else None


def _ed25519_from_env() -> tuple[Signer | None, Signer | None]:
    """``(signer, verifier)`` from the two Ed25519 variables, checked to be one pair.

    Either may be ``None``. When both are set, a signature made with the private
    key must verify under the public key. A writer signing with one key while
    every reader verifies with another reports every chain ``invalid``, so a
    mismatch — one half rotated and not the other — is refused here, at
    resolution, instead of being discovered later as a broken chain. Raises
    ``ValueError`` for a bad or mismatched key and ``RuntimeError`` without the
    ``.[crypto]`` extra; no message carries key material.
    """
    signer = ed25519_signer_from_env()
    verifier = ed25519_verifier_from_env()
    if (
        signer is not None
        and verifier is not None
        and not verifier.verify(_PAIR_PROBE, signer.sign(_PAIR_PROBE))
    ):
        raise ValueError(
            "AUDIT_ED25519_PRIVATE_KEY and AUDIT_ED25519_PUBLIC_KEY are not one key pair: "
            "chains signed with the first would fail verification with the second"
        )
    return signer, verifier


def signer_from_env() -> Signer | None:
    """The scheme a chain **writer** signs its head with, or ``None``.

    The writing counterpart of :func:`verifier_from_env`, with the same
    precedence, so one node's writers and readers agree: HMAC (``AUDIT_HMAC_KEY``)
    when set, else Ed25519 from ``AUDIT_ED25519_PRIVATE_KEY``, else ``None``
    (the head is written unsigned, as with no key at all). A node holding only
    ``AUDIT_ED25519_PUBLIC_KEY`` can verify and cannot sign, so it writes unsigned
    too, and its verifier then reports the head it appended to as not ``valid``.
    A node that writes to an Ed25519-signed chain must hold the private key.

    Until this existed every writer resolved :func:`signing_key_from_env`, which
    is HMAC-only, so an Ed25519 deployment's chains were written unsigned and
    never verified, although ``.env.example`` already told operators to "sign
    with the private key".

    **Every unusable configuration raises ``ValueError``**: a bad hex key, a key
    of the wrong length, a private key that is not the configured public key's
    pair, and Ed25519 without the ``.[crypto]`` extra (re-raised from its
    ``RuntimeError``). ``ValueError`` is the one exception every writer already
    turns into "audit log unusable, refusing to run", so key material that exists
    but cannot sign stops the pass instead of degrading it to an unsigned write.
    """
    hmac_key = signing_key_from_env()
    if hmac_key is not None:
        return HmacSigner(hmac_key)
    try:
        signer, _ = _ed25519_from_env()
    except RuntimeError as exc:  # the .[crypto] extra is not installed
        raise ValueError(str(exc)) from exc
    return signer


def verifier_from_env() -> Signer | None:
    """Pick the head-signature scheme from the environment, or ``None``.

    HMAC (``AUDIT_HMAC_KEY``) wins when both are set — holding the shared secret
    also detects a *wrong* key — and the Ed25519 path (``AUDIT_ED25519_PUBLIC_KEY``)
    needs only the **public** key, so an auditor or CI can verify a log signed
    elsewhere without ever holding a key that could forge it.

    ``None`` means no key material is available at all: the caller falls back to
    chain-only verification (reported as ``unsigned``) or refuses outright. It is
    deliberately *not* a silent fallback for key material that exists but cannot
    be used — a bad hex key, or Ed25519 without the ``.[crypto]`` extra, raises
    (``ValueError`` / ``RuntimeError``) so a caller cannot mistake an unusable
    key for an unsigned log and proceed as if it had verified one.

    **Every tool that *reads* a chain resolves its verifier here**, so a log the
    read-only verifier would reject cannot be rotated or pruned by a maintenance
    job that resolved a weaker scheme — nor recorded as ``intact`` in a backup
    manifest by one. The readers are :mod:`scripts.audit_verify`,
    :mod:`scripts.audit_maintenance`, ``scripts.run_backup._verify_chains`` and
    :func:`compliance.evidence.verify_chain`; the first draft of this sentence
    claimed all of them and only the first two were true, which is how the
    third kept reporting a stale Ed25519 head signature as intact.

    For Ed25519 the public key is preferred, as the least capability that can
    verify. A node holding only ``AUDIT_ED25519_PRIVATE_KEY`` verifies with that
    key's signer, because it can check its own signatures, so its writers and
    readers agree without the public key being configured a second time. When
    both are set they must be one pair (see :func:`_ed25519_from_env`).

    *Writers* do **not** use this: they need a key that can sign, and
    :class:`Ed25519Verifier` deliberately cannot. They resolve
    :func:`signer_from_env`, which has the same precedence. Until it existed
    every writer was HMAC-only, so an Ed25519 deployment's chains were written
    unsigned and never verified.
    """
    hmac_key = signing_key_from_env()
    if hmac_key is not None:
        return HmacSigner(hmac_key)
    signer, verifier = _ed25519_from_env()
    return verifier if verifier is not None else signer


def _utc_now() -> str:
    return datetime.now(UTC).isoformat()


@dataclass(frozen=True)
class AuditEvent:
    """A single, hash-chained audit record."""

    seq: int
    timestamp: str
    actor: str
    action: str
    action_class: str
    decision: str
    reason: str
    prev_hash: str
    entry_hash: str


@dataclass(frozen=True)
class VerificationReport:
    """Structured outcome of a full chain verification (see ``verify_report``).

    ``intact`` is the overall verdict. On failure, ``failure`` pinpoints the
    first break — segment file, line number, sequence, and kind — so an
    operator can go straight to the tampered/corrupted region instead of
    learning only "False". ``signature`` is one of ``valid`` / ``invalid`` /
    ``stale`` / ``missing`` / ``malformed`` (signer configured) or
    ``unsigned`` (no signer) / ``empty`` (nothing to sign).
    """

    intact: bool
    entries: int
    segments: int
    head_seq: int
    head_hash: str
    checkpoint_seq: int | None
    signature: str
    failure: str | None


# Audit artifacts are sensitive by default (AGENTS.md §5): create them
# owner-only. 0o600 files / 0o700 directories apply at *creation*; permissions
# of pre-existing files are deliberately left untouched (an operator may have
# chosen a group-readable scheme — we never silently widen OR narrow it).
# The one exception is the lock file, which is not evidence and whose mode
# decides who can stall the writer: see :func:`_restrict_lock_to_owner`.
_FILE_MODE = 0o600
_DIR_MODE = 0o700
#: The permission bits a chain lock may keep: the owner's, as found.
_LOCK_OWNER_BITS = 0o700

#: The pair that makes the regular-file guard below *reachable*, on every open
#: this module performs and not only the lock's: the shape ``scripts/_locking.py``
#: landed for the CLI locks (#58), ported to the chain lock (#69) and then — once
#: review showed the hazard had only moved one filename over — to the chain
#: itself and its sidecars. ``O_NONBLOCK`` makes the ``fstat`` guard reachable:
#: measured, a FIFO at ``audit.log.lock`` hung ``record()`` indefinitely, and so
#: did a FIFO at ``audit.log`` (read for the chain head under ``LOCK_EX``, so
#: every later writer queued behind the hang, even after the FIFO was removed)
#: and a FIFO at ``audit.log.sig`` (read by ``verify_report`` under ``LOCK_SH``,
#: blocking every writer behind the scheduled verifier). ``O_NOFOLLOW`` fails a
#: symlink ``ELOOP`` instead of following it: measured, a symlink at the lock
#: path was followed and its target created ``0o600`` wherever it pointed, and
#: the append followed one at ``audit.log`` into a file outside the directory.
#: ``O_NONBLOCK`` has no effect on a regular file once open, so it is left set.
_NO_BLOCK_NO_FOLLOW = os.O_NONBLOCK | os.O_NOFOLLOW
#: ``O_RDONLY`` is all ``flock`` needs (it keys on the open file description,
#: not the access mode) and the least the open can ask for.
_LOCK_OPEN_FLAGS = os.O_RDONLY | os.O_CREAT | _NO_BLOCK_NO_FOLLOW
_READ_OPEN_FLAGS = os.O_RDONLY | _NO_BLOCK_NO_FOLLOW


def _open_regular_descriptor(path: Path, flags: int) -> int:
    """Open ``path`` and require the *descriptor* to be a regular file.

    ``os.fstat`` asks about the open file description ``os.open`` returned, so
    the thing inspected and the thing then locked, read or written are one
    inode by construction; a path predicate before the open would not be, since
    a rename between the two hands back a descriptor on a different inode.
    ``S_ISREG`` is an allow-list rather than ``not S_ISFIFO``: a socket or a
    device opens without blocking too. Raises ``OSError`` for every refusal,
    which is what callers already handle for a disk that is full or a path that
    is not there. Callers pass :data:`_NO_BLOCK_NO_FOLLOW` in ``flags``; without
    it the open of a FIFO never returns to reach this check.
    """
    descriptor = os.open(path, flags, _FILE_MODE)
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise OSError(
                errno.EINVAL,
                f"audit path {path} is not a regular file; refusing to open it",
            )
    except BaseException:
        os.close(descriptor)
        raise
    return descriptor


def _restrict_lock_to_owner(descriptor: int, path: Path) -> None:
    """Make the open chain lock usable by its owner alone, or refuse it.

    ``flock`` keys on the open file description and not on the access mode, so
    **whoever can open the lock file for reading can hold ``LOCK_EX`` on it**,
    and the writer's acquire is blocking by design. Measured with two
    unprivileged users, the chain's directory traversable (``0o755``) and the
    lock at ``0o644``: the second user held ``LOCK_EX`` through an ``O_RDONLY``
    open and the owner's ``record()`` was still blocked when the measurement
    gave up, returning the instant the holder was killed. A gated action whose
    record cannot be written does not run, so that is a denial of every action
    gated on the chain, by a user with no write access to anything. With the
    lock at the ``0o600`` this module creates it with, or the directory at
    ``0o700``, the same open failed ``EACCES`` and the record took its usual
    time.

    Two refusals close it, both on the **descriptor** — ``fstat`` and
    ``fchmod`` resolve no path, so what is checked and narrowed is the inode
    then locked:

    * **A lock this process does not own is refused**, ``EPERM``. Its owner
      can widen it again whenever they like, so narrowing it would be a claim
      the code cannot keep; and one planted before the chain's first record,
      in a directory another user can write, is exactly that case. It applies
      to root as well: whatever root creates beside another account's chain
      (a signature or checkpoint sidecar, the segment after a rotation) is a
      root-owned ``0o600`` file that account can no longer read, so the
      refusal names a mistake rather than obstructing a working arrangement.
    * **Group and other bits are removed**, the owner's bits left as found
      (a ``0o400`` lock still opens ``O_RDONLY`` and is not widened).

    This is the one place the module narrows a pre-existing mode, and the
    posture stated beside :data:`_FILE_MODE` still holds for the chain, its
    archives and its sidecars. The lock differs in kind: it holds no evidence,
    so its mode is not a reading scheme an operator chose — it is only the
    list of who may stall the writer. **The cost, named:** an operator who
    widened the lock so that a second account could take the verifier's shared
    lock has that undone by the next record, and that account's
    ``verify_report`` then fails ``EACCES`` — as it already does against a
    lock this module created.

    **What this does not do.** It cannot evict a descriptor opened while the
    lock was still wide: that holder keeps its open file description whatever
    the mode becomes, and the acquire still waits on it (``lslocks`` names the
    process). Called by the writer only — a reader must modify nothing, so
    :meth:`AuditLogger._shared` neither narrows nor refuses.

    Raises ``OSError`` (``PermissionError``), which every caller of
    :meth:`AuditLogger.record` already handles as "the record was not written".
    """
    status = os.fstat(descriptor)
    effective = os.geteuid()
    if status.st_uid != effective:
        raise PermissionError(
            errno.EPERM,
            f"audit lock {path} is owned by uid {status.st_uid}, not by this process "
            f"(uid {effective}); refusing to wait on a lock its owner can hold",
        )
    mode = stat.S_IMODE(status.st_mode)
    if mode & ~_LOCK_OWNER_BITS:
        os.fchmod(descriptor, mode & _LOCK_OWNER_BITS)


#: Where a wait on a chain lock is reported. A process log and not the chain:
#: the chain is the thing the waiter cannot write. With no handler configured,
#: ``logging`` prints a warning to stderr, which is where the scheduled CLIs'
#: operators already look.
_LOCK_LOG = logging.getLogger("ianua.audit.lock")

#: How long a wait on a chain lock lasts before it is reported, and how often
#: the report repeats while the wait goes on. The wait itself has no limit.
#: Chosen from measurement, recorded in ``DESIGN.md`` §11 (2026-12-06): the
#: longest legitimate hold is a verifier reading the whole chain under the
#: shared lock, and the first value has to sit above that for a chain of a
#: realistic length or every scheduled verification would be reported.
SLOW_LOCK_WARNING_SECONDS = 10.0
SLOW_LOCK_REPEAT_SECONDS = 60.0

#: How often a reader with a deadline retries the shared lock.
_SHARED_LOCK_POLL_SECONDS = 0.05


#: The file a writer leaves beside its chain while it has been waiting on the
#: lock for longer than :data:`SLOW_LOCK_WARNING_SECONDS`, so that something
#: other than a process log can see the wait: ``sli`` reads these on its
#: schedule. Named ``.waiting.<lock name>.<pid>.<thread id>``. The leading
#: ``.waiting.`` is what keeps it out of the chain's *family*: every rule in
#: this module and in ``scripts/run_backup.py`` that decides what belongs to a
#: chain keys on names that start with the chain's own name, and this does not.
WAIT_MARKER_PREFIX = ".waiting."

#: The most a marker's content may be. It holds one small JSON object.
_WAIT_MARKER_MAX_BYTES = 512

#: The most directory entries :meth:`AuditLogger.waiting_writers` will read.
_WAIT_MARKER_SCAN_CAP = 4096


@dataclass(frozen=True)
class WaitingWriter:
    """One writer that has been waiting on a chain's lock for a reportable time.

    ``since`` is when its wait began, in seconds since the epoch by that
    process's clock, or ``None`` when the marker says nothing usable. The
    writer is known to be alive and waiting either way: that comes from the
    lock it holds on its marker, not from the marker's content.
    """

    pid: int
    since: float | None


def _wait_marker_path(lock_path: Path) -> Path:
    """This thread's marker for a wait on ``lock_path``."""
    return lock_path.with_name(
        f"{WAIT_MARKER_PREFIX}{lock_path.name}.{os.getpid()}.{threading.get_native_id()}"
    )


def _post_wait_marker(marker: Path, since: float) -> int | None:
    """Create ``marker`` and hold an exclusive lock on it; return its descriptor.

    **The lock is the signal, and the file is only where to find it.** A
    marker says "a writer is waiting" for exactly as long as that writer holds
    ``LOCK_EX`` on it, and the kernel drops the lock when the process dies. So
    a writer killed in the middle of its wait leaves a file that anyone can
    lock, which reads as stale, and nothing has to guess from a pid whether
    its owner still exists.

    Created ``O_EXCL`` after removing whatever was at the name, so the
    descriptor is on an inode this call made: the name is this process's and
    thread's own, and anything already there is left over from a dead one
    that had the same ids. Owner-only, like every other file here.

    Returns ``None`` when the marker cannot be posted. The wait goes ahead
    regardless: the chain lock is the control, the warning in the log is the
    first report, and this is the second.
    """
    try:
        with contextlib.suppress(FileNotFoundError):
            marker.unlink()
        descriptor = os.open(
            marker, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, _FILE_MODE
        )
    except OSError:
        return None
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        os.write(descriptor, json.dumps({"pid": os.getpid(), "since": since}).encode("ascii"))
    except OSError:
        _withdraw_wait_marker(marker, descriptor)
        return None
    return descriptor


def _withdraw_wait_marker(marker: Path, descriptor: int) -> None:
    """Remove ``marker`` and release its lock. Never raises."""
    with contextlib.suppress(OSError):
        marker.unlink()
    with contextlib.suppress(OSError):
        os.close(descriptor)


def _read_wait_marker(directory_fd: int, name: str, pid: int) -> WaitingWriter | None:
    """The live writer behind one marker, or ``None`` when the marker is stale.

    Stale means nobody holds its lock: the writer finished between the
    directory listing and this open, or died while waiting. Opened relative to
    the directory descriptor with ``O_NOFOLLOW`` and required to be a regular
    file, like every other open in this module. Raises ``OSError`` for a
    marker that cannot be inspected, which the caller reports and does not
    read as "nobody is waiting".
    """
    try:
        descriptor = os.open(name, _READ_OPEN_FLAGS, dir_fd=directory_fd)
    except FileNotFoundError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise OSError(errno.EINVAL, f"audit wait marker {name} is not a regular file")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            raw = os.read(descriptor, _WAIT_MARKER_MAX_BYTES + 1)
        else:
            return None
    finally:
        os.close(descriptor)
    since: float | None = None
    if len(raw) <= _WAIT_MARKER_MAX_BYTES:
        with contextlib.suppress(ValueError):
            content = json.loads(raw)
            value = content.get("since") if isinstance(content, dict) else None
            if (
                isinstance(value, int | float)
                and not isinstance(value, bool)
                and math.isfinite(value)
            ):
                since = float(value)
    return WaitingWriter(pid=pid, since=since)


def _flock_reporting_a_slow_wait(
    descriptor: int, operation: int, path: Path, *, post_marker: bool = False
) -> None:
    """Take ``operation`` on ``descriptor``, waiting without limit, and say so if it is slow.

    The wait stays unbounded for the reason :meth:`AuditLogger._exclusive`
    gives: a deadline would refuse records that a wait would have written. What
    an unbounded wait lacked was any sign of itself — a writer behind a stuck
    holder was a process that printed nothing. This keeps the wait and adds
    the sign.

    The lock is tried without blocking first, so the uncontended call starts
    no thread. Only when it is held does a watcher thread start, and then this
    thread makes the **same blocking** ``flock`` as before. A retry loop was
    the alternative and was refused: a waiter that polls has left the kernel's
    wait queue and takes the lock only if a retry happens to land while it is
    free. The watcher logs after :data:`SLOW_LOCK_WARNING_SECONDS` and every
    :data:`SLOW_LOCK_REPEAT_SECONDS` after that; an acquire that was reported
    as slow is reported again when it completes, so the log shows the wait end.

    **What the report cannot say.** ``flock`` does not name its holder, and
    finding one means reading ``/proc/locks`` or running ``lslocks`` or
    ``lsof``, which this module does not do (no subprocess). The message names
    the lock file and those commands instead.

    **A writer also leaves a marker**, when ``post_marker`` is set: a file
    beside the chain, posted with the first warning and removed when the wait
    ends, which :meth:`AuditLogger.waiting_writers` reads. A process log is
    read by whoever is looking at that process; the marker is what lets the
    scheduled SLI report see a stalled writer. Readers do not post one: a
    reader's contract is that it creates nothing, and
    ``tests/security/test_sli_hardening.py`` holds it to that.

    If the watcher cannot be started the wait goes ahead unreported: the lock
    is the control and the report is not. Raises ``OSError`` exactly as
    ``fcntl.flock`` does.
    """
    try:
        fcntl.flock(descriptor, operation | fcntl.LOCK_NB)
    except BlockingIOError:
        pass
    else:
        return

    started = time.monotonic()
    started_wall = time.time()
    acquired = threading.Event()
    reported = threading.Event()
    marker = _wait_marker_path(path)
    posted: list[int] = []

    def watch() -> None:
        delay = SLOW_LOCK_WARNING_SECONDS
        while not acquired.wait(delay):
            if post_marker and not reported.is_set():
                marker_fd = _post_wait_marker(marker, started_wall)
                if marker_fd is not None:
                    posted.append(marker_fd)
            reported.set()
            _LOCK_LOG.warning(
                "audit lock %r has been held by another process for %.0fs and pid %d is "
                "still waiting to take it; nothing gated on this chain can proceed until "
                "it is released (find the holder with `lslocks` on Linux or `lsof` on the "
                "lock file)",
                str(path),
                time.monotonic() - started,
                os.getpid(),
            )
            delay = SLOW_LOCK_REPEAT_SECONDS

    watcher = threading.Thread(target=watch, name="audit-lock-watch", daemon=True)
    watching = True
    try:
        watcher.start()
    except RuntimeError:
        watching = False
    try:
        fcntl.flock(descriptor, operation)
    finally:
        acquired.set()
        if watching:
            watcher.join()
        for marker_fd in posted:
            _withdraw_wait_marker(marker, marker_fd)
    if reported.is_set():
        _LOCK_LOG.warning(
            "audit lock %r was taken by pid %d after waiting %.0fs",
            str(path),
            os.getpid(),
            time.monotonic() - started,
        )


def _flock_shared_within(descriptor: int, path: Path, timeout: float) -> None:
    """Take a shared lock on ``descriptor``, or raise ``TimeoutError`` after ``timeout`` seconds.

    For a reader that must come back with an answer, which is the one case a
    deadline costs nothing: a writer's deadline would refuse a record, while a
    reader's refuses only its own report, and "this chain could not be read
    because its lock is held" is a report. ``scripts/report_sli.py`` is that
    reader. Measured before this existed, an exclusive holder that never
    released left the report waiting with it, so the one tool meant to say the
    platform was stalled said nothing.

    Polls, which :func:`_flock_reporting_a_slow_wait` refuses to do for a
    writer. A poller can lose the lock to other arrivals, and here that ends
    as a timeout the caller reports, not as a writer waiting for ever.
    ``TimeoutError`` is an ``OSError``, so callers that handle an unreadable
    chain already handle this.
    """
    deadline = time.monotonic() + timeout
    while True:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise TimeoutError(
                    errno.ETIMEDOUT,
                    f"audit lock {path} was still held exclusively after {timeout:g}s; "
                    "the chain was not read",
                ) from None
            time.sleep(_SHARED_LOCK_POLL_SECONDS)
        else:
            return


def _opener_owner_only(path: str, flags: int) -> int:
    """``open()`` opener: create files 0o600, and open nothing but a regular file.

    Every ``open()`` in this module goes through here or
    :func:`_read_regular_text`, so the guard the lock has holds at the chain
    and its sidecars too — a FIFO, directory, device, socket or symlink at any
    of those names is refused instead of blocked on or followed.
    """
    return _open_regular_descriptor(Path(path), flags | _NO_BLOCK_NO_FOLLOW)


def _read_regular_text(path: Path) -> str:
    """Read ``path`` whole, refusing anything that is not a regular file.

    ``Path.read_text`` opens with neither ``O_NONBLOCK`` nor ``O_NOFOLLOW``, so
    a FIFO where a chain artifact should be blocked its reader for ever —
    measured, at ``audit.log`` (under the writer's ``LOCK_EX``) and at
    ``audit.log.sig`` (under the verifier's ``LOCK_SH``); see
    :data:`_NO_BLOCK_NO_FOLLOW`. Raises ``OSError`` — ``FileNotFoundError``
    included — for every refusal; callers map it to the fallback or the verdict
    they already have for an absent or unreadable file.
    """
    with open(_open_regular_descriptor(path, _READ_OPEN_FLAGS), encoding="utf-8") as handle:
        return handle.read()


def _write_text_owner_only(path: Path, text: str) -> None:
    """Replace ``path`` with ``text`` atomically, owner-read/write only.

    Written to a temporary file in the same directory and ``os.replace``d, so a
    reader never observes a half-written sidecar. It used to be a plain
    ``open(path, "w")``, which truncates first — and the signature sidecar is
    read by :meth:`AuditLogger.verify_report` on a cadence. Measured on an
    intact chain with **one** writer and one reader: 151 of 606 verifications
    reported the chain broken (137 ``malformed``, 14 ``stale``) with no defect
    present at all, which the ``audit-chains-intact`` objective grades against
    a target of 1.0 every five minutes.

    The lock in :meth:`AuditLogger.record` does not help here: the reader holds
    no lock and the window is inside a single writer's own call. Atomicity is
    the fix, and ``Path.replace`` is atomic within a filesystem — the temporary
    file is created beside the target for exactly that reason.
    """
    _commit_staged(_stage_text_owner_only(path, text), path)


def _stage_text_owner_only(path: Path, text: str) -> Path:
    """Write ``text`` to ``path``'s scratch file, owner-only; return it for the commit.

    Split from :func:`_commit_staged` so :meth:`AuditLogger._record_locked` can
    take every step that can fail for want of disk, inodes or a writable name
    *before* the one write it cannot undo — the chain append — and leave only a
    same-directory rename after it. Review measured the two steps the other
    way round: a full 64 KiB tmpfs appended records 178, 179 and 180 and then
    raised ``ENOSPC`` from the sidecar, so three failed calls left three
    unsigned entries; a directory planted at either sidecar name did the same.

    The scratch name is unlinked and then opened ``"x"`` (``O_CREAT | O_EXCL``),
    so the descriptor written is on an inode this call created: a symlink or a
    hard link planted there no longer has its target overwritten with the
    sidecar JSON (measured by review). Unlinking a directory raises, so one at
    the scratch name is refused here. ``path`` is checked not to be a
    directory — the one object ``os.replace`` cannot replace with a file —
    which is a check and not a guarantee: one planted between here and the
    commit still fails the rename, after the append.
    """
    directory = path.parent
    directory.mkdir(mode=_DIR_MODE, parents=True, exist_ok=True)
    if path.is_dir() and not path.is_symlink():
        raise IsADirectoryError(errno.EISDIR, f"{path} is a directory; a sidecar cannot replace it")
    temporary = directory / f".{path.name}.tmp"
    with contextlib.suppress(FileNotFoundError):
        temporary.unlink()  # removes a planted link itself, never what it points at
    try:
        with open(temporary, "x", encoding="utf-8", opener=_opener_owner_only) as fh:
            fh.write(text)
    except BaseException:
        with contextlib.suppress(OSError):
            temporary.unlink()
        raise
    return temporary


def _commit_staged(temporary: Path, path: Path) -> None:
    """Move a staged scratch file over ``path`` atomically; unlink it on failure."""
    try:
        temporary.replace(path)  # atomic within a filesystem
    except BaseException:
        with contextlib.suppress(OSError):
            temporary.unlink()
        raise


#: The field separator in the hash preimage below. Named because it is
#: load-bearing: the join is *unescaped*, so a value containing this character
#: shifts where one field ends and the next begins. Two records with different
#: meanings then produce the same preimage — a ``deny`` record can be made to
#: hash identically to an ``allow`` record. :func:`reject_delimiter` is what
#: prevents that, and ``tests/security/test_audit_field_delimiter.py``
#: demonstrates the collision it closes.
AUDIT_FIELD_DELIMITER = "|"


class AuditFieldError(ValueError):
    """A field value would corrupt the hash preimage.

    A :class:`ValueError` subclass because every other guard in this module
    raises ``ValueError``; the subclass lets a caller catch this case
    specifically without breaking existing handlers.

    Fails closed rather than escaping or truncating: a record that cannot be
    hashed unambiguously must not be written at all, because the whole value
    of the chain is that a stored record means exactly one thing. Callers that
    carry attacker-influenced text into a field are expected to escape it
    *before* calling :meth:`AuditLogger.record` — see
    ``containment._record_outcome`` — so this is a backstop, not the first
    line of defence.
    """


def reject_delimiter(**fields: str) -> None:
    """Raise :class:`AuditFieldError` if any field carries the delimiter.

    Checked for every hashed field, not just the caller-supplied ones: the
    forgery works whichever field holds the stray character, so excluding any
    field from the check would leave the hole open through that field.
    """
    for name, value in fields.items():
        if AUDIT_FIELD_DELIMITER in value:
            raise AuditFieldError(
                f"audit field {name!r} contains the preimage delimiter "
                f"{AUDIT_FIELD_DELIMITER!r}, which would make this record "
                f"hash-ambiguous with a differently-meaning one: {value!r}"
            )


def escape_delimiter(value: str) -> str:
    """Render attacker-influenced text safe for a hashed field.

    For *descriptive* fields only — an action string or a reason, where the
    value documents what happened rather than asserting who did it. A filename
    may legitimately contain ``|``, and quarantining such a file must not fail:
    ``containment._record_outcome`` writes its record *after* the file has
    moved, so raising there would mean the effect succeeded and the audit
    write did not. Escaping keeps the record writable and unambiguous.

    Identity fields are **not** escaped. A principal is validated and rejected
    (see ``agents/policies/principal.py``), because silently rewriting who did
    something is not a repair.

    **Percent-encoded, not backslash-escaped.** A ``\\|`` escape still
    *contains* the delimiter, so :func:`reject_delimiter` would refuse it and
    the preimage would stay ambiguous — ``\\|`` is indistinguishable from a
    literal backslash followed by a field break. Percent-encoding removes the
    character entirely while staying reversible and ASCII. ``%`` is encoded
    first, so an input that already contained ``%7C`` cannot be confused with
    an encoded pipe.
    """
    return value.replace("%", "%25").replace(AUDIT_FIELD_DELIMITER, "%7C")


def _compute_hash(
    *,
    seq: int,
    timestamp: str,
    actor: str,
    action: str,
    action_class: str,
    decision: str,
    reason: str,
    prev_hash: str,
) -> str:
    payload = AUDIT_FIELD_DELIMITER.join(
        [str(seq), timestamp, actor, action, action_class, decision, reason, prev_hash]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _last_nonempty_line(text: str) -> str:
    last = ""
    for line in text.splitlines():
        if line.strip():
            last = line
    return last


class AuditLogger:
    """Append security-relevant events to a hash-chained JSONL audit log.

    Optional rotation/retention (both default off, preserving the plain
    append-only behavior):

    * ``max_bytes`` — rotate the active log to a numbered archive once it reaches
      this size, before the next append.
    * ``retain_segments`` — keep at most this many archived segments; older ones
      are pruned, with a tamper-evident ``.checkpoint`` recording what was cut.
    """

    def __init__(
        self,
        path: Path | str,
        *,
        clock: Callable[[], str] | None = None,
        max_bytes: int | None = None,
        retain_segments: int | None = None,
        signing_key: bytes | None = None,
        signer: Signer | None = None,
    ) -> None:
        if max_bytes is not None and max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        if retain_segments is not None and retain_segments < 0:
            raise ValueError("retain_segments must be non-negative")
        if signing_key is not None and signer is not None:
            raise ValueError("pass either signing_key or signer, not both")
        if signing_key is not None and not signing_key:
            raise ValueError("signing_key must be non-empty")
        self.path = Path(path)
        self._clock = clock or _utc_now
        self.max_bytes = max_bytes
        self.retain_segments = retain_segments
        # A ``signing_key`` is sugar for an HMAC signer; ``signer`` allows any
        # scheme (e.g. Ed25519). ``None`` disables signing (default).
        self._signer: Signer | None = (
            signer if signer is not None else (HmacSigner(signing_key) if signing_key else None)
        )
        self._checkpoint_path = self.path.with_name(self.path.name + ".checkpoint")
        self._sig_path = self.path.with_name(self.path.name + ".sig")
        #: Beside the chain, and **not** the chain itself. A lock on the log's
        #: own descriptor stops excluding the instant ``_rotate`` renames that
        #: inode away: measured, a second writer acquired ``LOCK_EX`` on the new
        #: inode in 0.0 s while the first still held the old one, both wrote the
        #: same ``seq``, and the chain read ``intact=False``. The sidecar is a
        #: file rotation never touches. It is invisible to ``_archive_re``
        #: (``^audit\.log\.(\d+)$``), so ``exists()``, ``verify_report()`` and
        #: the archive accounting are unaffected.
        self._lock_path = self.path.with_name(self.path.name + ".lock")
        self._archive_re = re.compile(rf"^{re.escape(self.path.name)}\.(\d+)$")

    @contextlib.contextmanager
    def _exclusive(self) -> Iterator[None]:
        """Serialise this chain's whole read-modify-write across processes.

        **Blocking, deliberately.** The four scheduled CLIs use
        ``LOCK_EX | LOCK_NB`` and print "skipped" because an overlapping pass is
        expected; dropping an *audit record* is the opposite case — AGENTS.md §3
        requires security-relevant actions to emit evidence, and a fork is
        permanent in a way a wait is not. Measured: after a four-way fork plus
        200 perfectly serial records, ``verify_report().entries`` was 2 of 204,
        because verification stops at the first break — so one fork voids the
        evidentiary weight of everything after it. The cost of waiting instead
        is ~7 µs median on a call that already costs ~98 µs on a fresh chain,
        and ``flock`` has no stale-lock failure mode: the kernel releases it
        when the holder dies.

        Created lazily, by the caller that needs it, and never in ``__init__``.
        Four call sites construct an ``AuditLogger`` purely to read
        (``sli/indicators.py``, ``scripts/audit_verify.py``,
        ``compliance/evidence.py``, ``scripts/run_backup.py``), and
        ``tests/security/test_sli_hardening.py`` asserts that a measurement
        creates nothing — eager creation costs seven tests instead of one.

        Not reentrant: ``flock`` is scoped to the open file description, so a
        second ``open()`` of this path in the same process blocks forever. No
        method holding this may call another that takes it.

        **The lock is the owner's alone, and that is enforced before the
        wait.** A pre-existing lock wider than ``0o600`` used to be left as
        found, which let any local user who could open it hold ``LOCK_EX``
        through a read-only descriptor and block this for as long as they
        liked; :func:`_restrict_lock_to_owner` now removes its group and other
        bits and refuses one this process does not own, as
        ``scripts/_locking.py`` narrows on every open. The *directory's* mode
        is still left as found: with the lock owner-only it no longer decides
        who can take the lock, and narrowing it would change who can read the
        evidence, which is the operator's scheme and not this module's.

        **Still unbounded, and the bound was weighed.** A deadline would turn
        a wait into a refused record, which is the right answer before a gated
        action and the wrong one after it: several callers record what already
        happened, and a verifier legitimately holding the shared lock over a
        long chain would then cost that evidence instead of delaying it. What
        can still hold this after the owner-only rule is this account, root,
        and a descriptor opened while the lock was wide. A wait that outlasts
        :data:`SLOW_LOCK_WARNING_SECONDS` is reported to the process log and
        goes on waiting: see :func:`_flock_reporting_a_slow_wait`.
        """
        self._lock_path.parent.mkdir(mode=_DIR_MODE, parents=True, exist_ok=True)
        descriptor = _open_regular_descriptor(self._lock_path, _LOCK_OPEN_FLAGS)
        try:
            _restrict_lock_to_owner(descriptor, self._lock_path)
            _flock_reporting_a_slow_wait(
                descriptor, fcntl.LOCK_EX, self._lock_path, post_marker=True
            )
            try:
                yield
            finally:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)

    @contextlib.contextmanager
    def _shared(self, lock_timeout: float | None = None) -> Iterator[None]:
        """Read the chain and its signature as one pair, when a lock exists.

        Shared, not exclusive, so concurrent readers never serialise against
        each other — only against a writer mid-append.

        **Never creates the lock file.** Four call sites build an
        ``AuditLogger`` purely to read, and
        ``tests/security/test_sli_hardening.py`` asserts a measurement creates
        nothing; a reader that materialised a lock would break that and would
        also make ``exists()`` answer differently on a bare path. With no lock
        present there is by definition no writer holding one, so proceeding
        unsynchronised is the correct reading rather than a fallback.

        What this buys, measured on an intact chain with one writer and one
        reader. Making the sidecar writes atomic removed every ``malformed``
        verdict (137 → 0) but left 130 ``stale`` ones: the reader read the
        chain, the writer advanced the head, and then the reader read a
        signature for a head it had not seen. That is a read-side consistency
        problem no write-side lock can fix, and it matters because
        ``audit-chains-intact`` grades these against a target of 1.0 every five
        minutes.
        """
        # ``_is_segment`` rather than ``is_file()``: the latter follows a
        # symlink, and the writer now refuses one, so no writer can be holding
        # a lock through it. The same open flags as the writer, minus
        # ``O_CREAT`` (this must never materialise the file).
        if not self._is_segment(self._lock_path):
            yield
            return
        descriptor = _open_regular_descriptor(self._lock_path, _LOCK_OPEN_FLAGS & ~os.O_CREAT)
        try:
            if lock_timeout is None:
                _flock_reporting_a_slow_wait(descriptor, fcntl.LOCK_SH, self._lock_path)
            else:
                _flock_shared_within(descriptor, self._lock_path, lock_timeout)
            try:
                yield
            finally:
                fcntl.flock(descriptor, fcntl.LOCK_UN)
        finally:
            os.close(descriptor)

    def waiting_writers(self) -> list[WaitingWriter]:
        """Writers that have waited on this chain's lock past the warning threshold.

        Read-only: lists the chain's directory, opens each marker read-only and
        tries a shared lock on it without blocking. A marker nobody holds a
        lock on is stale and is left where it is, not counted and not removed.
        Returns an empty list when the directory does not exist.

        This sees only what a writer posted, so it is silent about a wait
        shorter than :data:`SLOW_LOCK_WARNING_SECONDS`, about a waiting
        *reader*, and about a writer that could not create its marker.

        Raises ``OSError`` when the directory or a marker cannot be inspected,
        including a directory holding more than a few thousand entries. A
        caller must not read that as "nobody is waiting".
        """
        pattern = re.compile(
            rf"^{re.escape(WAIT_MARKER_PREFIX + self._lock_path.name)}\.(\d{{1,10}})\.\d{{1,20}}$"
        )
        try:
            directory = os.open(
                self._lock_path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
            )
        except FileNotFoundError:
            return []
        try:
            names: list[tuple[str, int]] = []
            with os.scandir(directory) as entries:
                for count, entry in enumerate(entries, start=1):
                    if count > _WAIT_MARKER_SCAN_CAP:
                        raise OSError(
                            errno.EOVERFLOW,
                            f"{self._lock_path.parent} holds more than "
                            f"{_WAIT_MARKER_SCAN_CAP} entries; its wait markers were not read",
                        )
                    match = pattern.match(entry.name)
                    if match:
                        names.append((entry.name, int(match.group(1))))
            found = [_read_wait_marker(directory, name, pid) for name, pid in sorted(names)]
        finally:
            os.close(directory)
        return [writer for writer in found if writer is not None]

    def reading(self) -> contextlib.AbstractContextManager[None]:
        """Hold the chain still for a reader outside this class.

        The shared lock :meth:`verify_report` takes, for a caller that must
        read the chain and its sidecars as one consistent set:
        ``scripts/run_backup.py``'s take, which copied ``audit.log`` and
        ``audit.log.sig`` as two separate reads. Measured, a record landing
        between them, which became possible once ``--verify`` stopped
        sharing the take's lock, left a backup whose head signature was stale
        and which could never pass ``--verify`` or the promotion gate (found by
        independent review). Blocking, like the writer's lock, and it never
        creates the lock file. Do not call :meth:`record` on the same chain
        while holding it: the lock is not reentrant.
        """
        return self._shared()

    # ---------------------------------------------------------------- segments
    @staticmethod
    def _is_segment(path: Path) -> bool:
        """True iff ``path`` could be a chain segment: a real, regular file.

        **A chain is made of files, and this is the only thing that said so.**
        Every discovery below used :meth:`Path.exists`, which is true of a
        *directory* — and :meth:`apply_retention` acts on what it discovers.
        Measured on the version of this file before this check existed: a
        mistyped ``--log /srv/ianua/data/pipeline`` (one path component short
        of ``…/pipeline/audit.log``) made ``_rotate`` **rename the whole
        subsystem directory** to ``pipeline.1``, carrying the audit chain and
        the pipeline cursor with it, and reported ``{"rotated": true,
        "archives": 1}`` at exit ``0``. ``--log …/data`` renamed the entire
        lab-data root — event store included — the same way. The run after
        that tracebacked out of ``_prune``'s ``unlink()`` with exit 1, so an
        operator learns of it only once the damage is a commit behind them.

        ``is_symlink()`` is excluded as well, which is the discipline §5 of the
        charter already states for the log files ``collect/`` reads: a link at
        the chain means the chain is not where it is believed to be. The
        append never consults this predicate; it is guarded on its own
        descriptor instead (:func:`_opener_owner_only`), so a symlink or a
        non-file at the chain path is refused there the way the lock refuses one.
        """
        return path.is_file() and not path.is_symlink()

    def _archive_paths(self) -> list[Path]:
        """Archived segments, oldest → newest (ascending numeric suffix)."""
        parent = self.path.parent
        if not parent.is_dir():
            return []
        indexed: list[tuple[int, Path]] = []
        for child in parent.iterdir():
            m = self._archive_re.match(child.name)
            if m and self._is_segment(child):
                indexed.append((int(m.group(1)), child))
        return [p for _, p in sorted(indexed)]

    def _segments_in_order(self) -> list[Path]:
        """All chain segments oldest → newest: archives then the active log."""
        segments = self._archive_paths()
        if self._is_segment(self.path):
            segments.append(self.path)
        return segments

    def exists(self) -> bool:
        """True iff any trace of the log exists on disk, as a chain.

        Checks the active file, archived segments, and the retention
        checkpoint — each of which must be a regular, non-symlink file (see
        :meth:`_is_segment`). Lets a verifier distinguish a wrong/missing path
        (nothing was ever logged here — a monitor must fail closed) from a
        legitimately empty existing log, and refuses to call a *directory* a
        log, which is what made rotation rename one.
        """
        return bool(self._segments_in_order()) or self._is_segment(self._checkpoint_path)

    def _last_event(self, segment: Path) -> AuditEvent | None:
        """The last entry of ``segment``; ``None`` if it is absent or empty.

        Raises ``ValueError`` for an unterminated final line, before parsing it.
        The writer ends every entry with ``\\n``, so a non-empty segment ending
        in anything else holds a write that did not finish. Parsing the line
        instead refused only a cut that broke the JSON: measured on a 64 KiB
        tmpfs, a ``write(2)`` cut landing exactly on the newline left a
        *complete* entry, the head read accepted it, and the first ``record()``
        after space was freed returned success while gluing its line onto it —
        ``malformed entry`` at that line, and every record after it refused.
        Nothing is rewritten; an operator truncates the segment.
        """
        try:
            text = _read_regular_text(segment)
        except FileNotFoundError:
            return None
        if text and not text.endswith("\n"):
            raise ValueError(
                f"unterminated final line at {segment.name}:{len(text.splitlines())}; "
                "refusing to append after a write that did not finish"
            )
        line = _last_nonempty_line(text)
        if not line:
            return None
        return AuditEvent(**json.loads(line))

    def _last(self) -> tuple[int, str]:
        """``(last_seq, last_entry_hash)`` across segments, or ``(-1, genesis)``.

        Falls back from the active log to the newest archive so the chain
        continues seamlessly after a rotation (when the active log is empty).
        """
        for segment in (self.path, *reversed(self._archive_paths())):
            event = self._last_event(segment)
            if event is not None:
                return event.seq, event.entry_hash
        return -1, _GENESIS_HASH

    # ---------------------------------------------------------------- checkpoint
    def _read_checkpoint(self) -> tuple[int, str] | None:
        if not self._is_segment(self._checkpoint_path):
            return None
        data = json.loads(_read_regular_text(self._checkpoint_path))
        return int(data["pruned_through_seq"]), str(data["pruned_through_hash"])

    def _write_checkpoint(self, seq: int, entry_hash: str) -> None:
        _write_text_owner_only(
            self._checkpoint_path,
            json.dumps({"pruned_through_seq": seq, "pruned_through_hash": entry_hash}),
        )

    # ---------------------------------------------------------------- rotation
    def _rotate(self) -> None:
        """Archive the active log to the next numbered segment and prune."""
        indices = [
            int(m.group(1)) for p in self._archive_paths() if (m := self._archive_re.match(p.name))
        ]
        next_index = max(indices) + 1 if indices else 1
        self.path.rename(self.path.with_name(f"{self.path.name}.{next_index}"))
        self._prune()

    def _prune(self) -> None:
        if self.retain_segments is None:
            return
        archives = self._archive_paths()
        while len(archives) > self.retain_segments:
            oldest = archives.pop(0)
            last = self._last_event(oldest)
            if last is not None:
                # Advance the checkpoint to the newest entry being pruned so the
                # oldest retained entry stays anchored to a known hash.
                self._write_checkpoint(last.seq, last.entry_hash)
            oldest.unlink()

    def _should_rotate(self) -> bool:
        # ``_is_segment`` rather than ``exists()``: a directory's ``st_size``
        # is its own block size — 4096 on ext4 — so any ``max_bytes`` below
        # that made a mistyped path "due for rotation".
        return (
            self.max_bytes is not None
            and self._is_segment(self.path)
            and self.path.stat().st_size >= self.max_bytes
        )

    def apply_retention(self) -> dict[str, int | bool]:
        """Apply the size/retention policy on demand (for a scheduled job).

        Rotates the active log if it has reached ``max_bytes``, then prunes
        archived segments beyond ``retain_segments``. Idempotent and safe to run
        repeatedly; it does **not** append an entry, so the chain head — and its
        signature — are unchanged. Returns ``{"rotated": ..., "archives": ...}``.
        """
        self.path.parent.mkdir(mode=_DIR_MODE, parents=True, exist_ok=True)
        if not self._is_segment(self.path) and not self._archive_paths():
            # Nothing here is a chain, so there is nothing to rotate or prune
            # and nothing to serialise — return the no-op answer *without*
            # taking the lock, because taking it would create the lock file.
            # A mistyped path must not materialise artifacts: that is the
            # ``--root ""`` shadow-tree class, it is why ``_should_rotate``
            # tests ``_is_segment`` rather than ``exists()``, and
            # ``tests/security`` asserts this call changes nothing when handed
            # a directory. Found by that test, not by review.
            #
            # Not a fail-open: a writer creating the chain between this check
            # and the return would only mean this pass did nothing, which is
            # what it reports.
            return {"rotated": False, "archives": 0}
        # The same lock ``record`` takes, for the same reason and then one more.
        # ``_rotate`` computes ``max(index) + 1`` and *then* renames, so two
        # concurrent rotations choose the same destination and the second
        # silently replaces a whole archived segment. And two concurrent
        # ``apply_retention`` passes raise an unhandled ``FileNotFoundError``
        # out of that rename, which would give ``audit_maintenance`` an exit
        # code its own contract does not document.
        with self._exclusive():
            rotated = self._should_rotate()
            if rotated:
                self._rotate()  # archives the active log, then prunes
            else:
                self._prune()
            return {"rotated": rotated, "archives": len(self._archive_paths())}

    # ---------------------------------------------------------------- append
    def record(
        self, *, actor: str, action: str, action_class: str, decision: str, reason: str
    ) -> AuditEvent:
        """Append one audit event and return it. Rotates first if configured."""
        reject_delimiter(
            actor=actor,
            action=action,
            action_class=action_class,
            decision=decision,
            reason=reason,
        )
        self.path.parent.mkdir(mode=_DIR_MODE, parents=True, exist_ok=True)
        with self._exclusive():
            return self._record_locked(
                actor=actor,
                action=action,
                action_class=action_class,
                decision=decision,
                reason=reason,
            )

    def _record_locked(
        self, *, actor: str, action: str, action_class: str, decision: str, reason: str
    ) -> AuditEvent:
        """The append itself. Caller holds :meth:`_exclusive`.

        The lock has to span **all** of this, not merely the write. ``_last``
        builds ``(self.path, *reversed(self._archive_paths()))``, so the archive
        list is evaluated *before* the active log is read — and a rotation
        landing in that window makes it fall through to a stale, empty list and
        return ``(-1, genesis)``. Measured, **20 of 20** trials: the next entry
        was written at ``seq=0`` with ``prev_hash`` = genesis, restarting the
        chain, on a single writer. ``scripts/audit_maintenance.py`` rotates and
        takes no lock of its own, so every chain in the platform sits on that
        path, not only the one with two scheduled writers.
        """
        if self._should_rotate():
            self._rotate()
        last_seq, prev_hash = self._last()
        seq = last_seq + 1
        timestamp = self._clock()
        entry_hash = _compute_hash(
            seq=seq,
            timestamp=timestamp,
            actor=actor,
            action=action,
            action_class=action_class,
            decision=decision,
            reason=reason,
            prev_hash=prev_hash,
        )
        event = AuditEvent(
            seq=seq,
            timestamp=timestamp,
            actor=actor,
            action=action,
            action_class=action_class,
            decision=decision,
            reason=reason,
            prev_hash=prev_hash,
            entry_hash=entry_hash,
        )
        # Sign and *stage the sidecar* before appending; commit it after. The
        # signature covers only ``(seq, entry_hash)``, both known here, so
        # signing first changes no byte of what is signed. Measured before the
        # reorder: a verify-only signer appended the entry and THEN raised from
        # ``sign()``; with only the signing moved, a full disk or a directory at
        # a sidecar name still appended and THEN raised from the sidecar write —
        # the same half-written chain one step later, and every retry appended
        # one more entry. Now every other step that can fail for want of space
        # or a writable name fails first; what follows the append is one rename.
        staged: Path | None = None
        if self._signer is not None:
            signature = self._signer.sign(self._head_message(seq, entry_hash))
            if not isinstance(signature, str) or not signature:
                # ``None`` is not "no signer": a signer that returns nothing has
                # failed, and the first fix's ``if signature is not None`` let it
                # append and silently skip the sidecar (measured by review).
                raise TypeError(f"{type(self._signer).__name__}.sign returned no signature")
            staged = self._stage_head_signature(seq, entry_hash, signature)
        try:
            with open(self.path, "a", encoding="utf-8", opener=_opener_owner_only) as fh:
                fh.write(json.dumps(asdict(event)) + "\n")
        except BaseException:
            if staged is not None:
                with contextlib.suppress(OSError):
                    staged.unlink()
            raise
        if staged is not None:
            _commit_staged(staged, self._sig_path)
        return event

    # ---------------------------------------------------------------- signing
    @staticmethod
    def _head_message(seq: int, head_hash: str) -> bytes:
        """The bytes signed over the chain head: ``seq|hash``."""
        return f"{seq}|{head_hash}".encode()

    def _stage_head_signature(self, seq: int, head_hash: str, signature: str) -> Path:
        """Stage a detached, already-computed signature over the chain head.

        The head hash chains over every prior entry, so one signature attests the
        whole log. An attacker without the signing key can recompute a
        self-consistent chain but cannot forge this signature, so tampering is
        detectable by any holder of the (public) key — offline, without trusting
        the file. The scheme (HMAC or Ed25519) is recorded in ``algo``.

        Staged, not written: :meth:`_record_locked` computes the signature and
        calls this *before* the entry is appended, then commits the staged file
        with :func:`_commit_staged` after it, so every step but the append itself
        that can fail for want of disk, inodes or a writable scratch name fails
        before any byte of the chain is written. **What that does not make true
        is "never half-written."** Two things remain.

        The commit is a same-directory ``rename`` after the append. If it fails
        the chain holds the entry and the head is unsigned until the next
        successful record re-signs it. A keyed verifier reports ``stale`` when
        the old sidecar is still in place (a filesystem error on the rename),
        and ``malformed`` — ``missing`` once removed — for a directory planted
        at ``audit.log.sig`` after the staging check, since planting one meant
        removing the old sidecar. An unkeyed reader reports intact, as it does
        for any unsigned head.

        And the append is one ``write(2)``, which a full disk cuts short,
        leaving any prefix of the line: measured on a 64 KiB tmpfs, a cut
        mid-JSON, and a cut landing exactly on the newline — a complete entry
        from a failing call, which the head read used to accept. Both are
        an unterminated final line, which :meth:`_last_event` refuses and
        ``verify_report`` names ``malformed entry … (unterminated line)``, keyed
        or not; every later ``record()`` raises ``ValueError`` and writes 0 bytes
        until an operator truncates the segment to its last newline. Not
        covered, and not measured: an error reported only after the newline
        landed (``close(2)`` on a network filesystem can report one), which
        leaves the commit case's shape — a complete entry, the old sidecar
        ``stale``. Making the append atomic (``posix_fallocate`` first, or
        truncating a torn tail under the lock) decides against the module's
        "never rewrites a segment" posture and is left to the owner.
        """
        if self._signer is None:
            raise ValueError("no signer configured")
        return _stage_text_owner_only(
            self._sig_path,
            json.dumps(
                {
                    "seq": seq,
                    "head_hash": head_hash,
                    "algo": self._signer.algo,
                    "signature": signature,
                }
            ),
        )

    def verify_signature(self) -> bool:
        """True iff the detached head signature is present, valid, and current.

        Requires a ``signer`` (or ``signing_key``). Fails closed: a missing/garbled
        signature, one that does not verify, or one that covers a stale head (i.e.
        the log changed after signing) all return ``False``. With an Ed25519
        verifier this needs only the public key.
        """
        if self._signer is None:
            raise ValueError("verify_signature requires a signer")
        last_seq, head_hash = self._last()
        return self._signature_status(last_seq, head_hash) in {"valid", "empty"}

    def _signature_status(self, head_seq: int, head_hash: str) -> str:
        """Granular status of the detached head signature against a known head.

        Returns ``unsigned`` (no signer configured), ``empty`` (nothing to
        sign), ``missing``, ``malformed`` (garbled — or not a regular file at
        all: a directory, FIFO or symlink where the sidecar should be, which is
        a verdict here rather than an exception or, for the FIFO, a hang),
        ``invalid`` (does not verify), ``stale`` (verifies but covers an older
        head), or ``valid``.
        """
        if self._signer is None:
            return "unsigned"
        if head_seq < 0:
            return "empty"
        try:
            signature_text = _read_regular_text(self._sig_path)
        except FileNotFoundError:
            return "missing"
        except (UnicodeDecodeError, OSError):
            signature_text = ""
        return self._signature_status_from_text(head_seq, head_hash, signature_text)

    def _signature_status_from_text(
        self, head_seq: int, head_hash: str, signature_text: str | None
    ) -> str:
        """Check one captured signature sidecar against a known chain head."""
        if self._signer is None:
            return "unsigned"
        if head_seq < 0:
            return "empty"
        if signature_text is None:
            return "missing"
        try:
            sig = json.loads(signature_text)
            stored_seq = int(sig["seq"])
            stored_hash = str(sig["head_hash"])
            stored_signature = str(sig["signature"])
        except (json.JSONDecodeError, KeyError, ValueError, TypeError):
            return "malformed"
        # The signature must verify AND cover the *current* head.
        message = self._head_message(stored_seq, stored_hash)
        if not self._signer.verify(message, stored_signature):
            return "invalid"
        if stored_seq != head_seq or stored_hash != head_hash:
            return "stale"
        return "valid"

    # ---------------------------------------------------------------- verify
    def verify(self) -> bool:
        """Recompute the chain across all retained segments; True iff intact.

        Thin wrapper over :meth:`verify_report` — identical semantics, boolean
        result. See the report for what "intact" covers (chain continuity,
        checkpoint anchoring, per-entry hashes, and — when a signer is
        configured — a present, valid, current head signature).
        """
        return self.verify_report().intact

    def verify_report(self, *, lock_timeout: float | None = None) -> VerificationReport:
        """Recompute the chain and return a structured diagnosis.

        Verification spans the archived segments (oldest first) and the active
        log as one continuous chain. Without any rotation this is exactly the
        original single-file, genesis-anchored check. With retention, the oldest
        retained entry must continue from the ``.checkpoint`` (seq + hash of the
        last pruned entry); a missing checkpoint means the chain must start at
        genesis. Any gap, edit, reordering, dropped segment, or malformed line
        breaks it — malformed/corrupted entries are a *verdict* (fail-closed
        with a located failure), never an exception.

        When a signer (``signing_key`` or ``signer``) is configured, the
        detached head signature must also be ``valid`` (present, verifying, and
        covering the current head) for the report to be ``intact`` — so a
        recomputed-but-unsigned chain is rejected. On failure, ``failure``
        names the first broken segment, line, and kind of break.

        Takes a *shared* lock while it reads, when one exists — see
        :meth:`_shared`. Without it a reader racing a single writer reported
        the chain broken 22.4% of the time with no defect present.

        The wait for that lock has no limit unless ``lock_timeout`` is given.
        With it, a lock still held exclusively after that many seconds raises
        ``TimeoutError`` (an ``OSError``) and nothing is read: for a caller
        such as the SLI report, which must return even when a writer is stuck.
        """
        if lock_timeout is not None and not (math.isfinite(lock_timeout) and lock_timeout >= 0):
            raise ValueError("lock_timeout must be a finite, non-negative number of seconds")
        with self._shared(lock_timeout):
            return self._verify_report_locked()

    def find_record(
        self, predicate: Callable[[Mapping[str, object]], bool]
    ) -> tuple[VerificationReport, bool]:
        """Verify the chain and search its retained records under one shared lock.

        Verification and lookup use the same captured segment bytes, checkpoint
        and signature. The shared lock also excludes cooperative writers; the
        snapshot keeps an external writer that ignores the lock from swapping a
        different chain between the integrity verdict and lookup. The predicate
        receives each decoded JSON object; callers must still interpret its
        fields as untrusted unless the report's signature is ``valid``.
        """
        with self._shared():
            report, segment_texts = self._verify_snapshot_locked(capture_segments=True)
            if not report.intact:
                return report, False
            for _segment, text in segment_texts:
                for line in text.splitlines():
                    if not line.strip():
                        continue
                    record = json.loads(line)
                    if isinstance(record, dict) and predicate(record):
                        return report, True
            return report, False

    def scan_verified(self, visitor: Callable[[Mapping[str, object]], None]) -> VerificationReport:
        """Verify the chain, then pass every retained record to ``visitor``, under one lock.

        The counterpart of :meth:`find_record` for a reader that must see
        *every* record of the verified snapshot rather than stop at the first
        match: ``compliance/telemetry.py`` counts enforcement decisions, and a
        count taken over bytes other than the ones just verified is not
        evidence of anything. Same guarantees as :meth:`find_record` — one
        shared lock, one captured snapshot of segments, checkpoint and
        signature — and records are visited oldest first, in chain order.

        **On a failed verification ``visitor`` is never called.** That is the
        point of putting the visit inside this method rather than handing the
        caller the bytes: a reader cannot count a tampered chain by forgetting
        to check the verdict, because it never receives a record from one.

        Read-only: writes nothing, creates nothing. The shared lock is held
        while ``visitor`` runs, so it must be cheap and must never call
        :meth:`record` on this chain (the lock is not reentrant). Each record
        is the decoded JSON object exactly as written; treat its fields as
        untrusted unless the report's signature is ``valid``.
        """
        with self._shared():
            report, segment_texts = self._verify_snapshot_locked(capture_segments=True)
            if not report.intact:
                return report
            for _segment, text in segment_texts:
                for line in text.splitlines():
                    if not line.strip():
                        continue
                    record = json.loads(line)
                    if isinstance(record, dict):
                        visitor(record)
            return report

    def _verify_report_locked(self) -> VerificationReport:
        """The verification itself. Caller holds :meth:`_shared` if available."""
        return self._verify_snapshot_locked(capture_segments=False)[0]

    def _verify_snapshot_locked(
        self, *, capture_segments: bool
    ) -> tuple[VerificationReport, list[tuple[Path, str]]]:
        """Verify chain bytes, retaining them only when a caller must search them."""
        segments = self._segments_in_order()
        segment_texts: list[tuple[Path, str]] = []
        try:
            if self._is_segment(self._checkpoint_path):
                checkpoint_data = json.loads(_read_regular_text(self._checkpoint_path))
                checkpoint = (
                    int(checkpoint_data["pruned_through_seq"]),
                    str(checkpoint_data["pruned_through_hash"]),
                )
            else:
                checkpoint = None
        except (json.JSONDecodeError, KeyError, ValueError, TypeError, OSError):
            # A truncated/garbled checkpoint sidecar is diagnosed exactly like a
            # malformed entry: a located fail-closed verdict, never an exception.
            return (
                VerificationReport(
                    intact=False,
                    entries=0,
                    segments=len(segments),
                    head_seq=-1,
                    head_hash=_GENESIS_HASH,
                    checkpoint_seq=None,
                    signature="unchecked",
                    failure=f"malformed checkpoint sidecar at {self._checkpoint_path.name}",
                ),
                segment_texts,
            )
        if checkpoint is None:
            expected_seq, expected_prev = 0, _GENESIS_HASH
            checkpoint_seq: int | None = None
        else:
            checkpoint_seq, prev_hash = checkpoint
            expected_seq, expected_prev = checkpoint_seq + 1, prev_hash

        entries = 0
        head_seq, head_hash = -1, _GENESIS_HASH

        def _report(failure: str | None, signature: str) -> VerificationReport:
            return VerificationReport(
                intact=failure is None and signature in {"valid", "unsigned", "empty"},
                entries=entries,
                segments=len(segments),
                head_seq=head_seq,
                head_hash=head_hash,
                checkpoint_seq=checkpoint_seq,
                signature=signature,
                failure=failure,
            )

        for segment in segments:
            try:
                text = _read_regular_text(segment)
            except (UnicodeDecodeError, OSError):
                # Non-UTF-8 corruption (or an unreadable file) is a located
                # fail-closed verdict, not an exception out of verification.
                return (
                    _report(
                        f"unreadable segment {segment.name} (undecodable or inaccessible)",
                        "unchecked",
                    ),
                    segment_texts,
                )
            if capture_segments:
                segment_texts.append((segment, text))
            lines = text.splitlines()
            # Every entry is written with its "\n", so an unterminated final
            # line is a write that did not finish, whatever it holds — a complete
            # entry included. Checked first, as the head read checks it.
            torn_at = len(lines) if text and not text.endswith("\n") else 0
            for line_no, line in enumerate(lines, start=1):
                where = f"{segment.name}:{line_no}"
                if line_no == torn_at:
                    return (
                        _report(f"malformed entry at {where} (unterminated line)", "unchecked"),
                        segment_texts,
                    )
                if not line.strip():
                    continue
                try:
                    record = json.loads(line)
                    seq = int(record["seq"])
                    prev = str(record["prev_hash"])
                    recomputed = _compute_hash(
                        seq=seq,
                        timestamp=record["timestamp"],
                        actor=record["actor"],
                        action=record["action"],
                        action_class=record["action_class"],
                        decision=record["decision"],
                        reason=record["reason"],
                        prev_hash=prev,
                    )
                    stored_hash = str(record["entry_hash"])
                except (json.JSONDecodeError, KeyError, ValueError, TypeError):
                    # Corruption is tampering until proven otherwise: locate it,
                    # fail closed, never raise out of verification. The head
                    # signature is not consulted past a break ("unchecked").
                    return _report(f"malformed entry at {where}", "unchecked"), segment_texts
                if seq != expected_seq or prev != expected_prev:
                    return _report(
                        f"chain break at {where}: expected seq {expected_seq} "
                        f"continuing from {expected_prev[:12]}…, found seq {seq} "
                        f"with prev {prev[:12]}…",
                        "unchecked",
                    ), segment_texts
                if recomputed != stored_hash:
                    return (
                        _report(f"entry hash mismatch at {where} (seq {seq})", "unchecked"),
                        segment_texts,
                    )
                entries += 1
                head_seq, head_hash = seq, stored_hash
                expected_prev = stored_hash
                expected_seq += 1

        signature_text: str | None = None
        if self._signer is not None:
            try:
                signature_text = _read_regular_text(self._sig_path)
            except FileNotFoundError:
                pass
            except (UnicodeDecodeError, OSError):
                signature_text = ""
        if entries == 0:
            # Empty (or fully pruned) log: trivially intact; nothing to sign.
            signature = "empty" if self._signer is not None else "unsigned"
            return _report(None, signature), segment_texts

        signature = self._signature_status_from_text(head_seq, head_hash, signature_text)
        if self._signer is not None and signature != "valid":
            return _report(f"head signature {signature}", signature), segment_texts
        return _report(None, signature), segment_texts
