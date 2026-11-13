# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""Read-only dashboard projections; no source mutation or network calls.

The event-store reader is bounded and refuses to create an absent database.
Optional CSV snapshots are restricted to the local gitignored analytics folder.
"""

from __future__ import annotations

import csv
import errno
import io
import os
import sqlite3
import stat
from collections import Counter
from pathlib import Path
from typing import Any

from store import EventStore, Query, StoreError

MAX_EVENTS = 500
MAX_ROWS = 2000
MAX_SNAPSHOT_BYTES = 2_000_000
ANALYTICS_DIR = Path("data") / "analytics"
DATASETS = {
    "phishing": "phishing.csv",
    "vulnerabilities": "vulnerabilities.csv",
    "pci": "pci_evidence.csv",
}

#: One descriptor per declared file, checked by ``fstat``. ``O_NOFOLLOW``
#: refuses a symlink at the leaf, and ``O_NONBLOCK`` stops a FIFO from blocking
#: the open so the type check can refuse it. A separate ``is_symlink()`` or
#: ``lstat()`` before ``open()`` would leave a window in which the leaf could be
#: swapped for a link. This matches ``scripts/run_backup.py::_open_regular``.
_OPEN_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK


class UnsafeSnapshotError(ValueError):
    """A declared file is a symlink, not a regular singly linked file, or too large."""


def read_declared(path: Path, *, max_bytes: int = MAX_SNAPSHOT_BYTES) -> str:
    """Return the UTF-8 text of one declared file, read through a single descriptor.

    Inputs: ``path`` is a caller-built path to a declared filename, never user
    input. Output: the decoded text, at most ``max_bytes`` bytes.

    Security: refuses a symlink at the leaf, a non-regular or multiply linked
    file, and anything over ``max_bytes``. The byte bound is enforced on the
    read itself, not only on ``st_size``, so a file that grows after ``fstat``
    is still refused. Raises ``FileNotFoundError`` when the file is absent,
    ``UnsafeSnapshotError`` for an unsafe file and ``UnicodeDecodeError`` for
    invalid UTF-8.
    """
    try:
        fd = os.open(path, _OPEN_FLAGS)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise UnsafeSnapshotError("symlink refused") from exc
        raise
    try:
        meta = os.fstat(fd)
        if not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1:
            raise UnsafeSnapshotError("not a regular, singly linked file")
        if meta.st_size > max_bytes:
            raise UnsafeSnapshotError("exceeds size limit")
        stream = os.fdopen(fd, "rb")
    except BaseException:
        os.close(fd)
        raise
    with stream:
        data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise UnsafeSnapshotError("exceeds size limit")
    return data.decode("utf-8")


def load_events(root: Path) -> tuple[list[dict[str, Any]], str]:
    """Read a bounded recent event sample, preserving ingestion provenance.

    Opens the store read-only (``EventStore.open_read_only``), so a dashboard
    refresh never creates, migrates, re-modes or writes the evidence database.
    Any store, SQLite or filesystem failure is reported as unavailable rather
    than raised into the page.
    """
    db = root / "data" / "events" / "events.sqlite3"
    if not db.is_file():
        return [], "unavailable: event store not initialized"
    try:
        with EventStore.open_read_only(root) as store:
            events = store.query(Query(limit=MAX_EVENTS))
        return [
            {
                "event_id": item.event_id,
                "ingested_at": item.ingested_at,
                "occurred_at": item.event.timestamp,
                "domain": item.event.source_type,
                "vendor": item.event.vendor,
                "parse_status": item.event.parse_status,
            }
            for item in events
        ], "connected"
    except (OSError, ValueError, RuntimeError, StoreError, sqlite3.Error) as exc:
        return [], f"unavailable: {type(exc).__name__}"


def load_snapshot(root: Path, dataset: str) -> tuple[list[dict[str, str]], str]:
    """Read only a declared CSV in the local analytics directory.

    Missing, oversized or malformed input is explicitly unavailable, never zero.
    The file is read through one descriptor (see ``read_declared``).
    """
    if dataset not in DATASETS:
        raise ValueError("unknown dataset")
    folder = root / ANALYTICS_DIR
    path = folder / DATASETS[dataset]
    if folder.is_symlink():
        return [], "unavailable: symlink refused"
    try:
        text = read_declared(path)
    except FileNotFoundError:
        return [], "unavailable: no authorized data source configured"
    except UnsafeSnapshotError as exc:
        return [], f"unavailable: {exc}"
    except (OSError, UnicodeError):
        return [], "unavailable: unreadable snapshot"
    try:
        reader = csv.DictReader(io.StringIO(text, newline=""))
        if not reader.fieldnames or len(reader.fieldnames) > 40:
            return [], "unavailable: invalid columns"
        rows = []
        for index, row in enumerate(reader):
            if index >= MAX_ROWS:
                return [], "unavailable: snapshot exceeds row limit"
            if None in row or any(value is None for value in row.values()):
                return [], "unavailable: malformed CSV row"
            rows.append(row)
    except csv.Error:
        return [], "unavailable: unreadable snapshot"
    return rows, "snapshot (not live)"


def domain_counts(events: list[dict[str, Any]]) -> dict[str, int]:
    """Count canonical domains without inferring missing telemetry."""
    return dict(sorted(Counter(str(event["domain"]) for event in events).items()))


def numeric_counts(rows: list[dict[str, str]], key: str) -> dict[str, int]:
    """Count values of an explicitly present classification column."""
    return dict(sorted(Counter(row[key] for row in rows if key in row).items()))
