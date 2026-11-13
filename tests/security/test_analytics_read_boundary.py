# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""Read boundary of the Security Analytics page and its snapshot publisher.

The page refreshes every 15 seconds, so every read it makes runs unattended
and repeatedly. These tests pin that it never reaches the write-capable event
store path, and that a declared snapshot or import is read through one
descriptor that refuses anything but a small regular file.
"""

from __future__ import annotations

import ast
import os
from pathlib import Path

import pytest

import dashboard.live_analytics as live_analytics
from dashboard.live_analytics import load_events, load_snapshot
from scripts.publish_analytics import publish
from store import EventStore

LIVE_ANALYTICS = Path(live_analytics.__file__)


def _declared(root: Path) -> Path:
    folder = root / "data" / "analytics"
    folder.mkdir(parents=True)
    return folder / "phishing.csv"


def test_reader_never_calls_the_write_capable_store_open() -> None:
    """``EventStore.open`` creates, migrates and re-modes; a dashboard must not."""
    tree = ast.parse(LIVE_ANALYTICS.read_text(encoding="utf-8"))
    called = {
        node.func.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "EventStore"
    }
    assert called == {"open_read_only"}


def test_load_events_leaves_the_database_byte_identical(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A refresh reads the existing store without writing or re-moding the database.

    Stated precisely, because the stronger claim is false: a read-only SQLite
    connection to a WAL database still creates the ``-wal`` and ``-shm``
    sidecars when they are absent (measured, and the same for
    ``EventStore.open_read_only`` everywhere it is used). What this asserts is
    that the database file keeps its bytes and mode and nothing else appears.
    """
    with EventStore.open(tmp_path):
        pass
    database = tmp_path / "data" / "events" / "events.sqlite3"
    before = (database.read_bytes(), database.stat().st_mode)

    def _refuse(*_args: object, **_kwargs: object) -> None:
        raise AssertionError("dashboard reached the write-capable store open")

    monkeypatch.setattr(EventStore, "open", _refuse)
    events, status = load_events(tmp_path)
    assert (events, status) == ([], "connected")
    assert (database.read_bytes(), database.stat().st_mode) == before
    names = {path.name for path in database.parent.iterdir()}
    assert names <= {database.name, f"{database.name}-wal", f"{database.name}-shm"}


def test_unsafe_store_is_unavailable_not_a_crash(tmp_path: Path) -> None:
    """A store refusal (``StoreError``, not ``OSError``) must not escape into the page."""
    outside = tmp_path / "outside.sqlite3"
    outside.write_bytes(b"not a database")
    folder = tmp_path / "data" / "events"
    folder.mkdir(parents=True)
    (folder / "events.sqlite3").symlink_to(outside)
    events, status = load_events(tmp_path)
    assert events == []
    assert status.startswith("unavailable: Store")
    assert outside.read_bytes() == b"not a database"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs FIFOs")
def test_fifo_snapshot_is_refused_without_blocking(tmp_path: Path) -> None:
    """``O_NONBLOCK`` lets the open return so the type check can refuse the FIFO."""
    os.mkfifo(_declared(tmp_path))
    rows, status = load_snapshot(tmp_path, "phishing")
    assert rows == []
    assert status == "unavailable: not a regular, singly linked file"


def test_hard_linked_snapshot_is_refused(tmp_path: Path) -> None:
    """A second name for a file outside the folder is a redirect, like a symlink."""
    outside = tmp_path / "outside.csv"
    outside.write_text("secret\nvalue\n", encoding="utf-8")
    _declared(tmp_path).hardlink_to(outside)
    rows, status = load_snapshot(tmp_path, "phishing")
    assert rows == []
    assert status == "unavailable: not a regular, singly linked file"


def test_oversized_snapshot_is_refused(tmp_path: Path) -> None:
    """The byte bound holds for the reader, not only the publisher."""
    path = _declared(tmp_path)
    path.write_bytes(b"a\n" + b"x" * live_analytics.MAX_SNAPSHOT_BYTES)
    rows, status = load_snapshot(tmp_path, "phishing")
    assert rows == []
    assert status == "unavailable: exceeds size limit"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs FIFOs")
def test_publisher_refuses_a_fifo_import(tmp_path: Path) -> None:
    """The publisher reads its import through the same one-descriptor check."""
    folder = tmp_path / "data" / "imports"
    folder.mkdir(parents=True)
    os.mkfifo(folder / "phishing.csv")
    with pytest.raises(ValueError, match="unsafe declared import"):
        publish(tmp_path, "phishing")
    assert not (tmp_path / "data" / "analytics").exists()
