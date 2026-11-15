# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0
"""End-to-end local export -> validated snapshot -> dashboard reader tests."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from dashboard.live_analytics import domain_counts, load_events, load_snapshot
from scripts.publish_analytics import main, publish
from scripts.run_collector import main as run_collector

NOW = datetime(2026, 11, 13, 12, tzinfo=UTC)
HEADER = (
    "department,month,clicks,source_timestamp,data_owner,"
    "reporting_period_start,reporting_period_end,source_system\n"
)
GOOD = "IT,2026-11,3,2026-11-13T11:00:00Z,security,2026-11-01,2026-11-13,authorized-lab\n"


def _source(root: Path, text: str) -> Path:
    """Create an explicitly declared local export in a private lab directory."""
    directory = root / "data" / "imports"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "phishing.csv"
    path.write_text(text, encoding="utf-8")
    return path


def test_end_to_end_publish_and_dashboard_read(tmp_path: Path) -> None:
    """Validated source is published and read with source provenance intact."""
    _source(tmp_path, HEADER + GOOD)
    assert publish(tmp_path, "phishing", now=NOW) == 1
    rows, status = load_snapshot(tmp_path, "phishing")
    assert status.startswith("snapshot")
    assert rows[0]["clicks"] == "3"
    assert rows[0]["source_system"] == "authorized-lab"


def test_invalid_replacement_preserves_last_valid_snapshot(tmp_path: Path) -> None:
    """Bad source cannot overwrite previously verified evidence."""
    source = _source(tmp_path, HEADER + GOOD)
    publish(tmp_path, "phishing", now=NOW)
    source.write_text(HEADER + GOOD.replace(",3,", ",-4,"), encoding="utf-8")
    with pytest.raises(ValueError, match="quality gate"):
        publish(tmp_path, "phishing", now=NOW)
    rows, _ = load_snapshot(tmp_path, "phishing")
    assert rows[0]["clicks"] == "3"


def test_source_symlink_is_refused(tmp_path: Path) -> None:
    """The publisher must not follow symlinks outside declared imports."""
    source = _source(tmp_path, HEADER + GOOD)
    target = tmp_path / "outside.csv"
    target.write_text(HEADER + GOOD, encoding="utf-8")
    source.unlink()
    source.symlink_to(target)
    with pytest.raises(ValueError, match="unsafe"):
        publish(tmp_path, "phishing", now=NOW)


def test_stale_import_is_refused(tmp_path: Path) -> None:
    """An old source cannot masquerade as a current live feed."""
    _source(tmp_path, HEADER + GOOD.replace("2026-11-13T11:00:00Z", "2026-10-01T11:00:00Z"))
    with pytest.raises(ValueError, match="stale"):
        publish(tmp_path, "phishing", now=NOW)


def test_publish_narrows_an_existing_output_directory(tmp_path: Path) -> None:
    """``mkdir(mode=...)`` cannot narrow a directory that already exists."""
    _source(tmp_path, HEADER + GOOD)
    output = tmp_path / "data" / "analytics"
    output.mkdir(parents=True)
    output.chmod(0o755)
    publish(tmp_path, "phishing", now=NOW)
    assert output.stat().st_mode & 0o777 == 0o700
    assert (output / "phishing.csv").stat().st_mode & 0o777 == 0o600


def test_cli_refusal_exits_one_without_a_traceback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """A refused import is a one-line reason and exit 1, not an uncaught exception."""
    assert main(["phishing", "--root", str(tmp_path)]) == 1
    captured = capsys.readouterr()
    assert captured.err == "publish refused: missing declared import\n"
    assert "Traceback" not in captured.err
    assert not (tmp_path / "data" / "analytics").exists()


def test_cli_success_exits_zero(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """A fresh valid export publishes through the CLI entry point."""
    stamp = datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    _source(tmp_path, HEADER + GOOD.replace("2026-11-13T11:00:00Z", stamp))
    assert main(["phishing", "--root", str(tmp_path)]) == 0
    assert capsys.readouterr().out == "Published 1 validated phishing rows\n"


def test_collector_to_store_to_soc_view_without_duplication(tmp_path: Path) -> None:
    """The runbook's SOC acceptance check: collect, replay, read back once.

    A declared log is collected into a fresh root by the real collector CLI,
    the SOC view reads the events back, and an at-least-once replay of the same
    file adds nothing. Before the first pass the view reports the store as
    unavailable rather than empty, and it never creates one.
    """
    root = tmp_path / "root"
    root.mkdir()
    log = tmp_path / "logs" / "auth.log"
    log.parent.mkdir()
    log.write_text(
        "Nov 13 11:00:01 lab sshd[101]: Failed password for root from 203.0.113.42 port 22 ssh2\n"
        "Nov 13 11:00:02 lab sshd[102]: Failed password for admin from 203.0.113.42 port 22 ssh2\n",
        encoding="utf-8",
    )
    before, status = load_events(root)
    assert (before, status) == ([], "unavailable: event store not initialized")
    assert not (root / "data").exists(), "reading must not initialize a store"

    argv = ["--root", str(root), "--caller", "acceptance", "--source", str(log)]
    assert run_collector([*argv, "--dry-run"]) == 0
    assert load_events(root)[0] == [], "a dry run stores nothing"
    assert run_collector(argv) == 0
    events, status = load_events(root)
    assert status == "connected"
    assert len(events) == 2
    assert sum(domain_counts(events).values()) == 2
    assert all(event["event_id"] and event["ingested_at"] for event in events)

    assert run_collector(argv) == 0, "a replay with nothing appended is a clean pass"
    assert [e["event_id"] for e in load_events(root)[0]] == [e["event_id"] for e in events]
