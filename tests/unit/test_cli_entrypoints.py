# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""``cli/``: both entry points run end to end, and say what they did.

The refusals are in ``tests/security/test_cli_input_boundary.py``. These pin the
behaviour an operator relies on when the input is good: what is printed and that
the report is written. That the audit chain lands where ``--audit`` says, under the
caller ``--caller`` names, is ``tests/security/test_model_gate.py``'s to hold.

Every test runs in a temporary working directory, because the orchestrator
writes its report under the working directory's ``data/reports/``. The model
narrative is off (``tests/conftest.py``), so no test reaches a model.
"""

from __future__ import annotations

import argparse
from collections.abc import Callable, Sequence
from pathlib import Path

import pytest

from cli import _input, batch_run_incidents, run_incident

pytestmark = pytest.mark.unit

_SSH = "Failed password for root from 10.0.0.5 port 22 ssh2"
_REPORT = Path("data") / "reports" / "orchestrated_incident.md"

Main = Callable[[Sequence[str] | None], None]


@pytest.fixture(autouse=True)
def _in_tmp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)


def test_run_incident_analyses_a_log_string(capsys: pytest.CaptureFixture[str]) -> None:
    run_incident.main(["--log", _SSH])
    out = capsys.readouterr().out
    assert "SOC AI Workflow Complete" in out
    assert "Event Type:" in out and "Severity:" in out and "MITRE Technique:" in out
    assert "- 10.0.0.5" in out, "the indicator the log carries was not reported"
    assert "# Incident Report" in _REPORT.read_text(encoding="utf-8")


def test_run_incident_analyses_a_log_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log = tmp_path / "one.log"
    log.write_text(_SSH + "\n", encoding="utf-8")
    run_incident.main(["--file", str(log)])
    assert "SOC AI Workflow Complete" in capsys.readouterr().out
    assert _REPORT.is_file()


def test_run_incident_needs_a_log(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        run_incident.main([])
    assert caught.value.code == 2
    assert "Provide either --log or --file" in capsys.readouterr().err
    assert not Path("data").exists()


def test_batch_processes_each_non_empty_line_in_order(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log = tmp_path / "batch.log"
    log.write_text(
        f"{_SSH}\r\n\n   \nAccepted password for alice from 10.0.0.9\n", encoding="utf-8"
    )
    batch_run_incidents.main(["--file", str(log)])
    out = capsys.readouterr().out
    assert "Processing 2 log entries..." in out
    assert out.index("=== Event 1 ===") < out.index("=== Event 2 ===")
    assert f"Log: {_SSH}\n" in out, "a CRLF line ending reached the entry"
    assert "Indicator: 10.0.0.5" in out
    assert out.rstrip().endswith("Batch processing complete.")


def test_batch_of_an_empty_file_processes_nothing_and_completes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log = tmp_path / "empty.log"
    log.write_bytes(b"")
    batch_run_incidents.main(["--file", str(log)])
    out = capsys.readouterr().out
    assert "Processing 0 log entries..." in out and "Batch processing complete." in out


@pytest.mark.parametrize("main", [run_incident.main, batch_run_incidents.main])
def test_an_unusable_policy_bundle_stops_the_run(
    main: Main, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log = tmp_path / "one.log"
    log.write_text(_SSH + "\n", encoding="utf-8")
    with pytest.raises(SystemExit) as caught:
        main(["--file", str(log), "--policy", str(tmp_path / "absent.json")])
    assert caught.value.code == 2
    assert capsys.readouterr().err.startswith("error: ")
    assert not _REPORT.exists(), "a report was written under no policy"


def test_the_context_arguments_default_to_no_caller_and_the_lab_audit_chain() -> None:
    parser = argparse.ArgumentParser()
    _input.add_context_arguments(parser)
    args = parser.parse_args([])
    assert args.caller is None
    assert args.audit == Path("data") / "agents" / "audit.log"


def test_a_file_is_returned_as_read_text_returned_it(tmp_path: Path) -> None:
    """Universal newlines, and nothing else changed: the text is not stripped."""
    log = tmp_path / "mixed.log"
    log.write_bytes("  a\r\nb\rc\n\u00e9\n".encode())
    assert _input.read_log_file(str(log), max_bytes=64) == "  a\nb\nc\n\u00e9\n"
    assert _input.read_log_file(str(log), max_bytes=64) == log.read_text(encoding="utf-8")


def test_a_log_at_exactly_the_limit_is_accepted(tmp_path: Path) -> None:
    text = "x" * _input.MAX_LOG_BYTES
    assert _input.check_log_text(text) is text
    log = tmp_path / "edge.log"
    log.write_text(text, encoding="utf-8")
    assert _input.read_log_file(str(log), max_bytes=_input.MAX_LOG_BYTES) == text
    assert _input.batch_lines(text) == [text]
