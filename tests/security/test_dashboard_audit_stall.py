# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""The dashboard says when a writer is stalled on an audit chain's lock.

``dashboard/audit_stall.py`` turns the wait markers into a notice. A stalled
writer is an error, a marker that cannot be inspected is a warning and never
silence, and a root that has not run yet shows nothing. ``app.py`` needs
Streamlit, so its wiring is pinned by AST: the notice is computed after the
access gate and rendered through ``st.error`` or ``st.warning``.
"""

from __future__ import annotations

import ast
import fcntl
import os
import time
from pathlib import Path

import pytest

from agents.policies.audit import AuditLogger
from dashboard.audit_stall import stalled_writer_notice

_APP = Path(__file__).resolve().parents[2] / "dashboard" / "app.py"
_CHAIN = Path("data") / "pipeline" / "audit.log"
_RECORD = {
    "actor": "t",
    "action": "a",
    "action_class": "read_only",
    "decision": "allow",
    "reason": "r",
}


def _root(tmp_path: Path) -> Path:
    AuditLogger(tmp_path / _CHAIN).record(**_RECORD)
    return tmp_path


def _marker(root: Path) -> Path:
    return (root / _CHAIN).with_name(".waiting.audit.log.lock.4242.1")


@pytest.mark.security
def test_no_notice_on_a_root_that_has_not_run_or_has_no_stalled_writer(tmp_path: Path) -> None:
    assert stalled_writer_notice(tmp_path, time.time()) is None
    assert stalled_writer_notice(_root(tmp_path), time.time()) is None


@pytest.mark.security
def test_a_stalled_writer_is_an_error_naming_the_chain_and_pid(tmp_path: Path) -> None:
    root = _root(tmp_path)
    marker = _marker(root)
    marker.write_text('{"pid": 4242, "since": 1.0}', encoding="ascii")
    descriptor = os.open(marker, os.O_RDONLY)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        notice = stalled_writer_notice(root, 61.0)
    finally:
        os.close(descriptor)

    assert notice is not None and notice.level == "error"
    assert "pid 4242" in notice.text and "60s" in notice.text
    assert "pipeline" in notice.text
    assert stalled_writer_notice(root, 61.0) is None, "a marker nobody holds is stale"


@pytest.mark.security
def test_markers_that_cannot_be_inspected_are_a_warning_not_silence(tmp_path: Path) -> None:
    root = _root(tmp_path)
    os.mkfifo(_marker(root))

    notice = stalled_writer_notice(root, time.time())

    assert notice is not None and notice.level == "warning"
    assert "would not be shown" in notice.text


@pytest.mark.security
def test_the_app_computes_the_notice_after_the_gate_and_renders_it() -> None:
    tree = ast.parse(_APP.read_text(encoding="utf-8"))
    gate = next(
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "enforce"
    )
    calls = [
        node.lineno
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and getattr(node.func, "id", None) == "stalled_writer_notice"
    ]
    assert len(calls) == 1 and calls[0] > gate, (calls, gate)

    rendered = {
        node.func.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and getattr(node.func.value, "id", None) == "st"
        and any(
            isinstance(arg, ast.Attribute) and getattr(arg.value, "id", None) == "_stall"
            for arg in node.args
        )
    }
    assert rendered == {"error", "warning"}, rendered
