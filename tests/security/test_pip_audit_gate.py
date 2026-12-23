# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""The pip-audit gate honours an accepted advisory only while its conditions hold.

``scripts/pip_audit_gate.py`` is the one place an advisory can be accepted, so
these tests treat its ignore list as a control: every way an entry can be
wrong must fail the gate, never widen it and never silently drop it.
"""

from __future__ import annotations

import copy
import json
import re
import sys
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import pytest

from scripts import pip_audit_gate as gate

REPO_ROOT = Path(__file__).resolve().parents[2]
TODAY = date(2026, 12, 23)

ENTRY: dict[str, Any] = {
    "id": "CVE-2026-100001",
    "package": "example_pkg",
    "version": "1.2.3",
    "added": "2026-12-20",
    "expires": "2027-01-10",
    "approved_by": "owner, 2026-12-20",
    "reason": "no fix published; the affected function is unused",
    "guard": "affected_function",
    "remove_when": "a fixed release exists",
}


def _doc(*entries: dict[str, Any]) -> dict[str, Any]:
    return {"schema_version": 1, "ignores": [copy.deepcopy(e) for e in entries]}


def _with(**changes: Any) -> dict[str, Any]:
    entry = copy.deepcopy(ENTRY)
    entry.update(changes)
    return entry


PINS = {"example-pkg": frozenset({"1.2.3"})}


@pytest.mark.security
def test_a_valid_entry_parses_and_is_honoured(tmp_path: Path) -> None:
    (item,) = gate.parse(_doc(ENTRY))
    assert item.package == "example-pkg"  # normalised, so it matches the lock's spelling
    clean = tmp_path / "clean.py"
    clean.write_text("x = 1\n", encoding="utf-8")
    assert gate.problems((item,), PINS, TODAY, (clean,)) == []
    assert gate.audit_argv((item,))[-2:] == ["--ignore-vuln", "CVE-2026-100001"]


@pytest.mark.security
def test_an_empty_list_is_plain_pip_audit() -> None:
    assert gate.parse(_doc()) == ()
    argv = gate.audit_argv(())
    assert argv[:4] == [sys.executable, "-m", "pip_audit", "--disable-pip"]
    assert "--ignore-vuln" not in argv


@pytest.mark.security
@pytest.mark.parametrize(
    "document",
    [
        [],
        {},
        {"schema_version": 1},
        {"schema_version": 2, "ignores": []},
        {"schema_version": True, "ignores": []},
        {"schema_version": 1, "ignores": {}},
        {"schema_version": 1, "ignores": [], "allow_all": True},
        _doc(*[_with(id=f"CVE-2026-10{n:04d}") for n in range(gate.MAX_ENTRIES + 1)]),
        _doc(ENTRY, ENTRY),
        _doc({k: v for k, v in ENTRY.items() if k != "reason"}),
        _doc({**ENTRY, "extra": "x"}),
        _doc(_with(id="*")),
        _doc(_with(id="CVE-2026-100001 --ignore-vuln CVE-2026-100002")),
        _doc(_with(id="--help")),
        _doc(_with(id=7)),
        _doc(_with(package="")),
        _doc(_with(package="../x")),
        _doc(_with(version="*")),
        _doc(_with(reason="   ")),
        _doc(_with(approved_by=None)),
        _doc(_with(guard="x")),
        _doc(_with(guard="has space")),
        _doc(_with(added="2026-13-01")),
        _doc(_with(added="yesterday")),
        _doc(_with(expires="2026-12-20")),  # not after added
        _doc(_with(expires="2026-12-19")),
        _doc(_with(expires="2027-06-01")),  # longer than the maximum lifetime
        {"schema_version": 1, "ignores": ["CVE-2026-100001"]},
    ],
)
def test_a_malformed_list_is_refused_not_repaired(document: object) -> None:
    with pytest.raises(gate.IgnoreListError):
        gate.parse(document)


@pytest.mark.security
def test_the_longest_permitted_lifetime_is_accepted_and_one_day_more_is_not() -> None:
    added = date(2026, 12, 20)
    limit = added + timedelta(days=gate.MAX_LIFETIME_DAYS)
    gate.parse(_doc(_with(expires=limit.isoformat())))
    with pytest.raises(gate.IgnoreListError):
        gate.parse(_doc(_with(expires=(limit + timedelta(days=1)).isoformat())))


@pytest.mark.security
def test_an_entry_stops_working_the_day_after_it_expires() -> None:
    (item,) = gate.parse(_doc(ENTRY))
    assert gate.problems((item,), PINS, item.expires, ()) == []
    (reason,) = gate.problems((item,), PINS, item.expires + timedelta(days=1), ())
    assert "expired" in reason


@pytest.mark.security
def test_an_entry_dated_in_the_future_is_refused() -> None:
    (item,) = gate.parse(_doc(ENTRY))
    (reason,) = gate.problems((item,), PINS, item.added - timedelta(days=1), ())
    assert "future" in reason


@pytest.mark.security
@pytest.mark.parametrize(
    "pins",
    [
        {},  # package no longer locked
        {"example-pkg": frozenset({"1.2.4"})},  # bumped: nobody assessed this version
        {"example-pkg": frozenset({"1.2.3", "1.2.4"})},  # pinned at two versions
    ],
)
def test_an_entry_covers_exactly_the_version_it_names(pins: dict[str, frozenset[str]]) -> None:
    (item,) = gate.parse(_doc(ENTRY))
    (reason,) = gate.problems((item,), pins, TODAY, ())
    assert "does not pin" in reason


@pytest.mark.security
def test_the_guard_fails_the_gate_when_the_tree_uses_the_affected_api(tmp_path: Path) -> None:
    (item,) = gate.parse(_doc(ENTRY))
    user = tmp_path / "user.py"
    user.write_text("from example_pkg import affected_function\n", encoding="utf-8")
    (reason,) = gate.problems((item,), PINS, TODAY, (user,))
    assert "user.py" in reason and "affected_function" in reason
    # The exemption is by exact path, not by name or pattern.
    assert gate.problems((item,), PINS, TODAY, (user,), exempt=frozenset({user})) == []


@pytest.mark.security
def test_an_unreadable_source_is_a_problem_not_a_pass(tmp_path: Path) -> None:
    (item,) = gate.parse(_doc(ENTRY))
    (reason,) = gate.problems((item,), PINS, TODAY, (tmp_path / "missing.py",))
    assert "cannot read" in reason


@pytest.mark.security
@pytest.mark.parametrize("content", [None, b"", b"{", b"\xff\xfe", b"[]", b" " * (64 * 1024 + 1)])
def test_a_missing_or_broken_file_raises(tmp_path: Path, content: bytes | None) -> None:
    path = tmp_path / "ignores.json"
    if content is not None:
        path.write_bytes(content)
    with pytest.raises(gate.IgnoreListError):
        gate.load(path)


@pytest.mark.security
def test_locked_versions_reads_pins_and_normalises_names(tmp_path: Path) -> None:
    lock = tmp_path / "requirements.lock"
    lock.write_text(
        "# comment\nExample_Pkg==1.2.3 \\\n    --hash=sha256:00\nother==2.0 ; python_version > '3'\n",
        encoding="utf-8",
    )
    assert gate.locked_versions(lock) == {
        "example-pkg": frozenset({"1.2.3"}),
        "other": frozenset({"2.0"}),
    }
    with pytest.raises(gate.IgnoreListError):
        gate.locked_versions(tmp_path / "absent.lock")


@pytest.mark.security
def test_main_exits_2_on_an_invalid_list_without_running_the_audit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    bad = tmp_path / "ignores.json"
    bad.write_text(json.dumps(_doc(_with(expires="2027-06-01"))), encoding="utf-8")
    monkeypatch.setattr(gate, "IGNORES", bad)
    monkeypatch.setattr(gate.load, "__defaults__", (bad,))
    ran: list[object] = []
    monkeypatch.setattr(gate.subprocess, "run", lambda *a, **k: ran.append(a))
    assert gate.main([]) == 2
    assert ran == []
    assert "pip-audit gate:" in capsys.readouterr().err


@pytest.mark.security
def test_the_committed_list_is_valid_against_the_committed_lock_and_tree() -> None:
    """The shipped entries hold today: unexpired, version-matched, guard clean.

    This fails on the day an entry expires, which is the point: the suite goes
    red locally before CI's copy of the gate does.
    """
    assert gate.main(["--check"]) == 0


@pytest.mark.security
def test_every_committed_entry_names_a_package_the_lock_pins() -> None:
    pins = gate.locked_versions()
    for item in gate.load():
        assert pins.get(item.package) == frozenset({item.version}), item.id


@pytest.mark.security
def test_no_workflow_gates_on_bare_pip_audit_or_passes_its_own_ignore_flag() -> None:
    """The gating steps call the script; ``--ignore-vuln`` appears nowhere else.

    The SBOM steps still call ``pip-audit`` directly, to write CycloneDX output,
    and tolerate its advisory exit; they must carry ``-o`` so a bare gating call
    cannot hide among them.
    """
    workflows = sorted((REPO_ROOT / ".github" / "workflows").glob("*.yml"))
    assert workflows
    gated = 0
    for path in workflows:
        # Comment lines describe the mechanism; only what runs is checked.
        text = "\n".join(
            line
            for line in path.read_text(encoding="utf-8").splitlines()
            if not line.lstrip().startswith("#")
        )
        assert "--ignore-vuln" not in text, path.name
        gated += text.count("python scripts/pip_audit_gate.py")
        joined = text.replace("\\\n", " ")  # fold shell line continuations
        for match in re.finditer(r"^\s*(?:run:\s*)?pip-audit\b[^\n]*", joined, re.M):
            assert " -o " in match.group(0), f"{path.name}: bare pip-audit gate: {match.group(0)!r}"
    assert gated >= 2  # ci.yml's Security job and the daily security-scan
