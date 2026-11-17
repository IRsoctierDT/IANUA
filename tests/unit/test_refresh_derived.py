# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for scripts/refresh_derived.py — the one regeneration entry point.

The subprocesses (refresh_locks, pip-audit, generate_sbom, check_locks) are
replaced by a fake that models each step's effect on the files, so the
properties the Dependabot repair workflow depends on are pinned without
network access: idempotence (an in-sync tree changes nothing), pip-audit only
when the pins move, the timestamp only on a real change, and fail-closed on
every step.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

import scripts.refresh_derived as rd

_COMMITTED_TS = "2026-11-01T00:00:00Z"
_NOW = "2026-11-17T12:00:00Z"


class _Fake:
    """Stands in for ``refresh_derived._run`` over a temporary repository."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.sbom = root / "security" / "sbom"
        self.calls: list[str] = []
        self.new_pins: str | None = None  # what refresh_locks writes, if anything
        self.audit_code = 0
        self.audit_writes_garbage = False
        self.audit_writes_nothing = False  # a crash before any output
        self.check_code = 0
        self.refresh_code = 0

    def generate(self, timestamp: str) -> None:
        py = (self.sbom / "python.cdx.json").read_text(encoding="utf-8")
        npm = (self.root / "package-lock.json").read_text(encoding="utf-8")
        (self.sbom / "npm.cdx.json").write_text(
            json.dumps({"bomFormat": "CycloneDX", "ts": timestamp, "npm": npm}), encoding="utf-8"
        )
        (self.sbom / "sbom.cdx.json").write_text(
            json.dumps(
                {
                    "bomFormat": "CycloneDX",
                    "metadata": {"timestamp": timestamp},
                    "py": py,
                    "npm": npm,
                }
            ),
            encoding="utf-8",
        )

    def __call__(self, argv: list[str]) -> int:
        joined = " ".join(argv)
        if "refresh_locks.py" in joined:
            self.calls.append("refresh_locks")
            if self.new_pins is not None:
                (self.sbom / "requirements.lock").write_text(self.new_pins, encoding="utf-8")
            return self.refresh_code
        if "pip_audit" in joined:
            self.calls.append("pip_audit")
            out = Path(argv[argv.index("-o") + 1])
            if self.audit_writes_nothing:
                return 2
            text = (
                "not json"
                if self.audit_writes_garbage
                else _python_sbom(
                    (self.sbom / "requirements.lock").read_text(encoding="utf-8"),
                    serial=len(self.calls),
                )
            )
            out.write_text(text, encoding="utf-8")
            return self.audit_code
        if "generate_sbom.py" in joined:
            timestamp = argv[argv.index("--timestamp") + 1]
            self.calls.append(f"generate_sbom:{timestamp}")
            self.generate(timestamp)
            return 0
        if "check_locks.py" in joined:
            self.calls.append("check_locks")
            return self.check_code
        raise AssertionError(f"unexpected subprocess: {argv}")


_PINS = "numpy==2.5.0 \\\n    --hash=sha256:" + "a" * 64 + "\n"


def _python_sbom(lock_text: str, serial: int = 0) -> str:
    """A pip-audit-shaped document whose components are the lock's pins."""
    components = [
        {"name": line.split("==")[0], "version": line.split("==")[1].split()[0]}
        for line in lock_text.splitlines()
        if line[:1].isalnum() and "==" in line
    ]
    return json.dumps({"bomFormat": "CycloneDX", "serial": serial, "components": components})


@pytest.fixture
def fake(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _Fake:
    sbom = tmp_path / "security" / "sbom"
    sbom.mkdir(parents=True)
    for name in ("uv.lock", "pyproject.toml"):
        (tmp_path / name).write_text("x", encoding="utf-8")
    (tmp_path / "package-lock.json").write_text('{"v": 1}', encoding="utf-8")
    (sbom / "requirements.lock").write_text(_PINS, encoding="utf-8")
    (sbom / "requirements-dev.lock").write_text(_PINS, encoding="utf-8")
    (sbom / "python.cdx.json").write_text(_python_sbom(_PINS), encoding="utf-8")
    instance = _Fake(tmp_path)
    instance.generate(_COMMITTED_TS)  # the committed SBOM, in sync with its inputs
    monkeypatch.setattr(rd, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(rd, "SBOM_DIR", sbom)
    monkeypatch.setattr(rd, "_run", instance)
    return instance


def _ts(fake: _Fake) -> Any:
    return json.loads((fake.sbom / "sbom.cdx.json").read_text(encoding="utf-8"))["metadata"][
        "timestamp"
    ]


@pytest.mark.unit
def test_an_in_sync_tree_changes_nothing(fake: _Fake) -> None:
    assert rd.refresh(_NOW) == []
    assert "pip_audit" not in fake.calls
    assert f"generate_sbom:{_NOW}" not in fake.calls
    assert _ts(fake) == _COMMITTED_TS


@pytest.mark.unit
def test_a_pin_change_reaudits_and_moves_the_timestamp(fake: _Fake) -> None:
    fake.new_pins = _PINS.replace("2.5.0", "2.6.0")
    changed = rd.refresh(_NOW)
    assert "pip_audit" in fake.calls
    assert _ts(fake) == _NOW
    assert set(changed) == {
        "security/sbom/requirements.lock",
        "security/sbom/python.cdx.json",
        "security/sbom/npm.cdx.json",
        "security/sbom/sbom.cdx.json",
    }


@pytest.mark.unit
def test_a_hash_only_change_does_not_reaudit(fake: _Fake) -> None:
    fake.new_pins = _PINS.replace("a" * 64, "b" * 64)
    assert rd.refresh(_NOW) == ["security/sbom/requirements.lock"]
    assert "pip_audit" not in fake.calls


@pytest.mark.unit
def test_an_npm_only_change_regenerates_the_sbom_but_not_python(fake: _Fake) -> None:
    (fake.root / "package-lock.json").write_text('{"v": 2}', encoding="utf-8")
    changed = rd.refresh(_NOW)
    assert "pip_audit" not in fake.calls
    assert set(changed) == {"security/sbom/npm.cdx.json", "security/sbom/sbom.cdx.json"}
    assert _ts(fake) == _NOW


@pytest.mark.unit
def test_a_python_sbom_that_disagrees_with_the_lock_is_reaudited(fake: _Fake) -> None:
    # main at ae6293f: the pins were unchanged, but a hand merge had left the
    # committed python.cdx.json on the other side's versions. Reusing it would
    # merge stale versions into sbom.cdx.json.
    (fake.sbom / "python.cdx.json").write_text(
        _python_sbom(_PINS.replace("2.5.0", "2.4.9")), encoding="utf-8"
    )
    fake.generate(_COMMITTED_TS)
    changed = rd.refresh(_NOW)
    assert "pip_audit" in fake.calls
    assert "security/sbom/python.cdx.json" in changed
    doc = json.loads((fake.sbom / "python.cdx.json").read_text(encoding="utf-8"))
    assert doc["components"] == [{"name": "numpy", "version": "2.5.0"}]


@pytest.mark.unit
def test_refresh_advisories_forces_pip_audit(fake: _Fake) -> None:
    rd.refresh(_NOW, refresh_advisories=True)
    assert "pip_audit" in fake.calls


@pytest.mark.unit
def test_vulnerabilities_found_is_not_a_generation_failure(fake: _Fake) -> None:
    fake.new_pins = _PINS.replace("2.5.0", "2.6.0")
    fake.audit_code = 1  # pip-audit's exit when it finds a vulnerability
    assert "security/sbom/python.cdx.json" in rd.refresh(_NOW)


@pytest.mark.unit
def test_a_crashed_pip_audit_fails_closed_and_leaves_no_stale_file(fake: _Fake) -> None:
    fake.new_pins = _PINS.replace("2.5.0", "2.6.0")
    fake.audit_writes_garbage = True
    with pytest.raises(RuntimeError, match="pip-audit"):
        rd.refresh(_NOW)
    assert "generate_sbom" not in " ".join(fake.calls)
    # The old document was deleted before the audit, so it cannot be reused.
    assert "CycloneDX" not in (fake.sbom / "python.cdx.json").read_text(encoding="utf-8")


@pytest.mark.unit
def test_a_pip_audit_that_writes_nothing_cannot_pass_on_the_old_file(fake: _Fake) -> None:
    # The committed python.cdx.json is valid CycloneDX. If it were not deleted
    # before the audit, a crash that writes nothing would leave it in place and
    # the stale document would be merged into the SBOM as if freshly audited.
    fake.new_pins = _PINS.replace("2.5.0", "2.6.0")
    fake.audit_writes_nothing = True
    with pytest.raises(RuntimeError, match="pip-audit"):
        rd.refresh(_NOW)
    assert not (fake.sbom / "python.cdx.json").exists()


@pytest.mark.unit
def test_a_failed_refresh_locks_fails_closed(fake: _Fake) -> None:
    fake.refresh_code = 1
    with pytest.raises(RuntimeError, match="refresh_locks"):
        rd.refresh(_NOW)


@pytest.mark.unit
def test_the_result_must_pass_check_locks(fake: _Fake) -> None:
    fake.check_code = 1
    with pytest.raises(RuntimeError, match="check_locks"):
        rd.refresh(_NOW)


@pytest.mark.unit
def test_main_exit_codes(fake: _Fake, capsys: pytest.CaptureFixture[str]) -> None:
    assert rd.main(["--timestamp", _NOW]) == 0
    assert "already in sync" in capsys.readouterr().out
    assert rd.main(["--timestamp", "not-a-time"]) == 2
    fake.check_code = 1
    assert rd.main(["--timestamp", _NOW]) == 1
    (fake.root / "uv.lock").unlink()
    assert rd.main([]) == 2


@pytest.mark.unit
def test_derived_set_is_the_five_sbom_files() -> None:
    # The repair workflow's path allow-list is pinned to this tuple by
    # tests/security/test_dependabot_derived_workflow.py.
    assert rd.DERIVED == (
        "security/sbom/requirements.lock",
        "security/sbom/requirements-dev.lock",
        "security/sbom/python.cdx.json",
        "security/sbom/npm.cdx.json",
        "security/sbom/sbom.cdx.json",
    )
