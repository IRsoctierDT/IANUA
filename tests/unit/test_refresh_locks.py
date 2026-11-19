# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for scripts/refresh_locks.py (pure functions only — no network,
no subprocesses). The uv/pip-compile integration is exercised by the sbom-sync
CI gate, which regenerates from the committed locks and diffs."""

from pathlib import Path
from typing import ClassVar

import pytest

import scripts.refresh_locks as refresh_locks
from scripts.check_locks import integrity
from scripts.refresh_locks import _matches_target, lock_header, restrict_hashes, target_pins


def _write_uv_lock(tmp_path: Path, body: str) -> Path:
    lock = tmp_path / "uv.lock"
    lock.write_text(body, encoding="utf-8")
    return lock


class TestLockHeader:
    def test_extracts_leading_comment_block(self, tmp_path: Path) -> None:
        lock = tmp_path / "x.lock"
        lock.write_text("# line one\n# line two\nfoo==1.0\n# not a header\n")
        assert lock_header(lock) == "# line one\n# line two\n"

    def test_no_header_returns_empty(self, tmp_path: Path) -> None:
        lock = tmp_path / "x.lock"
        lock.write_text("foo==1.0\n")
        assert lock_header(lock) == ""

    def test_empty_file_returns_empty(self, tmp_path: Path) -> None:
        lock = tmp_path / "x.lock"
        lock.write_text("")
        assert lock_header(lock) == ""


class TestMatchesTarget:
    def test_no_markers_is_unconditional(self) -> None:
        assert _matches_target([])

    def test_python_312_fork_matches(self) -> None:
        assert _matches_target(["python_full_version >= '3.12'"])

    def test_python_311_fork_rejected(self) -> None:
        assert not _matches_target(["python_full_version < '3.12'"])

    def test_any_marker_suffices(self) -> None:
        assert _matches_target(["python_full_version < '3.12'", "sys_platform == 'linux'"])

    def test_non_linux_fork_rejected(self) -> None:
        assert not _matches_target(["sys_platform == 'win32'"])


class TestTargetPins:
    def test_selects_target_fork_of_duplicated_package(self, tmp_path: Path) -> None:
        lock = _write_uv_lock(
            tmp_path,
            """
[[package]]
name = "numpy"
version = "2.4.6"
resolution-markers = ["python_full_version < '3.12'"]

[[package]]
name = "numpy"
version = "2.5.0"
resolution-markers = ["python_full_version >= '3.12'"]

[[package]]
name = "requests"
version = "2.32.0"
""",
        )
        pins = target_pins(lock, "myproject")
        assert pins == {"numpy": "2.5.0", "requests": "2.32.0"}

    def test_excludes_the_project_itself(self, tmp_path: Path) -> None:
        lock = _write_uv_lock(
            tmp_path,
            """
[[package]]
name = "myproject"
version = "0.1.0"

[[package]]
name = "requests"
version = "2.32.0"
""",
        )
        assert target_pins(lock, "myproject") == {"requests": "2.32.0"}

    def test_ambiguous_forks_fail_closed(self, tmp_path: Path) -> None:
        lock = _write_uv_lock(
            tmp_path,
            """
[[package]]
name = "numpy"
version = "2.4.6"

[[package]]
name = "numpy"
version = "2.5.0"
""",
        )
        with pytest.raises(ValueError, match="numpy"):
            target_pins(lock, "myproject")

    def test_empty_lock_yields_no_pins(self, tmp_path: Path) -> None:
        lock = _write_uv_lock(tmp_path, "")
        assert target_pins(lock, "myproject") == {}


_A, _B, _C, _D = ("a" * 64, "b" * 64, "c" * 64, "d" * 64)


class TestRestrictHashes:
    """Every hash written must be one uv.lock records (``check_locks.integrity``)."""

    _COMPILED = (
        f"cffi==2.1.0 \\\n    --hash=sha256:{_A} \\\n    --hash=sha256:{_B} \\\n"
        f"    --hash=sha256:{_C}\n"
        f"numpy==2.5.0 ; platform_machine == 'x86_64' \\\n    --hash=sha256:{_D}\n"
    )
    _UV: ClassVar[dict[tuple[str, str], frozenset[str]]] = {
        ("cffi", "2.1.0"): frozenset({_A, _C}),
        ("numpy", "2.5.0"): frozenset({_D}),
    }

    def test_drops_hashes_uv_lock_does_not_record_and_keeps_order(self) -> None:
        out = restrict_hashes(self._COMPILED, self._UV)
        assert out == (
            f"cffi==2.1.0 \\\n    --hash=sha256:{_A} \\\n    --hash=sha256:{_C}\n"
            f"numpy==2.5.0 ; platform_machine == 'x86_64' \\\n    --hash=sha256:{_D}\n"
        )

    def test_output_passes_the_strict_gate(self, tmp_path: Path) -> None:
        lock = tmp_path / "requirements.lock"
        lock.write_text(restrict_hashes(self._COMPILED, self._UV), encoding="utf-8")
        assert integrity(lock, self._UV) == []

    def test_is_idempotent(self) -> None:
        once = restrict_hashes(self._COMPILED, self._UV)
        assert restrict_hashes(once, self._UV) == once

    def test_a_pin_left_with_no_hash_fails_closed(self) -> None:
        with pytest.raises(ValueError, match="no hash survives"):
            restrict_hashes(self._COMPILED, {("cffi", "2.1.0"): frozenset({_A})})

    def test_an_unmodelled_line_fails_closed(self) -> None:
        with pytest.raises(ValueError, match="unexpected line"):
            restrict_hashes("--extra-index-url https://x\n" + self._COMPILED, self._UV)

    def test_names_are_normalised_like_check_locks(self) -> None:
        body = f"Foo_Bar==1.0 \\\n    --hash=sha256:{_A}\n"
        assert restrict_hashes(body, {("foo-bar", "1.0"): frozenset({_A})}).startswith(
            "Foo_Bar==1.0 \\\n"
        )


def test_compile_never_runs_a_build_backend(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``uv pip compile`` is invoked with ``--no-build``: regeneration runs unattended."""
    uv_lock = _write_uv_lock(
        tmp_path,
        'version = 1\n[[package]]\nname = "numpy"\nversion = "2.5.0"\n'
        f'wheels = [{{ url = "https://x/n.whl", hash = "sha256:{_A}" }}]\n',
    )
    sbom = tmp_path / "sbom"
    sbom.mkdir()
    for name in ("requirements.lock", "requirements-dev.lock"):
        (sbom / name).write_text("# header\n", encoding="utf-8")
    calls: list[list[str]] = []

    def fake_run(argv: list[str]) -> None:
        calls.append(argv)
        out = Path(argv[argv.index("-o") + 1])
        out.write_text(f"numpy==2.5.0 \\\n    --hash=sha256:{_A}\n", encoding="utf-8")

    monkeypatch.setattr(refresh_locks, "_run", fake_run)
    refresh_locks.refresh(uv_lock, sbom, "myproject")
    compile_argv = next(argv for argv in calls if argv[:3] == ["uv", "pip", "compile"])
    assert "--no-build" in compile_argv
