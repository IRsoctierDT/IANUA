# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""scripts/check_locks.py on a package ``uv.lock`` records at several versions.

``uv``'s universal resolution forks: one ``[[package]]`` entry per version,
each with the ``resolution-markers`` it applies to. The checker used to keep
whichever entry came last, so a correct pin failed (#386, ``cffi``) or passed
(``numpy``) by the order of two TOML tables. Every case here is therefore
driven in **both** entry orders, and each rule is shown to fail against the
input it exists to refuse — set membership ("any version ``uv.lock`` records")
would pass the wrong-fork cases, which is the weakening that was not taken.
"""

from __future__ import annotations

import tomllib
from pathlib import Path

import pytest

from scripts.check_locks import (
    LOCK_ENVIRONMENTS,
    REPO_ROOT,
    TARGET_ENVIRONMENT,
    UNIVERSAL_ENVIRONMENTS,
    MarkerError,
    drift,
    main,
    marker_holds,
    uv_lock_versions,
)

_OLD = """
[[package]]
name = "cffi"
version = "2.1.0"
resolution-markers = [
    "python_full_version == '3.14.*' and sys_platform == 'win32'",
    "python_full_version == '3.14.*' and sys_platform != 'win32'",
    "python_full_version < '3.14' and sys_platform == 'win32'",
    "python_full_version < '3.14' and sys_platform != 'win32'",
]
"""
_NEW = """
[[package]]
name = "cffi"
version = "2.1.1"
resolution-markers = [
    "python_full_version >= '3.15' and platform_python_implementation != 'PyPy' and sys_platform == 'win32'",
    "python_full_version >= '3.15' and platform_python_implementation != 'PyPy' and sys_platform != 'win32'",
]
"""
_PLAIN = """
[[package]]
name = "ruff"
version = "0.15.18"
"""
#: Both orders of the two forked entries: the defect was order-dependent.
_ORDERS = {
    "target-version-first": "version = 1\n" + _OLD + _NEW + _PLAIN,
    "target-version-last": "version = 1\n" + _NEW + _OLD + _PLAIN,
}

_DEV_GOOD = (
    "cffi==2.1.0 ; python_full_version < '3.15' and platform_python_implementation != 'PyPy' \\\n"
    "    --hash=sha256:aa\n"
    "cffi==2.1.1 ; python_full_version >= '3.15' and platform_python_implementation != 'PyPy' \\\n"
    "    --hash=sha256:bb\n"
    "ruff==0.15.18\n"
)


def _write(dirpath: Path, name: str, body: str) -> Path:
    path = dirpath / name
    path.write_text(body, encoding="utf-8")
    return path


def _drift(tmp_path: Path, uv_body: str, lock_name: str, lock_body: str) -> list[str]:
    versions = uv_lock_versions(_write(tmp_path, "uv.lock", uv_body))
    lock = _write(tmp_path, lock_name, lock_body)
    return drift(lock, versions, LOCK_ENVIRONMENTS.get(lock_name))


# --- uv.lock parsing ---------------------------------------------------------


@pytest.mark.unit
@pytest.mark.parametrize("uv_body", _ORDERS.values(), ids=_ORDERS.keys())
def test_every_version_of_a_forked_package_is_kept(tmp_path: Path, uv_body: str) -> None:
    versions = uv_lock_versions(_write(tmp_path, "uv.lock", uv_body))
    assert set(versions["cffi"]) == {"2.1.0", "2.1.1"}
    assert len(versions["cffi"]["2.1.0"]) == 4
    assert versions["ruff"] == {"0.15.18": ()}


@pytest.mark.unit
def test_resolution_markers_of_the_wrong_type_make_uv_lock_unreadable(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    uv = _write(
        tmp_path, "uv.lock", '[[package]]\nname = "x"\nversion = "1"\nresolution-markers = [1]\n'
    )
    lock = _write(tmp_path, "requirements.lock", "x==1 \\\n    --hash=sha256:" + "a" * 64 + "\n")
    assert main(["--uv-lock", str(uv), "--lock", str(lock)]) == 2
    assert "unreadable" in capsys.readouterr().err


# --- the target lock (one environment) ---------------------------------------


@pytest.mark.unit
@pytest.mark.parametrize("uv_body", _ORDERS.values(), ids=_ORDERS.keys())
def test_the_target_lock_passes_at_the_targets_version(tmp_path: Path, uv_body: str) -> None:
    """The #386 failure: 2.1.0 is right for Linux/3.12 whichever entry is last."""
    assert _drift(tmp_path, uv_body, "requirements.lock", "cffi==2.1.0\nruff==0.15.18\n") == []


@pytest.mark.unit
@pytest.mark.parametrize("uv_body", _ORDERS.values(), ids=_ORDERS.keys())
def test_the_target_lock_fails_at_the_other_forks_version(tmp_path: Path, uv_body: str) -> None:
    """A version ``uv.lock`` does record, for an environment this lock is not for."""
    problems = _drift(tmp_path, uv_body, "requirements.lock", "cffi==2.1.1\n")
    assert len(problems) == 1
    assert "cffi==2.1.1" in problems[0]
    assert "CPython 3.12 on linux" in problems[0]
    assert "uv.lock has 2.1.0" in problems[0]


@pytest.mark.unit
def test_a_version_uv_lock_does_not_record_at_all_fails(tmp_path: Path) -> None:
    problems = _drift(
        tmp_path, _ORDERS["target-version-last"], "requirements.lock", "cffi==2.0.0\n"
    )
    assert problems and "cffi==2.0.0" in problems[0]


@pytest.mark.unit
def test_a_marker_on_a_target_pin_is_evaluated_not_ignored(tmp_path: Path) -> None:
    """A pin that cannot apply on the target is not held to the target's version."""
    body = "cffi==2.1.0\ncffi==2.1.1 ; python_full_version >= '3.15'\n"
    assert _drift(tmp_path, _ORDERS["target-version-first"], "requirements.lock", body) == []


# --- the universal lock (a grid of environments) -----------------------------


@pytest.mark.unit
@pytest.mark.parametrize("uv_body", _ORDERS.values(), ids=_ORDERS.keys())
def test_the_universal_lock_passes_with_one_pin_per_fork(tmp_path: Path, uv_body: str) -> None:
    assert _drift(tmp_path, uv_body, "requirements-dev.lock", _DEV_GOOD) == []


@pytest.mark.unit
@pytest.mark.parametrize("uv_body", _ORDERS.values(), ids=_ORDERS.keys())
def test_a_pin_whose_marker_reaches_into_the_other_fork_fails(tmp_path: Path, uv_body: str) -> None:
    """Both versions are recorded and both are pinned: only the boundary moved."""
    body = _DEV_GOOD.replace("python_full_version < '3.15'", "python_full_version < '3.16'")
    problems = _drift(tmp_path, uv_body, "requirements-dev.lock", body)
    assert any("cffi==2.1.0 applies on CPython 3.15" in p and "has 2.1.1" in p for p in problems)
    assert any("more than one pin applying on CPython 3.15" in p for p in problems)


@pytest.mark.unit
def test_an_unmarked_pin_of_a_forked_package_fails_in_a_universal_lock(tmp_path: Path) -> None:
    problems = _drift(
        tmp_path, _ORDERS["target-version-last"], "requirements-dev.lock", "cffi==2.1.0\n"
    )
    assert any("cffi==2.1.0 applies on CPython 3.15" in p for p in problems)


@pytest.mark.unit
def test_a_pin_applying_where_uv_lock_resolves_nothing_fails(tmp_path: Path) -> None:
    """``uv.lock`` resolves no cffi on PyPy 3.15; a pin active there is not its."""
    body = _DEV_GOOD.replace(
        "python_full_version >= '3.15' and platform_python_implementation != 'PyPy'",
        "python_full_version >= '3.15'",
    )
    problems = _drift(tmp_path, _ORDERS["target-version-last"], "requirements-dev.lock", body)
    assert any("PyPy 3.15" in p and "uv.lock has no version" in p for p in problems)


# --- fail closed --------------------------------------------------------------


@pytest.mark.unit
def test_a_forked_package_in_a_lock_with_no_declared_environment_is_refused(tmp_path: Path) -> None:
    """Never matched against "any of its versions" for want of an environment."""
    problems = _drift(tmp_path, _ORDERS["target-version-last"], "other.lock", "cffi==2.1.0\n")
    assert len(problems) == 1
    assert "no environment is declared" in problems[0]
    # ...while a single-version package in the same undeclared lock is unaffected.
    assert _drift(tmp_path, _ORDERS["target-version-last"], "other.lock", "ruff==0.15.18\n") == []


@pytest.mark.unit
@pytest.mark.parametrize(
    "marker",
    [
        "extra == 'dev'",
        "python_full_version ~= '3.12'",
        "python_full_version >= '3.15.0a1'",
        "sys_platform > 'linux'",
        "python_full_version >= '3.12' --index-url https://evil.example/simple",
    ],
)
def test_a_pin_marker_outside_the_grammar_is_refused_not_guessed(
    tmp_path: Path, marker: str
) -> None:
    problems = _drift(
        tmp_path, _ORDERS["target-version-last"], "requirements.lock", f"cffi==2.1.0 ; {marker}\n"
    )
    assert len(problems) == 1
    assert "cannot be evaluated" in problems[0]


@pytest.mark.unit
def test_a_resolution_marker_outside_the_grammar_is_refused(tmp_path: Path) -> None:
    uv_body = _ORDERS["target-version-last"].replace(
        "python_full_version < '3.14' and sys_platform != 'win32'", "extra == 'dev'"
    )
    problems = _drift(tmp_path, uv_body, "requirements.lock", "cffi==2.1.0\n")
    assert len(problems) == 1
    assert "cannot be evaluated" in problems[0]


# --- the evaluator -----------------------------------------------------------

_LINUX_312 = TARGET_ENVIRONMENT


@pytest.mark.unit
@pytest.mark.parametrize(
    ("marker", "expected"),
    [
        ("python_full_version >= '3.12'", True),
        ("python_full_version < '3.12'", False),
        ("python_full_version == '3.12.*'", True),
        ("python_full_version != '3.12.*'", False),
        ("python_full_version == '3.1.*'", False),  # a prefix of numbers, not of text
        ("python_version == '3.12'", True),
        ("python_version >= '3.9'", True),  # 12 > 9 numerically; '3.12' < '3.9' as text
        ("python_full_version == '3.12.4.0'", True),  # PEP 440 zero padding
        ("'linux' == sys_platform", True),
        ("'lin' in sys_platform", True),
        ("sys_platform == 'linux'", True),
        ("sys_platform != 'linux'", False),
        ('sys_platform == "linux"', True),
        ("sys_platform in 'linux darwin'", True),
        ("sys_platform not in 'win32 emscripten'", True),
        ("os_name == 'nt' or sys_platform == 'win32'", False),
        ("os_name == 'nt' or sys_platform == 'linux'", True),
        ("sys_platform == 'win32' or sys_platform == 'linux' and os_name == 'nt'", False),
        ("(sys_platform == 'win32' or sys_platform == 'linux') and os_name == 'posix'", True),
        ("implementation_name != 'PyPy' and platform_python_implementation != 'PyPy'", True),
    ],
)
def test_marker_values(marker: str, expected: bool) -> None:
    assert marker_holds(marker, _LINUX_312) is expected


@pytest.mark.unit
@pytest.mark.parametrize(
    "marker",
    [
        "",
        "sys_platform",
        "sys_platform ==",
        "sys_platform == 'linux' and",
        "sys_platform == 'linux' sys_platform == 'linux'",
        "(sys_platform == 'linux'",
        "sys_platform == 'linux')",
        "sys_platform === 'linux'",
        "unknown_variable == 'x'",
        "extra == 'dev'",
        "python_full_version in '3.12'",
        "python_full_version == python_version",
        "sys_platform != sys_platform",  # pip: variable against the TEXT "sys_platform"
        "sys_platform == os_name",
        "'linux' == 'linux'",
        "'a' != 'b'",
        "'3.13' > python_full_version",
        "platform_machine == '64'",  # pip would compare these as versions
        "os_name != 'v1'",
        "python_full_version >= '3.12.*'",
        "python_full_version >= '3.12rc1'",
        "python_full_version >= 'abc'",
        "sys_platform >= 'linux'",
        "sys_platform == 'li'nux'",
        "sys_platform == 'linux' ; rm",
        "sys_platform == 'linux' or extra == 'dev'",  # refused though the left side decides
        "sys_platform == 'win32' and extra == 'dev'",
        "(" * 17 + "sys_platform == 'linux'" + ")" * 17,
        "sys_platform == '" + "x" * 2000 + "'",
    ],
)
def test_marker_text_outside_the_grammar_raises(marker: str) -> None:
    with pytest.raises(MarkerError):
        marker_holds(marker, _LINUX_312)


@pytest.mark.unit
def test_the_evaluator_agrees_with_packaging_on_every_shipped_marker() -> None:
    """The reference implementation and this one, over the real files and grid.

    ``scripts/refresh_locks.py`` selects forks with ``packaging.markers``; the
    checker cannot import it (it runs before anything is installed). If the two
    ever disagreed, a lock would be generated for one fork and checked against
    another — the #386 failure again by a different route.
    """
    from packaging.markers import Marker

    markers: set[str] = set()
    for pkg in tomllib.loads((REPO_ROOT / "uv.lock").read_text(encoding="utf-8"))["package"]:
        markers.update(pkg.get("resolution-markers", []))
    for name in LOCK_ENVIRONMENTS:
        lock = REPO_ROOT / "security" / "sbom" / name
        for line in lock.read_text(encoding="utf-8").splitlines():
            if "==" in line and ";" in line and not line.startswith((" ", "#")):
                markers.add(line.partition(";")[2].strip().removesuffix("\\").strip())
    assert markers, "the shipped files carry no marker; this test would prove nothing"
    environments = (TARGET_ENVIRONMENT, *UNIVERSAL_ENVIRONMENTS)
    for marker in sorted(markers):
        reference = Marker(marker)
        for environment in environments:
            assert marker_holds(marker, environment) is reference.evaluate(
                environment={**environment, "extra": ""}
            ), (marker, environment)


@pytest.mark.unit
def test_the_universal_grid_covers_what_it_says() -> None:
    assert len(UNIVERSAL_ENVIRONMENTS) == 5 * 4 * 2
    assert {e["python_version"] for e in UNIVERSAL_ENVIRONMENTS} == {
        "3.11",
        "3.12",
        "3.13",
        "3.14",
        "3.15",
    }
    assert all(e.keys() == TARGET_ENVIRONMENT.keys() for e in UNIVERSAL_ENVIRONMENTS)
    assert set(LOCK_ENVIRONMENTS) == {"requirements.lock", "requirements-dev.lock"}


@pytest.mark.unit
def test_a_pin_pip_would_install_cannot_hide_behind_a_variable_variable_marker(
    tmp_path: Path,
) -> None:
    """Found by review on #389: the wrong fork's version, active under pip.

    pip reads ``sys_platform != sys_platform`` as true on Linux (the right side
    is the text "sys_platform"). Substituting both sides made it false, so the
    pin read as never applying and escaped the comparison.
    """
    problems = _drift(
        tmp_path,
        _ORDERS["target-version-first"],
        "requirements.lock",
        "cffi==2.1.0\ncffi==2.1.1 ; sys_platform != sys_platform\n",
    )
    assert len(problems) == 1
    assert "cannot be evaluated" in problems[0]


@pytest.mark.unit
def test_whatever_the_evaluator_accepts_packaging_evaluates_the_same() -> None:
    """Parity over generated comparisons, not only over the shipped markers.

    Every ``operand op operand`` built from the variables, a spread of quoted
    strings and every operator the tokeniser knows. The evaluator may refuse
    more than ``packaging`` does; what it accepts must have the same value in
    every environment, and it must refuse whatever ``packaging`` cannot
    evaluate. A divergence here is a pin the checker and pip read differently.
    """
    from packaging.markers import InvalidMarker, Marker, UndefinedEnvironmentName

    operands = [
        *TARGET_ENVIRONMENT,
        *(
            f"'{text}'"
            for text in (
                "linux", "win32", "posix", "nt", "PyPy", "CPython", "x86_64", "lin", "",
                "sys_platform", "3", "3.12", "3.12.*", "3.12.4", "3.15", "3.9", "64", "v1",
            )
        ),
    ]  # fmt: skip
    operators = ["==", "!=", "<", "<=", ">", ">=", "in", "not in"]
    environments = (TARGET_ENVIRONMENT, *UNIVERSAL_ENVIRONMENTS[::7])
    accepted = 0
    for left in operands:
        for op in operators:
            for right in operands:
                marker = f"{left} {op} {right}"
                for environment in environments:
                    try:
                        mine = marker_holds(marker, environment)
                    except MarkerError:
                        continue
                    accepted += 1
                    try:
                        reference = Marker(marker).evaluate(
                            environment={**environment, "extra": ""}
                        )
                    except (InvalidMarker, UndefinedEnvironmentName) as exc:
                        pytest.fail(f"accepted {marker!r}, which packaging refuses: {exc}")
                    assert mine is reference, (marker, environment)
    assert accepted > 1000, "the generated set exercised almost nothing"
