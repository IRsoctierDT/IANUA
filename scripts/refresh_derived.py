#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Regenerate every artifact derived from ``uv.lock`` and ``package-lock.json``.

One command for what ``security/sbom/README.md`` used to describe as three
manual steps, run identically by a maintainer and by
``.github/workflows/dependabot-derived.yml``:

1. ``scripts/refresh_locks.py`` — both pip locks from ``uv.lock`` (``--no-build``;
   every hash restricted to the set ``uv.lock`` records).
2. ``pip-audit --disable-pip`` — ``python.cdx.json`` from ``requirements.lock``,
   **only when it is stale**: the lock's pins changed, the file is missing, its
   components are not exactly the lock's pins, or ``--refresh-advisories``
   asks. ``pip-audit`` stamps a random serial number, so rerunning it on an
   unchanged lock would rewrite the file for nothing and give every open
   dependency pull request one more line to conflict on.

   The component comparison is not belt-and-braces. Measured on ``main`` at
   ``ae6293f``: after #346's hand merge the committed ``python.cdx.json`` still
   listed ``ruff 0.17.4`` and ``hypothesis 6.170.14`` while the lock had
   ``0.17.5`` and ``6.170.15`` — the merge kept the branch's pre-#345 side of
   that file. CI could not see it (its SBOM job regenerates the file rather
   than reading it), and a version of this script that trusted the committed
   file whenever the pins were unchanged would have merged those stale
   versions into ``sbom.cdx.json``.
3. ``scripts/generate_sbom.py`` — ``npm.cdx.json`` and the merged
   ``sbom.cdx.json``. It is first run with the **committed** timestamp; if that
   reproduces the committed files and nothing upstream changed, they are left
   exactly as they were. Only a real change moves the timestamp.

So the command is **idempotent**: on a tree that is already in sync it changes
nothing, and on a dependency bump it changes only the files that bump makes
stale. That is what lets an unattended workflow run it on every Dependabot push
and commit only a real difference.

Why measured, not assumed: on ``main`` between #292 and #345, **seven of seven**
Python Dependabot pull requests failed "SBOM & locks in sync with uv.lock" and
needed a hand-made regeneration commit, and #346 then broke ``uv lock --check``
when ``main`` was merged into it by hand. The derived files are the whole of
what Dependabot cannot update itself.

Security considerations: no shell — every subprocess is a fixed argument vector
naming this interpreter or ``uv``; inputs are repository files; network access
is ``uv``'s resolution against PyPI and ``pip-audit``'s advisory lookup, both
already sanctioned SCA steps (AGENTS.md §7); no package build backend runs
(``--no-build``); outputs are the five files in :data:`DERIVED` and nothing
else. A ``pip-audit`` that crashes cannot leave a stale ``python.cdx.json`` in
place — the file is deleted first and its replacement must parse as CycloneDX.

Exit codes: ``0`` derived artifacts are in sync (whether or not anything had to
change) · ``1`` a step failed · ``2`` an input was missing.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess  # nosec B404 — fixed argv, shell=False, this interpreter only
import sys
from datetime import UTC, datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SBOM_DIR = REPO_ROOT / "security" / "sbom"

#: Every file this command may write, relative to the repository root. The
#: repair workflow commits only paths in this tuple and refuses a diff that
#: touches anything else; keep the two in step.
DERIVED: tuple[str, ...] = (
    "security/sbom/requirements.lock",
    "security/sbom/requirements-dev.lock",
    "security/sbom/python.cdx.json",
    "security/sbom/npm.cdx.json",
    "security/sbom/sbom.cdx.json",
)

#: The inputs the derived files are computed from.
INPUTS: tuple[str, ...] = ("uv.lock", "pyproject.toml", "package-lock.json")


def _run(argv: list[str]) -> int:
    """Run ``argv`` from the repository root (no shell); return its exit code."""
    completed = subprocess.run(argv, cwd=REPO_ROOT, check=False)  # noqa: S603  # nosec B603
    return completed.returncode


def _read(relative: str) -> bytes | None:
    """Return the bytes of ``relative``, or ``None`` if it does not exist."""
    path = REPO_ROOT / relative
    return path.read_bytes() if path.is_file() else None


def _normalise(name: str) -> str:
    """PEP 503 name normalisation (matches ``scripts/check_locks.py``)."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _pins(lock: Path) -> frozenset[str]:
    """Return the normalised ``name==version`` pins of a pip lock (hashes ignored)."""
    if not lock.is_file():
        return frozenset()
    pins: set[str] = set()
    for line in lock.read_text(encoding="utf-8").splitlines():
        if line[:1].isalnum() and "==" in line:
            name, _, version = line.split(";", 1)[0].rstrip(" \\").partition("==")
            pins.add(f"{_normalise(name)}=={version.strip()}")
    return frozenset(pins)


def _sbom_pins(python_sbom: Path) -> frozenset[str] | None:
    """Return the normalised ``name==version`` of every component, or ``None``.

    ``None`` means the file is missing or is not a CycloneDX document with a
    component list, which the caller treats as stale.
    """
    try:
        doc = json.loads(python_sbom.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    components = doc.get("components") if isinstance(doc, dict) else None
    if not isinstance(components, list):
        return None
    return frozenset(
        f"{_normalise(str(c['name']))}=={c['version']}"
        for c in components
        if isinstance(c, dict) and "name" in c and "version" in c
    )


def _committed_timestamp(sbom: Path) -> str | None:
    """Return ``metadata.timestamp`` of the committed SBOM, or ``None``."""
    try:
        value = json.loads(sbom.read_text(encoding="utf-8"))["metadata"]["timestamp"]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    return value if isinstance(value, str) else None


def _is_cyclonedx(path: Path) -> bool:
    """Return True if ``path`` parses as a CycloneDX JSON document."""
    try:
        return bool(json.loads(path.read_text(encoding="utf-8")).get("bomFormat") == "CycloneDX")
    except (OSError, ValueError, AttributeError):
        return False


def _audit_python(requirements_lock: Path, python_sbom: Path) -> bool:
    """Regenerate ``python.cdx.json`` with pip-audit; return False on failure.

    ``pip-audit`` exits non-zero when it finds a vulnerability, which is not a
    generation failure (CI's Security job is the gate for that), so the exit
    code alone decides nothing. What decides is whether a CycloneDX document
    was written — and the old one is deleted first, so a crash cannot pass.
    """
    python_sbom.unlink(missing_ok=True)
    code = _run(
        [
            sys.executable,
            "-m",
            "pip_audit",
            "--disable-pip",
            "-r",
            str(requirements_lock),
            "-f",
            "cyclonedx-json",
            "-o",
            str(python_sbom),
            "--progress-spinner",
            "off",
        ]
    )
    if not _is_cyclonedx(python_sbom):
        print("error: pip-audit did not produce a usable python.cdx.json", file=sys.stderr)
        return False
    if code != 0:
        print(
            "warning: pip-audit reported known vulnerabilities in requirements.lock; "
            "the SBOM records them and CI's Security job will block the merge",
            file=sys.stderr,
        )
    return True


def _generate_sbom(timestamp: str) -> bool:
    """Run ``scripts/generate_sbom.py`` with ``timestamp``; return success."""
    return (
        _run(
            [
                sys.executable,
                str(REPO_ROOT / "scripts" / "generate_sbom.py"),
                "--timestamp",
                timestamp,
            ]
        )
        == 0
    )


def refresh(now: str, *, refresh_advisories: bool = False) -> list[str]:
    """Bring every derived artifact in line with its inputs.

    Returns the :data:`DERIVED` paths whose bytes changed. Raises
    ``RuntimeError`` when a step fails; the caller turns that into exit 1.
    """
    requirements_lock = SBOM_DIR / "requirements.lock"
    python_sbom = SBOM_DIR / "python.cdx.json"
    sbom = SBOM_DIR / "sbom.cdx.json"
    before = {relative: _read(relative) for relative in DERIVED}
    pins_before = _pins(requirements_lock)

    if _run([sys.executable, str(REPO_ROOT / "scripts" / "refresh_locks.py")]) != 0:
        raise RuntimeError("scripts/refresh_locks.py failed")

    python_changed = False
    pins_after = _pins(requirements_lock)
    stale = pins_after != pins_before or _sbom_pins(python_sbom) != pins_after
    if refresh_advisories or stale:
        if not _audit_python(requirements_lock, python_sbom):
            raise RuntimeError("pip-audit failed")
        python_changed = True

    committed = _committed_timestamp(sbom)
    reproduced = False
    if committed is not None and not python_changed:
        if not _generate_sbom(committed):
            raise RuntimeError("scripts/generate_sbom.py failed")
        reproduced = all(
            _read(relative) == before[relative]
            for relative in ("security/sbom/npm.cdx.json", "security/sbom/sbom.cdx.json")
        )
    if not reproduced and not _generate_sbom(now):
        raise RuntimeError("scripts/generate_sbom.py failed")

    # Fail closed: whatever was written must pass the same gate CI runs.
    if _run([sys.executable, str(REPO_ROOT / "scripts" / "check_locks.py")]) != 0:
        raise RuntimeError("scripts/check_locks.py rejected the regenerated locks")
    return [relative for relative in DERIVED if _read(relative) != before[relative]]


def main(argv: list[str] | None = None) -> int:
    """CLI entry point. Returns a process exit code."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--timestamp",
        help="UTC ISO-8601 timestamp for a regenerated SBOM (default: now).",
    )
    parser.add_argument(
        "--refresh-advisories",
        action="store_true",
        help="Re-run pip-audit even when requirements.lock's pins did not change.",
    )
    args = parser.parse_args(argv)

    missing = [relative for relative in INPUTS if not (REPO_ROOT / relative).is_file()]
    missing += [
        relative
        for relative in ("security/sbom/requirements.lock", "security/sbom/requirements-dev.lock")
        if not (REPO_ROOT / relative).is_file()
    ]
    if missing:
        print(f"error: not found: {', '.join(missing)}", file=sys.stderr)
        return 2

    now = args.timestamp or datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    try:
        datetime.fromisoformat(now.replace("Z", "+00:00"))
    except ValueError:
        print(f"error: --timestamp is not valid ISO-8601: {now!r}", file=sys.stderr)
        return 2

    try:
        changed = refresh(now, refresh_advisories=args.refresh_advisories)
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    if changed:
        print("Regenerated:", *changed, sep="\n  ")
    else:
        print("Derived artifacts already in sync; nothing changed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
