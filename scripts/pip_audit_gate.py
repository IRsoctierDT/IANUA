#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Run the ``pip-audit`` merge gate with a dated, committed list of accepted advisories.

``pip-audit`` has one way to accept an advisory, ``--ignore-vuln ID``, and it is
permanent: nothing in the flag says who accepted it, why, for which version, or
until when. An advisory with no patched release leaves two choices without this
script — a gate that is red on every pull request until upstream ships, or a
bare flag in a workflow that outlives its reason. This is the third: every
accepted advisory is an entry in ``security/pip-audit-ignores.json``, and an
entry stops working on its own.

An entry is refused, and the gate **fails**, when:

* it has passed its ``expires`` date (at most :data:`MAX_LIFETIME_DAYS` after
  ``added``), so an acceptance is re-decided rather than inherited;
* the lock no longer pins ``package`` at exactly ``version``, so a bump cannot
  carry an old acceptance onto a version nobody assessed, and an entry left
  behind after the fix landed is reported instead of lingering;
* its ``guard`` string appears in any tracked Python file — the reachability
  claim the acceptance rests on, checked on every run rather than asserted once;
* the file is missing, unreadable, or malformed in any way. A broken list never
  means "no ignores, carry on" and never means "ignore everything".

The file may hold an empty list; then this is ``pip-audit`` with no flags.

Inputs: the ignore list and ``security/sbom/requirements.lock``, both repository
files. Output: ``pip-audit``'s own report and exit code. Exit codes: ``0`` no
unaccepted advisory · ``1`` an advisory, or ``pip-audit`` failed · ``2`` the
ignore list is invalid, expired or stale.

Security considerations: no shell; the one subprocess is a fixed argument vector
naming this interpreter, and the only values interpolated into it are advisory
ids that matched :data:`_ID`. Network access is ``pip-audit``'s advisory lookup,
an already sanctioned SCA step (AGENTS.md §7). Nothing is written.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess  # nosec B404 — fixed argv, shell=False, this interpreter only
import sys
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
IGNORES = REPO_ROOT / "security" / "pip-audit-ignores.json"
LOCK = REPO_ROOT / "security" / "sbom" / "requirements.lock"

SCHEMA_VERSION = 1
#: An acceptance is re-decided at least this often.
MAX_LIFETIME_DAYS = 30
#: Nothing is unlimited: a long list is a gate that has been switched off.
MAX_ENTRIES = 8
MAX_FILE_BYTES = 64 * 1024
MAX_TEXT = 600

_ID = re.compile(r"(?:CVE-\d{4}-\d{4,7}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|PYSEC-\d{4}-\d{1,6})")
_PACKAGE = re.compile(r"[a-z0-9](?:[a-z0-9._-]{0,62}[a-z0-9])?")
_VERSION = re.compile(r"[0-9][0-9A-Za-z.+!-]{0,63}")
_GUARD = re.compile(r"[A-Za-z_][A-Za-z0-9_.]{2,63}")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)==([^\s\\;]+)")
_FIELDS = frozenset(
    {
        "id",
        "package",
        "version",
        "added",
        "expires",
        "approved_by",
        "reason",
        "guard",
        "remove_when",
    }
)


class IgnoreListError(ValueError):
    """The ignore list cannot be used; the gate fails rather than guessing."""


@dataclass(frozen=True, slots=True)
class Ignore:
    """One accepted advisory, valid for one package version until one date."""

    id: str
    package: str
    version: str
    added: date
    expires: date
    guard: str


def _normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _text(entry: dict[str, object], key: str, pattern: re.Pattern[str] | None = None) -> str:
    value = entry[key]
    if not isinstance(value, str) or not value.strip() or len(value) > MAX_TEXT:
        raise IgnoreListError(f"ignore entry field {key!r} must be a non-empty string")
    if pattern is not None and not pattern.fullmatch(value):
        raise IgnoreListError(f"ignore entry field {key!r} is not in the expected form")
    return value


def _day(entry: dict[str, object], key: str) -> date:
    try:
        return date.fromisoformat(_text(entry, key, _DATE))
    except ValueError as exc:
        raise IgnoreListError(f"ignore entry field {key!r} is not a calendar date") from exc


def parse(document: object) -> tuple[Ignore, ...]:
    """Validate the decoded ignore list; raise :class:`IgnoreListError` otherwise.

    Unknown keys, missing keys, wrong types, duplicate ids, an ``expires`` not
    after ``added`` or more than :data:`MAX_LIFETIME_DAYS` after it are all
    refused. Nothing is repaired.
    """
    if not isinstance(document, dict) or set(document) != {"schema_version", "ignores"}:
        raise IgnoreListError("ignore list must be an object with schema_version and ignores")
    if document["schema_version"] != SCHEMA_VERSION or isinstance(document["schema_version"], bool):
        raise IgnoreListError(f"ignore list schema_version must be {SCHEMA_VERSION}")
    raw = document["ignores"]
    if not isinstance(raw, list) or len(raw) > MAX_ENTRIES:
        raise IgnoreListError(f"ignores must be a list of at most {MAX_ENTRIES} entries")
    parsed: list[Ignore] = []
    seen: set[str] = set()
    for entry in raw:
        if not isinstance(entry, dict) or set(entry) != _FIELDS:
            raise IgnoreListError(f"each ignore entry must have exactly the keys {sorted(_FIELDS)}")
        for key in ("approved_by", "reason", "remove_when"):
            _text(entry, key)
        item = Ignore(
            id=_text(entry, "id", _ID),
            package=_normalise(_text(entry, "package", _PACKAGE)),
            version=_text(entry, "version", _VERSION),
            added=_day(entry, "added"),
            expires=_day(entry, "expires"),
            guard=_text(entry, "guard", _GUARD),
        )
        if not item.added < item.expires <= item.added + timedelta(days=MAX_LIFETIME_DAYS):
            raise IgnoreListError(
                f"{item.id}: expires must be after added and within {MAX_LIFETIME_DAYS} days of it"
            )
        if item.id in seen:
            raise IgnoreListError(f"{item.id}: listed more than once")
        seen.add(item.id)
        parsed.append(item)
    return tuple(parsed)


def load(path: Path = IGNORES) -> tuple[Ignore, ...]:
    """Read and validate the committed ignore list."""
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise IgnoreListError(f"cannot read the ignore list at {path.name}") from exc
    if len(data) > MAX_FILE_BYTES:
        raise IgnoreListError("ignore list is larger than expected")
    try:
        document = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise IgnoreListError("ignore list is not valid UTF-8 JSON") from exc
    return parse(document)


def locked_versions(lock: Path = LOCK) -> dict[str, frozenset[str]]:
    """Every version the lock pins for each normalised package name."""
    try:
        lines = lock.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise IgnoreListError(f"cannot read the lock at {lock.name}") from exc
    pins: dict[str, set[str]] = {}
    for line in lines:
        match = _PIN.match(line)
        if match:
            pins.setdefault(_normalise(match.group(1)), set()).add(match.group(2))
    return {name: frozenset(versions) for name, versions in pins.items()}


def tracked_python(root: Path = REPO_ROOT) -> tuple[Path, ...]:
    """Tracked ``.py`` files, from git's index (no directory walk of untracked trees)."""
    completed = subprocess.run(  # noqa: S603  # nosec B603 B607 — fixed argv
        ["git", "-C", str(root), "ls-files", "-z", "--", "*.py"],  # noqa: S607
        check=False,
        capture_output=True,
    )
    if completed.returncode != 0:
        raise IgnoreListError("cannot list tracked files to check an ignore's guard")
    names = [name for name in completed.stdout.decode("utf-8").split("\0") if name]
    return tuple(root / name for name in names)


def problems(
    ignores: tuple[Ignore, ...],
    pins: dict[str, frozenset[str]],
    today: date,
    sources: tuple[Path, ...],
    exempt: frozenset[Path] = frozenset(),
) -> list[str]:
    """Why any entry may not be honoured today. Empty means all may."""
    found: list[str] = []
    for item in ignores:
        if today > item.expires:
            found.append(f"{item.id}: expired on {item.expires.isoformat()}; decide it again")
        if today < item.added:
            found.append(f"{item.id}: dated in the future ({item.added.isoformat()})")
        if pins.get(item.package) != frozenset({item.version}):
            found.append(
                f"{item.id}: the lock does not pin {item.package}=={item.version} and only that; "
                "the acceptance covers that version alone, so remove or re-decide the entry"
            )
        for path in sources:
            if path in exempt:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                found.append(f"{item.id}: cannot read {path.name} to check the guard")
                continue
            if item.guard in text:
                found.append(
                    f"{item.id}: {path.name} references {item.guard}, "
                    "which the acceptance says nothing here uses"
                )
    return found


def audit_argv(ignores: tuple[Ignore, ...], lock: Path = LOCK) -> list[str]:
    """The exact ``pip-audit`` invocation: the CI gate's flags plus one per entry."""
    argv = [sys.executable, "-m", "pip_audit", "--disable-pip", "-r", str(lock)]
    for item in ignores:
        argv += ["--ignore-vuln", item.id]
    return argv


def main(argv: list[str] | None = None) -> int:
    """Validate the ignore list, then run the audit. See the module docstring."""
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument(
        "--check",
        action="store_true",
        help="validate the ignore list against the lock and the tree; do not run pip-audit",
    )
    args = parser.parse_args(argv)
    try:
        ignores = load()
        # This file and its tests name guard strings by necessity.
        exempt = frozenset(
            {
                REPO_ROOT / "scripts" / "pip_audit_gate.py",
                REPO_ROOT / "tests" / "security" / "test_pip_audit_gate.py",
            }
        )
        sources = tracked_python() if ignores else ()
        found = problems(
            ignores, locked_versions(), datetime.now(UTC).date(), sources, exempt=exempt
        )
    except IgnoreListError as exc:
        print(f"pip-audit gate: {exc}", file=sys.stderr)
        return 2
    if found:
        for line in found:
            print(f"pip-audit gate: {line}", file=sys.stderr)
        return 2
    for item in ignores:
        print(
            f"pip-audit gate: accepting {item.id} on {item.package}=={item.version} "
            f"until {item.expires.isoformat()}"
        )
    if args.check:
        return 0
    completed = subprocess.run(audit_argv(ignores), cwd=REPO_ROOT, check=False)  # noqa: S603  # nosec B603
    return 0 if completed.returncode == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
