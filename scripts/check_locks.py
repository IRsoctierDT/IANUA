#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Assert the exported pip lockfiles stay consistent with ``uv.lock``.

``uv.lock`` is the dependency source of truth (AGENTS.md supply-chain controls).
The pip-format lockfiles under ``security/sbom/`` are *derived* from it
(``requirements.lock`` = the Linux/3.12 export, ``requirements-dev.lock`` = the
``[dev]`` export). When a dependency-update PR (e.g. Dependabot) bumps ``uv.lock``
but the derived locks are not regenerated, the SBOM/SCA inputs silently drift.

Two checks, both fail-closed:

* **Versions** (:func:`drift`) — every pinned ``name==version`` in a derived lock
  matches the version ``uv.lock`` records for that package.
* **Integrity** (:func:`integrity`) — every line is one of exactly three shapes
  (a comment or blank line, a ``name==version`` pin with an optional PEP 508
  marker, or an indented ``--hash=sha256:<64 hex>`` continuation); every pin
  carries at least one hash; and every hash is one ``uv.lock`` recorded for that
  exact package and version.

  The integrity check exists because CI installs ``requirements-dev.lock`` with
  ``pip install --require-hashes`` in jobs that hold repository access, and
  checking versions alone said nothing about what pip would actually fetch. A
  requirements file is a small command language: an ``--extra-index-url`` or
  ``--find-links`` line redirects every install to another host, an
  ``@ https://...`` reference installs from a URL, a ``-r``/``-c`` line pulls in
  a file nobody reviewed, and a per-requirement option can ride on a pin line.
  Each of those passed the version check unchanged, because none of them is a
  ``name==version`` that disagrees with ``uv.lock``. The grammar is therefore
  an **allow-list** of line shapes, not a list of known-bad options, and a hash
  must come from ``uv.lock`` so that a regenerated lock can only ever narrow
  what ``uv.lock`` already authorised.

  **The grammar is checked on the text pip will see, not on the text Python
  happens to decode** (:func:`decoded`). pip's requirements reader
  (``pip._internal.req.req_file._decode_req_file``) honours a byte-order mark
  and a PEP 263 ``coding[:=]`` declaration in either of the first two lines,
  and falls back to the locale encoding when UTF-8 fails. Found by review on
  #347 and measured with pip 26.2.1: prepending ``# coding: unicode_escape``
  and a comment holding the literal text ``\n--extra-index-url https://...``
  to the committed dev lock left this checker at exit 0, while pip decoded
  the escape into a newline and read ``--extra-index-url`` as its first
  directive. So a lock must carry no BOM and no encoding declaration (any
  line, stricter than pip's two), must decode as strict UTF-8, and may
  contain no control character but ``\n``. Under those conditions pip
  decodes the same bytes to the same string and splits it with the same
  ``str.splitlines()``, so the lines checked here are the lines pip reads.

It performs **no network access and no resolution** and imports only the
standard library, so it cannot produce false failures from a newer release
appearing on PyPI, and it can run before anything is installed. CI runs
``--syntax-only`` in static analysis, ahead of the hash-pinned install, and the
full check in the SBOM job; the Dependabot repair workflow runs the full check,
from ``main``'s copy of this file, before it commits.

Security consideration: inputs are local repository files; ``uv.lock`` is
parsed with the standard-library ``tomllib`` (no third-party TOML dependency).

Exit codes: ``0`` consistent · ``1`` drift or an integrity failure · ``2`` a
file was missing or ``uv.lock`` was unreadable.
"""

from __future__ import annotations

import argparse
import codecs
import re
import sys
import tomllib
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# A pinned requirement line: ``name==version`` optionally followed by a marker
# (`; ...`) or a line-continuation (`\`). Hash continuation lines are indented
# and never match (no leading name), so they are skipped.
_PIN_RE = re.compile(r"^([A-Za-z0-9._-]+)==([^\s;\\]+)")

# --- Integrity grammar (an allow-list of line shapes) -----------------------
#: A pin line, anchored at both ends: a PEP 508 name, ``==``, a version, an
#: optional marker, and an optional trailing continuation. Nothing else may sit
#: on the line, so a per-requirement option (``--config-settings``,
#: ``--global-option``) or a direct reference (``@ https://``) cannot ride on it.
_PIN_LINE = re.compile(
    r"^(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)"
    r"==(?P<version>[A-Za-z0-9][A-Za-z0-9.+!_-]*)"
    r"(?:\s*;\s*(?P<marker>[^\\]*?))?"
    r"(?P<cont>\s*\\)?$"
)
#: An indented sha256 hash continuation: lowercase hex, exactly 64 digits.
_HASH_LINE = re.compile(r"^\s+--hash=sha256:(?P<digest>[0-9a-f]{64})(?P<cont>\s*\\)?$")
#: The characters a PEP 508 environment marker needs here. ``--`` is refused
#: separately: it is how an option would start, and no marker contains it.
_MARKER_CHARS = re.compile(r"^[A-Za-z0-9_.'\" <>=!~(),-]+$")
#: pip's own PEP 263 pattern (``req_file.PEP263_ENCODING_RE``), searched here
#: on every line rather than pip's first two: no lock needs one anywhere.
_ENCODING_DECLARATION = re.compile(rb"coding[:=]\s*([-\w.]+)")
#: Every byte-order mark pip strips (``req_file.BOMS``). UTF-8's is three
#: bytes; the UTF-16 marks are prefixes of the UTF-32 LE one, so any match
#: is refused regardless of order.
_BOMS = (
    codecs.BOM_UTF8,
    codecs.BOM_UTF32,
    codecs.BOM_UTF32_BE,
    codecs.BOM_UTF32_LE,
    codecs.BOM_UTF16,
    codecs.BOM_UTF16_BE,
    codecs.BOM_UTF16_LE,
)


def _normalise(name: str) -> str:
    """PEP 503 name normalisation, so ``Foo_Bar`` and ``foo-bar`` compare equal."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _uv_packages(uv_lock: Path) -> list[dict[str, object]]:
    """Return ``uv.lock``'s ``[[package]]`` tables (a list of mappings)."""
    data = tomllib.loads(uv_lock.read_text(encoding="utf-8"))
    packages = data.get("package", [])
    if not isinstance(packages, list):
        raise ValueError("uv.lock: [[package]] is not an array of tables")
    return [pkg for pkg in packages if isinstance(pkg, dict)]


def uv_lock_versions(uv_lock: Path) -> dict[str, str]:
    """Return ``{normalised-name: version}`` for every package pinned in ``uv.lock``."""
    return {_normalise(str(pkg["name"])): str(pkg["version"]) for pkg in _uv_packages(uv_lock)}


def uv_lock_hashes(uv_lock: Path) -> dict[tuple[str, str], frozenset[str]]:
    """Return ``{(normalised-name, version): {sha256 hex, ...}}`` from ``uv.lock``.

    Collects the hash of the sdist and of every wheel ``uv.lock`` records for a
    package version. Only ``sha256:`` hashes are kept — the only algorithm the
    integrity grammar accepts — and the ``sha256:`` prefix is stripped.
    """
    hashes: dict[tuple[str, str], set[str]] = {}
    for pkg in _uv_packages(uv_lock):
        key = (_normalise(str(pkg["name"])), str(pkg["version"]))
        found = hashes.setdefault(key, set())
        wheels = pkg.get("wheels") or []
        dists = [pkg.get("sdist"), *(wheels if isinstance(wheels, list) else [])]
        for dist in dists:
            if isinstance(dist, dict):
                value = dist.get("hash")
                if isinstance(value, str) and value.startswith("sha256:"):
                    found.add(value.removeprefix("sha256:"))
    return {key: frozenset(value) for key, value in hashes.items()}


def decoded(lockfile: Path) -> tuple[str | None, list[str]]:
    """Return ``(text, problems)``: the text pip would read, or ``None`` and why not.

    ``text`` is returned only when pip's decoding is provably the same as a
    strict UTF-8 decode — no byte-order mark, no encoding declaration, valid
    UTF-8, and no control character other than ``\\n`` — so that every
    later check runs on exactly the lines pip will parse.
    """
    where = lockfile.name
    data = lockfile.read_bytes()
    problems: list[str] = []
    if any(data.startswith(bom) for bom in _BOMS):
        problems.append(f"{where}: starts with a byte-order mark (pip would re-decode the file)")
    for number, line in enumerate(data.split(b"\n"), 1):
        if _ENCODING_DECLARATION.search(line):
            problems.append(
                f"{where}:{number}: an encoding declaration (pip would decode the file with it)"
            )
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        problems.append(
            f"{where}: not valid UTF-8 at byte {exc.start} (pip would guess an encoding)"
        )
        return None, problems
    for number, text_line in enumerate(text.split("\n"), 1):
        if any(ord(char) < 0x20 or 0x7F <= ord(char) < 0xA0 for char in text_line):
            problems.append(f"{where}:{number}: a control character other than a newline")
            break
    if problems:
        return None, problems
    return text, []


def drift(lockfile: Path, uv_versions: dict[str, str]) -> list[str]:
    """Return human-readable drift messages for ``lockfile`` vs ``uv.lock``.

    A line drifts when its pinned version differs from ``uv.lock``'s, or when the
    package is absent from ``uv.lock`` entirely. An empty list means consistent.
    """
    problems: list[str] = []
    # Undecodable bytes are integrity()'s to report; here they must not crash.
    for line in lockfile.read_bytes().decode("utf-8", errors="replace").splitlines():
        match = _PIN_RE.match(line)
        if not match:
            continue
        name, version = _normalise(match.group(1)), match.group(2)
        expected = uv_versions.get(name)
        if expected != version:
            problems.append(
                f"{lockfile.name}: {name}=={version} (uv.lock has {expected or 'MISSING'})"
            )
    return problems


def integrity(lockfile: Path, uv_hashes: dict[tuple[str, str], frozenset[str]] | None) -> list[str]:
    """Return integrity failures for ``lockfile`` (see the module docstring).

    Checks, per line: the line is a comment/blank, a pin, or a hash
    continuation, and nothing else; a pin's marker uses only marker characters
    and no ``--``; a hash follows a pin whose previous line continued; and,
    unless ``uv_hashes`` is ``None``, every hash is one ``uv.lock`` records for
    that pin's exact version. Per pin: at least one hash. An empty list means
    the file passed.

    ``uv_hashes=None`` is the syntax-only mode (``--syntax-only``): what must
    hold of any lock before ``pip install --require-hashes`` reads it, even a
    stale one on an unrepaired dependency PR, whose superseded versions are by
    definition absent from ``uv.lock``.
    """
    text, problems = decoded(lockfile)
    if text is None:
        return problems
    where = lockfile.name
    current: tuple[str, str] | None = None
    current_hashes = 0
    continued = False

    def close_pin() -> None:
        if current is not None and current_hashes == 0:
            problems.append(f"{where}: {current[0]}=={current[1]} carries no --hash")

    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            if continued:
                problems.append(f"{where}:{number}: a continuation ends in a comment or blank")
            continued = False
            continue
        hash_match = _HASH_LINE.match(line)
        if hash_match:
            if current is None or not continued:
                problems.append(f"{where}:{number}: a --hash line that continues no pin")
            else:
                current_hashes += 1
                if uv_hashes is not None and hash_match.group("digest") not in uv_hashes.get(
                    current, frozenset()
                ):
                    problems.append(
                        f"{where}:{number}: {current[0]}=={current[1]} hash "
                        f"sha256:{hash_match.group('digest')[:12]}... is not recorded in uv.lock"
                    )
            continued = hash_match.group("cont") is not None
            continue
        pin_match = _PIN_LINE.match(line)
        if pin_match and not continued:
            marker = pin_match.group("marker")
            if marker is not None and (not _MARKER_CHARS.match(marker) or "--" in marker):
                problems.append(f"{where}:{number}: a marker outside the allowed grammar")
            close_pin()
            current = (_normalise(pin_match.group("name")), pin_match.group("version"))
            current_hashes = 0
            continued = pin_match.group("cont") is not None
            continue
        # Anything else is refused: an option line (`--index-url`, `-r`, `-e`),
        # a direct URL reference, a stray continuation, an unhashed algorithm.
        problems.append(f"{where}:{number}: not a pin, hash or comment line: {stripped[:60]!r}")
        continued = False
    close_pin()
    if continued:
        problems.append(f"{where}: the file ends inside a line continuation")
    return problems


def main(argv: list[str] | None = None) -> int:
    """CLI entry point. Returns a process exit code."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--uv-lock", type=Path, default=REPO_ROOT / "uv.lock")
    parser.add_argument(
        "--lock",
        type=Path,
        action="append",
        dest="locks",
        help="A derived pip lockfile to check (repeatable).",
    )
    parser.add_argument(
        "--syntax-only",
        action="store_true",
        help=(
            "Check only the line grammar and that every pin is hashed — no comparison "
            "with uv.lock. What CI runs before installing from a lock."
        ),
    )
    args = parser.parse_args(argv)
    locks: list[Path] = args.locks or [
        REPO_ROOT / "security" / "sbom" / "requirements.lock",
        REPO_ROOT / "security" / "sbom" / "requirements-dev.lock",
    ]

    for path in (args.uv_lock, *locks):
        if not path.is_file():
            print(f"error: not found: {path}", file=sys.stderr)
            return 2

    if args.syntax_only:
        problems = [msg for lock in locks for msg in integrity(lock, None)]
        if problems:
            print("Derived pip locks are malformed:", file=sys.stderr)
            for msg in problems[:200]:
                print(f"  {msg}", file=sys.stderr)
            return 1
        print(f"OK: {len(locks)} pip lock(s) well-formed and fully hashed")
        return 0

    try:
        uv_versions = uv_lock_versions(args.uv_lock)
        uv_hashes = uv_lock_hashes(args.uv_lock)
    except (tomllib.TOMLDecodeError, KeyError, ValueError) as exc:
        print(f"error: uv.lock is unreadable: {exc}", file=sys.stderr)
        return 2

    problems = [msg for lock in locks for msg in drift(lock, uv_versions)]
    problems += [msg for lock in locks for msg in integrity(lock, uv_hashes)]
    if problems:
        print("Derived pip locks have drifted from uv.lock — regenerate them", file=sys.stderr)
        print("(python scripts/refresh_derived.py; see security/sbom/README.md):", file=sys.stderr)
        for msg in problems[:200]:
            print(f"  {msg}", file=sys.stderr)
        if len(problems) > 200:
            print(f"  ... and {len(problems) - 200} more", file=sys.stderr)
        return 1

    print(f"OK: pip locks consistent with uv.lock ({len(uv_versions)} packages)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
