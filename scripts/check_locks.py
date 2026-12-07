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

  ``uv.lock`` may record one package at **several** versions: its universal
  resolution forks, and each ``[[package]]`` entry then carries the
  ``resolution-markers`` it applies to (``numpy`` is 2.4.6 below Python 3.12
  and 2.5.0 from it). For such a package "the version ``uv.lock`` records" is
  a question about an environment, so each lock declares the environments it
  must be right for (:data:`LOCK_ENVIRONMENTS`) and, in every one of them, a
  pin that applies there must be the version ``uv.lock`` resolves there. The
  markers are evaluated by :func:`marker_holds`, a deliberately small
  standard-library evaluator that **refuses** anything outside the grammar it
  models rather than guessing.

  Until this was written the checker kept one version per name — whichever
  entry ``uv.lock`` listed last. ``numpy`` and ``scipy`` passed only because
  the Linux/3.12 version happens to be listed last; when a ``cryptography``
  bump forked ``cffi`` (2.1.0 below Python 3.15, 2.1.1 from it; measured on
  #386) the correct 3.12 pin was reported as drift, regeneration failed on its
  own output, and the Dependabot repair workflow could not commit. Accepting
  *any* version ``uv.lock`` records for the name would have removed that
  failure and weakened the check: a pin left at the wrong fork's version
  would pass. Evaluating the markers does neither.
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
from collections.abc import Mapping, Sequence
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


# --- Environments and markers (forked packages only) ------------------------
#: PEP 508 marker environment for the SBOM/SCA deployment target (Linux/3.12).
#: ``scripts/refresh_locks.py`` compiles ``requirements.lock`` for exactly this
#: environment and imports the constant from here, so the lock is generated and
#: checked against one definition.
TARGET_ENVIRONMENT: dict[str, str] = {
    "python_version": "3.12",
    "python_full_version": "3.12.4",
    "sys_platform": "linux",
    "os_name": "posix",
    "platform_system": "Linux",
    "platform_machine": "x86_64",
    "implementation_name": "cpython",
    "platform_python_implementation": "CPython",
}

_PLATFORMS: tuple[tuple[str, str, str, str], ...] = (
    # sys_platform, os_name, platform_system, platform_machine
    ("linux", "posix", "Linux", "x86_64"),
    ("darwin", "posix", "Darwin", "arm64"),
    ("win32", "nt", "Windows", "AMD64"),
    ("emscripten", "posix", "Emscripten", "wasm32"),
)
_IMPLEMENTATIONS: tuple[tuple[str, str], ...] = (("cpython", "CPython"), ("pypy", "PyPy"))
#: Minor versions sampled for a universal lock: ``requires-python`` is
#: ``>=3.11``, and 3.15 is the newest release ``uv.lock`` currently forks on.
_PYTHON_MINORS: tuple[int, ...] = (11, 12, 13, 14, 15)

#: The environments a universal export (``uv export``) is checked in. A sample,
#: not a proof: a fork on a boundary outside this grid (a Python release past
#: 3.15, another platform) is compared only on the points listed here.
UNIVERSAL_ENVIRONMENTS: tuple[dict[str, str], ...] = tuple(
    {
        "python_version": f"3.{minor}",
        "python_full_version": f"3.{minor}.0",
        "sys_platform": sys_platform,
        "os_name": os_name,
        "platform_system": system,
        "platform_machine": machine,
        "implementation_name": implementation,
        "platform_python_implementation": platform_implementation,
    }
    for minor in _PYTHON_MINORS
    for sys_platform, os_name, system, machine in _PLATFORMS
    for implementation, platform_implementation in _IMPLEMENTATIONS
)

#: The environments each derived lock must be right for, **declared by file
#: name and never inferred** from the lock's contents. A lock not named here
#: is checked exactly as before for single-version packages and is refused for
#: a forked one, since there is no environment to answer the question in.
LOCK_ENVIRONMENTS: dict[str, tuple[dict[str, str], ...]] = {
    "requirements.lock": (TARGET_ENVIRONMENT,),
    "requirements-dev.lock": UNIVERSAL_ENVIRONMENTS,
}

#: Marker variables compared as versions; every other variable is a string.
_VERSION_VARIABLES = frozenset({"python_version", "python_full_version"})
_MARKER_TOKEN = re.compile(
    r"\s*(?:(?P<paren>[()])|(?P<op>==|!=|<=|>=|<|>)"
    r"|'(?P<single>[^'\"]*)'|\"(?P<double>[^'\"]*)\"|(?P<word>[A-Za-z_][A-Za-z0-9_]*))"
)
_VERSION_LITERAL = re.compile(r"^\d+(?:\.\d+)*(?P<wildcard>\.\*)?$")
#: A quoted string pip might read as a PEP 440 version (optional ``v``, then a
#: digit). Deliberately wider than what parses: refusing too much fails closed.
_VERSION_LIKE = re.compile(r"^\s*[vV]?\d")
#: Bounds on what is parsed at all. The longest marker in the shipped files is
#: under 150 characters; these are ceilings, not expectations.
_MAX_MARKER_LENGTH = 2000
_MAX_MARKER_DEPTH = 16


class MarkerError(ValueError):
    """A marker lies outside the grammar :func:`marker_holds` evaluates."""


def _version_tuple(text: str) -> tuple[tuple[int, ...], bool]:
    """Return ``(release numbers, has a trailing .*)`` or raise :class:`MarkerError`."""
    match = _VERSION_LITERAL.match(text)
    if match is None:
        raise MarkerError(f"not a plain release version: {text!r}")
    wildcard = match.group("wildcard") is not None
    digits = text.removesuffix(".*") if wildcard else text
    return tuple(int(part) for part in digits.split(".")), wildcard


def _compare_versions(left: str, op: str, right: str) -> bool:
    """Compare an environment's version ``left`` with the literal ``right``."""
    have, have_wildcard = _version_tuple(left)
    want, wildcard = _version_tuple(right)
    if have_wildcard:
        raise MarkerError(f"an environment version cannot be a wildcard: {left!r}")
    if wildcard:
        if op not in ("==", "!="):
            raise MarkerError(f"a wildcard version with {op!r}")
        return (have[: len(want)] == want) is (op == "==")
    width = max(len(have), len(want))
    a = have + (0,) * (width - len(have))
    b = want + (0,) * (width - len(want))
    if op == "==":
        return a == b
    if op == "!=":
        return a != b
    if op == "<":
        return a < b
    if op == "<=":
        return a <= b
    if op == ">":
        return a > b
    if op == ">=":
        return a >= b
    raise MarkerError(f"operator {op!r} is not defined for versions")


class _MarkerParser:
    """Recursive-descent evaluator for one marker in one environment.

    Grammar: ``expr := term ('or' term)*``, ``term := atom ('and' atom)*``,
    ``atom := '(' expr ')' | operand op operand`` where an operand is a marker
    variable or a quoted string and ``op`` is ``== != < <= > >= in`` or
    ``not in``. Every comparison has exactly one variable and one quoted string,
    and a version variable stands on the left.
    """

    def __init__(self, marker: str, environment: Mapping[str, str]) -> None:
        if len(marker) > _MAX_MARKER_LENGTH:
            raise MarkerError("marker is longer than the evaluator accepts")
        self._tokens = self._tokenise(marker)
        self._index = 0
        self._environment = environment

    @staticmethod
    def _tokenise(marker: str) -> list[tuple[str, str]]:
        tokens: list[tuple[str, str]] = []
        position = 0
        text = marker.strip()
        while position < len(text):
            match = _MARKER_TOKEN.match(text, position)
            if match is None or match.end() == position:
                raise MarkerError(f"unexpected text in marker at offset {position}")
            position = match.end()
            for kind in ("paren", "op", "word"):
                if match.group(kind) is not None:
                    tokens.append((kind, match.group(kind)))
                    break
            else:
                literal = match.group("single")
                tokens.append(
                    ("literal", literal if literal is not None else match.group("double"))
                )
        if not tokens:
            raise MarkerError("empty marker")
        return tokens

    def _peek(self) -> tuple[str, str] | None:
        return self._tokens[self._index] if self._index < len(self._tokens) else None

    def _take(self) -> tuple[str, str]:
        token = self._peek()
        if token is None:
            raise MarkerError("marker ends early")
        self._index += 1
        return token

    def evaluate(self) -> bool:
        """Return the marker's truth value, having consumed every token."""
        result = self._expr(0)
        if self._peek() is not None:
            raise MarkerError(f"unexpected {self._peek()!r} after a complete marker")
        return result

    def _expr(self, depth: int) -> bool:
        result = self._term(depth)
        while self._peek() == ("word", "or"):
            self._take()
            # Evaluate both sides: an unsupported right-hand side must be
            # refused even when the left-hand side already decides the value.
            right = self._term(depth)
            result = result or right
        return result

    def _term(self, depth: int) -> bool:
        result = self._atom(depth)
        while self._peek() == ("word", "and"):
            self._take()
            right = self._atom(depth)
            result = result and right
        return result

    def _atom(self, depth: int) -> bool:
        if self._peek() == ("paren", "("):
            if depth >= _MAX_MARKER_DEPTH:
                raise MarkerError("marker is nested deeper than the evaluator accepts")
            self._take()
            result = self._expr(depth + 1)
            if self._take() != ("paren", ")"):
                raise MarkerError("unbalanced parenthesis")
            return result
        left_kind, left = self._operand()
        op = self._operator()
        right_kind, right = self._operand()
        # Exactly one variable and one quoted string. pip (packaging.markers)
        # substitutes the environment for ONE side only: in ``sys_platform !=
        # sys_platform`` the right side is the literal text "sys_platform", so
        # the marker is true where substituting both makes it false — a pin pip
        # would install read here as one that never applies. Found by review on
        # #389 and measured: such a pin at the wrong fork's version passed.
        # Two quoted strings name no environment key at all and pip raises.
        if (left_kind == "literal") == (right_kind == "literal"):
            raise MarkerError("a comparison needs exactly one variable and one quoted string")
        if "version" in (left_kind, right_kind):
            if left_kind != "version":
                raise MarkerError("a version variable must be on the left of its comparison")
            if op in ("in", "not in"):
                raise MarkerError(f"{op!r} applied to a version variable")
            return _compare_versions(left, op, right)
        literal = right if right_kind == "literal" else left
        if _VERSION_LIKE.match(literal) and op not in ("in", "not in"):
            # pip compares as PEP 440 versions whenever the quoted string
            # parses as one, whatever the variable; that is not modelled.
            raise MarkerError(f"a version-like string compared with a string variable: {literal!r}")
        if op == "==":
            return left == right
        if op == "!=":
            return left != right
        if op == "in":
            return left in right
        if op == "not in":
            return left not in right
        raise MarkerError(f"operator {op!r} is not defined for strings")

    def _operand(self) -> tuple[str, str]:
        """Return ``(kind, value)``: kind is ``literal``, ``version`` or ``string``."""
        kind, value = self._take()
        if kind == "literal":
            return "literal", value
        if kind == "word" and value in self._environment:
            return ("version" if value in _VERSION_VARIABLES else "string"), self._environment[
                value
            ]
        raise MarkerError(f"not a known marker variable or quoted string: {value!r}")

    def _operator(self) -> str:
        kind, value = self._take()
        if kind == "op":
            return value
        if (kind, value) == ("word", "in"):
            return "in"
        if (kind, value) == ("word", "not") and self._peek() == ("word", "in"):
            self._take()
            return "not in"
        raise MarkerError(f"not a comparison operator: {value!r}")


def marker_holds(marker: str, environment: Mapping[str, str]) -> bool:
    """Return whether the PEP 508 ``marker`` is true in ``environment``.

    A strict subset of PEP 508, sufficient for what ``uv`` writes in
    ``resolution-markers`` and on ``uv export`` pin lines: ``and``/``or``,
    parentheses, ``== != < <= > >=`` on ``python_version`` and
    ``python_full_version`` (plain release numbers, ``.*`` allowed with
    ``==``/``!=``), and ``== != in`` / ``not in`` on the string variables in
    ``environment``. Anything else — ``extra``, ``~=``, ``===``, a
    pre-release, an unknown variable, an ordering comparison on a string, a
    variable compared with a variable or a string with a string, a version
    variable on the right, a version-like string against a string variable —
    raises :class:`MarkerError`. It never evaluates code and never guesses:
    callers turn the error into a failed check.
    """
    return _MarkerParser(marker, environment).evaluate()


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


def uv_lock_versions(uv_lock: Path) -> dict[str, dict[str, tuple[str, ...]]]:
    """Return ``{normalised-name: {version: resolution-markers}}`` from ``uv.lock``.

    Most packages have one version and no markers. A package ``uv``'s universal
    resolution forked has one entry per version, each carrying the
    ``resolution-markers`` (alternatives; any one suffices) it applies to. An
    empty tuple means "everywhere". Raises ``ValueError`` when
    ``resolution-markers`` is not a list of strings.
    """
    versions: dict[str, dict[str, tuple[str, ...]]] = {}
    for pkg in _uv_packages(uv_lock):
        markers = pkg.get("resolution-markers", [])
        if not isinstance(markers, list) or not all(isinstance(m, str) for m in markers):
            raise ValueError(f"uv.lock: {pkg['name']}: resolution-markers is not a list of strings")
        by_version = versions.setdefault(_normalise(str(pkg["name"])), {})
        version = str(pkg["version"])
        if version in by_version and not (by_version[version] and markers):
            by_version[version] = ()  # one unconditional entry makes the version unconditional
        else:
            by_version[version] = (*by_version.get(version, ()), *markers)
    return versions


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


def _environment_label(environment: Mapping[str, str]) -> str:
    """A short human-readable name for ``environment`` in a drift message."""
    return (
        f"{environment.get('platform_python_implementation', '?')} "
        f"{environment.get('python_version', '?')} on {environment.get('sys_platform', '?')}"
    )


def _forked_drift(
    where: str,
    name: str,
    pins: list[tuple[str, str | None]],
    by_version: Mapping[str, tuple[str, ...]],
    environments: Sequence[Mapping[str, str]] | None,
) -> list[str]:
    """Return drift messages for one package ``uv.lock`` records at several versions.

    In every declared environment: the pins whose marker holds there (a pin
    with no marker holds everywhere) must number at most one, and that one must
    be a version whose ``resolution-markers`` hold there too. A pin that
    applies where ``uv.lock`` resolves no version of the package fails. One
    message per offending pin, naming the first environment and how many more.
    """
    recorded = ", ".join(sorted(by_version))
    if not environments:
        return [
            f"{where}: {name} is pinned at several versions in uv.lock ({recorded}) and "
            f"no environment is declared for this lock (LOCK_ENVIRONMENTS)"
        ]
    problems: list[str] = []
    wrong: dict[str, list[str]] = {}
    clashes: list[str] = []
    try:
        for environment in environments:
            expected = {
                version
                for version, markers in by_version.items()
                if not markers or any(marker_holds(m, environment) for m in markers)
            }
            active = [
                version
                for version, marker in pins
                if marker is None or marker_holds(marker, environment)
            ]
            label = _environment_label(environment)
            if len(active) > 1:
                clashes.append(label)
            for version in active:
                if version not in expected:
                    has = ", ".join(sorted(expected)) or "no version"
                    wrong.setdefault(version, []).append(f"{label} (uv.lock has {has})")
    except MarkerError as exc:
        return [f"{where}: {name}: a marker cannot be evaluated, so the pin is refused: {exc}"]
    for version, places in wrong.items():
        more = f" and {len(places) - 1} more environment(s)" if len(places) > 1 else ""
        problems.append(f"{where}: {name}=={version} applies on {places[0]}{more}")
    if clashes:
        more = f" and {len(clashes) - 1} more environment(s)" if len(clashes) > 1 else ""
        problems.append(f"{where}: {name} has more than one pin applying on {clashes[0]}{more}")
    return problems


def drift(
    lockfile: Path,
    uv_versions: Mapping[str, Mapping[str, tuple[str, ...]]],
    environments: Sequence[Mapping[str, str]] | None = None,
) -> list[str]:
    """Return human-readable drift messages for ``lockfile`` vs ``uv.lock``.

    A line drifts when its pinned version differs from ``uv.lock``'s, or when the
    package is absent from ``uv.lock`` entirely. For a package ``uv.lock``
    records at several versions the comparison is made per environment
    (:func:`_forked_drift`) over ``environments`` — the ones this lock must be
    right for; with none given such a package is refused rather than matched
    against any of its versions. An empty list means consistent.
    """
    problems: list[str] = []
    forked: dict[str, list[tuple[str, str | None]]] = {}
    # Undecodable bytes are integrity()'s to report; here they must not crash.
    for line in lockfile.read_bytes().decode("utf-8", errors="replace").splitlines():
        match = _PIN_RE.match(line)
        if not match:
            continue
        name, version = _normalise(match.group(1)), match.group(2)
        recorded = uv_versions.get(name, {})
        if len(recorded) > 1:
            _, _, rest = line.partition(";")
            marker = rest.strip().removesuffix("\\").strip()
            forked.setdefault(name, []).append((version, marker or None))
            continue
        if version not in recorded:
            expected = next(iter(recorded), "MISSING")
            problems.append(f"{lockfile.name}: {name}=={version} (uv.lock has {expected})")
    for name, pins in forked.items():
        problems += _forked_drift(lockfile.name, name, pins, uv_versions[name], environments)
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

    problems = [
        msg for lock in locks for msg in drift(lock, uv_versions, LOCK_ENVIRONMENTS.get(lock.name))
    ]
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
