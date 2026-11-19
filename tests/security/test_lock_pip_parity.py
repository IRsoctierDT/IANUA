# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""``check_locks.py`` validates the lines **pip** will read, not a lookalike.

The lock-integrity grammar is only a control if the text it checks is the text
pip installs from. Review on #347 showed that it was not: pip's requirements
reader honours a byte-order mark and a PEP 263 ``coding[:=]`` declaration, so
``# coding: unicode_escape`` plus a comment holding the literal ``\\n--extra-
index-url ...`` passed the checker at exit 0 while pip read
``--extra-index-url`` as its first directive.

This module asserts the property against **pip's own code**, so it cannot drift
from a paraphrase of it:

* **Parity on what is accepted.** For each shipped lock, pip's decoder returns
  exactly the text ``check_locks.decoded`` returns, and every logical line
  pip's preprocessor yields (continuations joined, comments stripped,
  environment variables expanded) is a pin followed only by hashes.
* **Refusal of what diverges.** Each planted lock below makes pip's view differ
  from a plain UTF-8 read; the checker refuses every one of them. The first is
  the review's own payload, and pip is shown to read its directive, so the
  test is not vacuous.

pip's ``_decode_req_file`` and ``preprocess`` are internal names. If a pip
release moves them this module fails rather than skips: whoever bumps pip
re-reads the decoder, which is the point.
"""

from __future__ import annotations

import codecs
import re
from pathlib import Path

import pytest

from scripts.check_locks import decoded, integrity, uv_lock_hashes

_REPO = Path(__file__).resolve().parents[2]
_LOCKS = [
    _REPO / "security" / "sbom" / "requirements.lock",
    _REPO / "security" / "sbom" / "requirements-dev.lock",
]
_LOGICAL_PIN = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._-]*==\S+(?:\s*;[^-]*?)?(?:\s+--hash=sha256:[0-9a-f]{64})+\s*$"
)

try:
    from pip._internal.req.req_file import _decode_req_file, preprocess
except ImportError as exc:  # pragma: no cover - fails loudly by design
    raise AssertionError(
        "pip moved its requirements-file decoder; re-read it and update this test"
    ) from exc


def _pip_text(path: Path) -> str:
    return _decode_req_file(path.read_bytes(), str(path))


def _pip_lines(text: str) -> list[str]:
    return [line for _, line in preprocess(text)]


@pytest.mark.security
@pytest.mark.parametrize("lock", _LOCKS, ids=lambda p: p.name)
def test_pip_reads_exactly_the_text_the_checker_validated(lock: Path) -> None:
    text, problems = decoded(lock)
    assert problems == []
    assert _pip_text(lock) == text


@pytest.mark.security
@pytest.mark.parametrize("lock", _LOCKS, ids=lambda p: p.name)
def test_every_logical_line_pip_reads_is_a_hashed_pin(lock: Path) -> None:
    lines = _pip_lines(_pip_text(lock))
    assert lines, "a lock pip reads as empty proves nothing"
    stray = [line[:80] for line in lines if not _LOGICAL_PIN.match(line)]
    assert stray == [], f"pip reads lines that are not hashed pins: {stray}"


_SHIPPED = (_REPO / "security" / "sbom" / "requirements-dev.lock").read_bytes()
_DIRECTIVE = b"--extra-index-url https://example.invalid/simple"

#: Each makes pip's text differ from a plain UTF-8 read of the same bytes.
PLANTS: dict[str, bytes] = {
    "unicode_escape": b"# coding: unicode_escape\n# x \\n" + _DIRECTIVE + b"\n" + _SHIPPED,
    "utf-16-bom": (_DIRECTIVE.decode() + "\n").encode("utf-16"),
    "utf-8-bom": codecs.BOM_UTF8 + _SHIPPED,
    "latin-1-declaration": b"# -*- coding: latin-1 -*-\n# caf\xe9\n" + _SHIPPED,
}


@pytest.mark.security
def test_the_review_payload_is_live_against_pip() -> None:
    # Without this, the refusal below could be refusing a harmless file.
    lines = _pip_lines(_decode_req_file(PLANTS["unicode_escape"], "planted"))
    assert lines[0] == _DIRECTIVE.decode()


@pytest.mark.security
@pytest.mark.parametrize("name", sorted(PLANTS))
def test_every_planted_divergence_is_refused(name: str, tmp_path: Path) -> None:
    lock = tmp_path / "requirements-dev.lock"
    lock.write_bytes(PLANTS[name])
    hashes = uv_lock_hashes(_REPO / "uv.lock")
    assert integrity(lock, hashes), f"{name}: accepted a lock pip reads differently"
    assert integrity(lock, None), f"{name}: --syntax-only accepted it"
