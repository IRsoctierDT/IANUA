# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Security tests: ``read_text_file`` reads what was validated, boundedly, or refuses.

The shipped tool used to check the size with ``stat()`` and then read the
whole file with ``Path.read_text``, so the limit described the file as it was
at the check and not the bytes returned, and a non-UTF-8 file surfaced as the
transport's generic ``internal error`` (measured). It now validates and
canonicalizes the path in a ``validate`` step, re-resolves it in the handler,
and reads through one descriptor: regular files only, at most the limit, strict
UTF-8, each refusal a ``ValidationError``.
"""

from __future__ import annotations

import io
import json
import os
import threading
from pathlib import Path
from typing import Any

import pytest

import mcp.server
from agents.tools.validation import ValidationError
from mcp.server import MAX_READ_BYTES, _read_regular_bounded, build_default_registry
from mcp.server import read_text_file_tool as make_tool
from mcp.transport import serve

pytestmark = pytest.mark.security


def _call(path: str) -> str:
    return json.dumps(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "read_text_file", "arguments": {"path": path}},
        }
    )


def test_non_utf8_file_is_a_tool_error_not_an_internal_error(tmp_path: Path) -> None:
    """The caller learns the file is not text, through the tool's own error path."""
    (tmp_path / "bin.dat").write_bytes(b"\xff\xfe\x00not text")
    registry = build_default_registry(tmp_path)
    with pytest.raises(ValidationError, match="not a UTF-8 text file"):
        registry.dispatch("read_text_file", {"path": "bin.dat"})
    out = io.StringIO()
    serve(registry, iter([_call("bin.dat")]), out)
    response = json.loads(out.getvalue())
    assert "error" not in response
    assert response["result"]["isError"] is True


def test_limit_is_enforced_on_the_bytes_read(tmp_path: Path) -> None:
    """Exactly the limit is read; one byte more is refused."""
    tool = make_tool(tmp_path, max_bytes=8)
    (tmp_path / "at.txt").write_bytes(b"12345678")
    (tmp_path / "over.txt").write_bytes(b"123456789")
    assert tool.handler({"path": "at.txt"})["content"] == "12345678"
    with pytest.raises(ValidationError, match="8-byte read limit"):
        tool.handler({"path": "over.txt"})


def test_read_never_asks_for_more_than_the_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """However large the file, at most ``limit + 1`` bytes are requested from it.

    This is what bounds a file that grows between any size check and the read:
    no size is consulted, only what the descriptor returns.
    """
    (tmp_path / "big.txt").write_bytes(b"a" * (MAX_READ_BYTES * 3))
    requested: list[int] = []
    real_read = os.read

    def counting_read(fd: int, n: int) -> bytes:
        requested.append(n)
        return real_read(fd, n)

    monkeypatch.setattr(mcp.server.os, "read", counting_read)
    with pytest.raises(ValidationError, match="read limit"):
        build_default_registry(tmp_path).dispatch("read_text_file", {"path": "big.txt"})
    assert sum(requested) <= MAX_READ_BYTES + 1


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs POSIX FIFOs")
def test_fifo_in_the_root_is_refused_without_blocking(tmp_path: Path) -> None:
    """Opening a FIFO with no writer must not hang the server's only loop."""
    os.mkfifo(tmp_path / "pipe")
    registry = build_default_registry(tmp_path)
    outcome: list[BaseException] = []

    def attempt() -> None:
        try:
            registry.dispatch("read_text_file", {"path": "pipe"})
        except BaseException as exc:
            outcome.append(exc)

    worker = threading.Thread(target=attempt, daemon=True)
    worker.start()
    worker.join(timeout=5)
    assert not worker.is_alive(), "read_text_file blocked opening a FIFO"
    assert len(outcome) == 1
    assert isinstance(outcome[0], ValidationError)


@pytest.mark.parametrize("name", ["missing.txt", "a_dir"])
def test_missing_file_and_directory_are_not_files(tmp_path: Path, name: str) -> None:
    (tmp_path / "a_dir").mkdir()
    with pytest.raises(ValidationError, match="not a file"):
        build_default_registry(tmp_path).dispatch("read_text_file", {"path": name})


def test_descriptor_open_refuses_a_symlink(tmp_path: Path) -> None:
    """A final component that is a link at open time is refused, not followed."""
    (tmp_path / "real.txt").write_text("x", encoding="utf-8")
    (tmp_path / "link.txt").symlink_to(tmp_path / "real.txt")
    with pytest.raises(ValidationError, match="not a file"):
        _read_regular_bounded(tmp_path / "link.txt", 10, "link.txt")


def test_path_that_changed_after_validation_is_refused(tmp_path: Path) -> None:
    """The handler reads only the file that was validated (and so authorized).

    ``a/`` is replaced by a link to ``b/`` between ``validate`` and the handler:
    the same string now names a different file, and the read is refused.
    """
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    (tmp_path / "a" / "note.txt").write_text("validated", encoding="utf-8")
    (tmp_path / "b" / "note.txt").write_text("swapped in", encoding="utf-8")
    tool = make_tool(tmp_path)
    assert tool.validate is not None
    validated = tool.validate({"path": "a/note.txt"})
    (tmp_path / "a" / "note.txt").unlink()
    (tmp_path / "a").rmdir()
    (tmp_path / "a").symlink_to(tmp_path / "b")
    with pytest.raises(ValidationError, match="changed after validation"):
        tool.handler(validated)


def test_handler_refuses_a_non_canonical_path(tmp_path: Path) -> None:
    """Called without its validate step, the handler still reads no other spelling."""
    (tmp_path / "note.txt").write_text("hi", encoding="utf-8")
    with pytest.raises(ValidationError, match="not canonical"):
        make_tool(tmp_path).handler({"path": "./note.txt"})


def test_validate_forwards_only_the_canonical_path(tmp_path: Path) -> None:
    """Keys the tool does not model have no route to the broker or the handler."""
    tool = make_tool(tmp_path)
    assert tool.validate is not None
    out: dict[str, Any] = tool.validate({"path": "x/../note.txt", "extra": "ignored"})
    assert out == {"path": "note.txt"}


def test_line_endings_match_path_read_text(tmp_path: Path) -> None:
    """The descriptor read is behaviour-neutral: universal newlines, as before."""
    (tmp_path / "crlf.txt").write_bytes(b"a\r\nb\rc\n")
    result = build_default_registry(tmp_path).dispatch("read_text_file", {"path": "crlf.txt"})
    assert result["content"] == (tmp_path / "crlf.txt").read_text(encoding="utf-8")
    assert result["content"] == "a\nb\nc\n"
