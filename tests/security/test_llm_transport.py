# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Through the shipped transport, every failure a local model server can cause is a ValidationError.

That is the type ``incident_report_agent._build_narrative`` degrades on. Measured
before the fix, seven server-controlled failures escaped ``generate()`` as their
raw types and crashed the report build. Raw loopback TCP listeners only, so the
HTTP framing itself can be hostile.
"""

from __future__ import annotations

import socket
import socketserver
import threading
from collections.abc import Callable, Iterator

import pytest

from agents.incident_report_agent import _build_narrative
from agents.tools.llm import MAX_RESPONSE_BYTES, ModelContext, OllamaGenerator
from agents.tools.validation import ValidationError

_CHUNKED = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
_OVERSIZED = b"A" * 64 * MAX_RESPONSE_BYTES  # outlasts both socket buffers

#: The most the transport may pull off the wire before it refuses. Measured at most
#: ``MAX_RESPONSE_BYTES + 65536`` (one ``read1`` past the bound) on CPython 3.11.18,
#: 3.12.3, 3.12.13 and 3.13.18; the second 64 KiB is margin for the header block and
#: one buffer fill, which are not the body.
_WIRE_CEILING = MAX_RESPONSE_BYTES + 2 * (1 << 16)


def _http(body: bytes, declared: int | None = None) -> bytes:
    """A 200 response carrying ``body`` — with a lying ``Content-Length`` when asked."""
    length = len(body) if declared is None else declared
    return b"HTTP/1.1 200 OK\r\nContent-Length: " + str(length).encode() + b"\r\n\r\n" + body


class _QuietServer(socketserver.TCPServer):
    def handle_error(self, *_: object) -> None:  # the client may hang up on an oversized reply
        pass


@pytest.fixture
def raw_serve() -> Iterator[Callable[[bytes], str]]:
    """Loopback TCP listeners that answer every connection with ``reply`` verbatim, then hang up."""
    servers: list[socketserver.TCPServer] = []

    def start(reply: bytes) -> str:
        class Handler(socketserver.BaseRequestHandler):
            def handle(self) -> None:
                self.request.recv(65536)
                if reply:
                    self.request.sendall(reply)

        server = _QuietServer(("127.0.0.1", 0), Handler)
        servers.append(server)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        return f"http://127.0.0.1:{server.server_address[1]}"

    yield start
    for server in servers:
        server.shutdown()
        server.server_close()


def _assert_fails_closed(gen: OllamaGenerator) -> None:
    with pytest.raises(ValidationError):
        gen.generate("x")
    narrative = _build_narrative({"event_type": "t"}, {"technique_id": "T1"}, gen)
    assert narrative.startswith("_AI narrative unavailable")  # degraded, not crashed


@pytest.mark.security
@pytest.mark.parametrize(
    "reply",
    [
        pytest.param(
            _http(b"9" * 4301), id="4301-digit integer: plain ValueError, not JSONDecodeError"
        ),
        pytest.param(
            _http(b'{"response": "ok", "n": ' + b"9" * 5000 + b"}"), id="over-long int field"
        ),
        pytest.param(_http(b"\xff\xfe"), id="invalid UTF-8"),
        pytest.param(
            _http(b"[" * 100_000 + b"]" * 100_000), id="100000-deep array: RecursionError"
        ),
        pytest.param(_http(b"12345", declared=100), id="short body under Content-Length 100"),
        pytest.param(_http(b'{"response": "x"}', 99), id="valid object, short of Content-Length"),
        pytest.param(
            _http(b'"' + b"A" * (MAX_RESPONSE_BYTES + 1) + b'"'), id="body over the bound"
        ),
        pytest.param(_http(b"[]"), id="non-object payload"),
        pytest.param(b"NOT-HTTP garbage\r\n\r\n", id="garbage status line: BadStatusLine"),
        pytest.param(b"", id="closed without a response: RemoteDisconnected"),
        pytest.param(b"HTTP/1.1 302 Found\r\nLocation: http://[\r\n\r\n", id="malformed Location"),
        pytest.param(
            _CHUNKED + b"-FFFFFFFFFFFFFFFFFFFF\r\n", id="chunk size -FFFF...: OverflowError"
        ),
        pytest.param(b"HTTP/1.1 200 OK\r\nX: " + b"a" * 70_000 + b"\r\n\r\n{}", id="LineTooLong"),
    ],
)
def test_hostile_reply_from_the_model_server_is_a_validation_error(
    reply: bytes,
    raw_serve: Callable[[bytes], str],
    model_context: ModelContext,
) -> None:
    _assert_fails_closed(OllamaGenerator(context=model_context, host=raw_serve(reply)))


@pytest.mark.security
def test_a_response_inside_the_bound_still_parses(
    raw_serve: Callable[[bytes], str], model_context: ModelContext
) -> None:
    text = "A" * 1000
    gen = OllamaGenerator(
        context=model_context, host=raw_serve(_http(f'{{"response": "{text}"}}'.encode()))
    )
    assert gen.generate("x") == text


@pytest.fixture
def wire_bytes(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Bytes the client has read from its socket, counted where ``http.client`` reads them.

    The bound is a statement about bytes read, so it is measured and not inferred from
    the wording of an error. The listeners above call ``recv``/``sendall`` on the socket
    itself and never pass through ``SocketIO``, so only the transport is counted.
    """
    count = [0]
    readinto = socket.SocketIO.readinto

    def counting(self: socket.SocketIO, buffer: bytearray) -> int | None:
        got = readinto(self, buffer)
        count[0] += got or 0
        return got

    monkeypatch.setattr(socket.SocketIO, "readinto", counting)
    return count


@pytest.mark.security
def test_a_negative_chunk_size_does_not_lift_the_bound(
    raw_serve: Callable[[bytes], str], model_context: ModelContext, wire_bytes: list[int]
) -> None:
    """A chunk size of ``-1`` ahead of 64 MiB is refused without the body being read.

    Which layer refuses depends on the interpreter, so this asserts the bytes read and
    accepts either refusal. Measured through the shipped transport: an ``http.client``
    that takes ``int("-1", 16)`` as a length (3.11.18, 3.12.13, 3.13.18) hands the body
    over until this module's bound stops it, at 1,052,160 to 1,056,662 bytes; one that
    validates chunk-size against RFC 9112 (gh-150751, in Ubuntu's 3.12.3-1ubuntu0.19 and
    on the upstream 3.12, 3.13 and 3.14 branches) refuses the size line itself, having
    read 8,192 bytes. The first version of this test matched the word "exceeds" and so
    failed on the interpreter that read the least.
    """
    with pytest.raises(ValidationError) as refused:
        OllamaGenerator(
            context=model_context, host=raw_serve(_CHUNKED + b"-1\r\n" + _OVERSIZED)
        ).generate("x")
    assert wire_bytes[0] <= _WIRE_CEILING  # the control, on every interpreter
    message = str(refused.value)
    if "exceeds" in message:  # the stdlib took -1 as a length: our bound did the stopping
        assert wire_bytes[0] > MAX_RESPONSE_BYTES
    else:  # the stdlib refused the chunk size: nothing past the first buffer was read
        assert "IncompleteRead" in message
        assert wire_bytes[0] <= 1 << 16


@pytest.mark.security
@pytest.mark.parametrize(
    "body",
    [
        pytest.param(b"4000000\r\n" + _OVERSIZED + b"\r\n0\r\n\r\n", id="one 64 MiB chunk"),
        pytest.param(
            (b"10000\r\n" + b"A" * 65536 + b"\r\n") * 1024 + b"0\r\n\r\n",
            id="1024 chunks of 64 KiB",
        ),
    ],
)
def test_a_well_formed_chunked_body_over_the_bound_is_refused_as_oversized(
    body: bytes,
    raw_serve: Callable[[bytes], str],
    model_context: ModelContext,
    wire_bytes: list[int],
) -> None:
    """The bound under chunked encoding, with framing no interpreter refuses.

    The ``-1`` case above cannot prove the bound where the stdlib rejects the size line
    first, so this is the case that reaches the bound on every supported release.
    """
    with pytest.raises(ValidationError, match="exceeds"):
        OllamaGenerator(context=model_context, host=raw_serve(_CHUNKED + body)).generate("x")
    assert MAX_RESPONSE_BYTES < wire_bytes[0] <= _WIRE_CEILING
