# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Unit tests for OllamaEmbedder (no real network in CI).

The gate itself (no context, a denied policy, an unwritable chain, the destination)
is held by ``tests/security/test_embed_gate.py``. These cover the ordinary contract
through ``rag.embeddings``, the import path callers use.
"""

import pytest

from agents.tools.llm import ModelContext
from agents.tools.validation import ValidationError
from rag.embeddings import OllamaEmbedder


def fake_transport(url: str, body: dict[str, object], timeout: float) -> dict[str, object]:
    # Deterministic, offline stand-in for the Ollama /api/embed (batch) response.
    inputs = body["input"]
    assert isinstance(inputs, list)
    return {"embeddings": [[0.1, 0.2, 0.3] for _ in inputs]}


@pytest.mark.unit
def test_embeds_via_injected_transport(model_context: ModelContext) -> None:
    emb = OllamaEmbedder(context=model_context, transport=fake_transport)
    out = emb.embed(["hello", "world"])
    assert out == [[0.1, 0.2, 0.3], [0.1, 0.2, 0.3]]


@pytest.mark.security
def test_cannot_be_built_without_a_context() -> None:
    with pytest.raises(TypeError):
        OllamaEmbedder(transport=fake_transport)  # type: ignore[call-arg]


@pytest.mark.security
def test_rejects_non_allowlisted_host(model_context: ModelContext) -> None:
    with pytest.raises(ValidationError):
        OllamaEmbedder(
            context=model_context, host="http://evil.example.com:11434", transport=fake_transport
        )


@pytest.mark.security
def test_rejects_localhost_by_name(model_context: ModelContext) -> None:
    """The previous default allow-list accepted the name; a name resolves at connect time."""
    with pytest.raises(ValidationError, match="IP literal"):
        OllamaEmbedder(
            context=model_context, host="http://localhost:11434", transport=fake_transport
        )


@pytest.mark.security
def test_rejects_bad_scheme(model_context: ModelContext) -> None:
    with pytest.raises(ValidationError):
        OllamaEmbedder(context=model_context, host="ftp://127.0.0.1", transport=fake_transport)


@pytest.mark.security
def test_fails_closed_on_empty_vector(model_context: ModelContext) -> None:
    emb = OllamaEmbedder(context=model_context, transport=lambda u, b, t: {"embeddings": [[]]})
    with pytest.raises(ValidationError):
        emb.embed(["x"])


@pytest.mark.security
def test_rejects_nonpositive_timeout(model_context: ModelContext) -> None:
    with pytest.raises(ValidationError):
        OllamaEmbedder(context=model_context, timeout=0, transport=fake_transport)
