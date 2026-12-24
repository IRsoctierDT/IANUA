# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Embedding backends for the RAG pipeline.

``OllamaEmbedder`` calls a LOCAL Ollama server for embeddings, behind the model gate.
The class is defined in ``agents/tools/llm.py`` and re-exported here, so the one
module that can reach a model server holds the embedder's transport too, and the
whole-tree guards in ``tests/security/test_model_gate.py`` cover it. This module has
no transport, no opener and no host check of its own
(``tests/security/test_embed_gate.py`` asserts that over its AST).

What every embedding request passes, in order (AGENTS.md §5, model inference;
DESIGN.md §11, 2026-12-23):

* **A context.** The embedder is built with a ``ModelContext`` (policy engine, audit
  chain, explicit principal). Without one it cannot be built and nothing is sent.
* **The destination**, checked at construction and again at every request: an IP
  literal, ``127.0.0.1`` or ``::1``. A hostname is refused, ``localhost`` included.
  There is no ``allowed_hosts`` field; an earlier version had one that any caller
  could widen. Any other address needs both a declaration in
  ``agents/policies/egress.json`` and an ``external_network`` grant for
  ``llm:embed-remote``. Both ship empty.
* **A policy decision** under class ``model_inference``, label ``llm:embed``. The
  class ships ``allow``; deny-listing the label stops embeddings alone.
* **An audit record** (``action="model:llm:embed"``) written before the request. It
  names the principal, backend, model, destination and endpoint, and never the
  embedding input, a vector, a digest of either, a length or a count.
* **The transport**: no environment proxy, every redirect refused, the response read
  to a fixed bound and refused if it is short of its ``Content-Length``.

Requests are batched, ``MAX_EMBED_BATCH`` texts each, so an ingest of *n* chunks
writes ``ceil(n / MAX_EMBED_BATCH)`` records.

Not verified against a live Ollama server: the batch endpoint's request and response
shapes follow Ollama's API documentation, and tests use an injected transport or a
loopback stub. A server older than the batch endpoint answers 404, which fails closed.

Only the Python standard library is used. No network is touched in CI.
"""

from __future__ import annotations

from agents.tools.llm import (
    DEFAULT_EMBED_MODEL,
    MAX_EMBED_BATCH,
    MAX_EMBED_TEXT_CHARS,
    ModelContext,
    OllamaEmbedder,
    Transport,
)

__all__ = [
    "DEFAULT_EMBED_MODEL",
    "MAX_EMBED_BATCH",
    "MAX_EMBED_TEXT_CHARS",
    "ModelContext",
    "OllamaEmbedder",
    "Transport",
]
