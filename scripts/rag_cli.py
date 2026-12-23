# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""rag_cli — one-command RAG pipeline: ingest -> embed -> query.

Ties the rag/ modules together behind a small argparse CLI. Embeddings go through
``OllamaEmbedder``, which is behind the model gate: every request is decided by the
policy bundle at ``--policy`` (class ``model_inference``, label ``llm:embed``) and
recorded to the audit chain at ``--audit`` before it is sent, and if either cannot
happen nothing is sent. The model host is the embedder's fixed loopback default,
not an option and not an environment variable. ``--caller``
names who the run is for; it is explicit or absent, never read from the environment.
No corpus text and no query reaches the audit chain.

With --offline, a deterministic local embedder is used so the pipeline runs with no
network at all (useful for tests, demos, and air-gapped labs). An offline run calls
no model, so it builds no policy context and writes no audit record.

Examples
--------
    # Query a local corpus using a local Ollama model
    python -m scripts.rag_cli --corpus ./corpus --query "zero trust segmentation" --k 3

    # Fully offline (no Ollama needed)
    python -m scripts.rag_cli --corpus ./corpus --query "ids tuning" --offline
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from agents.policies.bundle import DEFAULT_BUNDLE_PATH
from agents.policies.principal import Principal
from agents.tools.validation import ValidationError
from rag.embeddings import ModelContext, OllamaEmbedder
from rag.ingest import Embedder, embed_chunks, ingest
from rag.retrieve import InMemoryVectorStore

REPO_ROOT = Path(__file__).resolve().parents[1]
#: Gitignored lab data (AGENTS.md section 4): the chain the KB-answer scripts already
#: write their screen and model-gate records to. Override with --audit.
DEFAULT_AUDIT = REPO_ROOT / "data" / "rag" / "screen_audit.log"
COMPONENT = "rag-cli"


class _OfflineEmbedder:
    """Deterministic, dependency-free embedder for --offline runs.

    Maps text to a fixed-width bag-of-characters vector. Not semantically rich,
    but stable and network-free -- enough to exercise the full pipeline.
    """

    DIMS = 32

    def embed(self, texts: Sequence[str]) -> list[list[float]]:
        vectors: list[list[float]] = []
        for text in texts:
            vec = [0.0] * self.DIMS
            for ch in text.lower():
                vec[ord(ch) % self.DIMS] += 1.0
            vectors.append(vec)
        return vectors


def build_index(
    corpus: Path, *, offline: bool, model: str, context: ModelContext | None = None
) -> tuple[InMemoryVectorStore, Embedder]:
    """Ingest + embed a corpus into an in-memory vector store.

    ``context`` is required unless ``offline`` is set: without one this raises
    ``ValidationError`` before any embedder is built, so no request is sent.
    """
    embedder: Embedder
    if offline:
        embedder = _OfflineEmbedder()
    elif context is None:
        raise ValidationError("an Ollama embedding run needs a model context; nothing was sent")
    else:
        embedder = OllamaEmbedder(context=context, model=model)
    store = InMemoryVectorStore()
    pairs = embed_chunks(ingest(corpus), embedder)
    for chunk, vector in pairs:
        store.add(chunk, vector)
    return store, embedder


def run_query(store: InMemoryVectorStore, embedder: Embedder, query: str, k: int) -> list[str]:
    """Embed the query and return the top-k chunk previews."""
    (query_vec,) = embedder.embed([query])
    hits = store.query(query_vec, k=k)
    return [
        f"[{score:.3f}] {chunk.source}#{chunk.index}: {chunk.text[:120]}" for chunk, score in hits
    ]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="rag_cli", description="Ingest -> embed -> query a local corpus."
    )
    parser.add_argument(
        "--corpus", required=True, type=Path, help="Path to the trusted corpus directory."
    )
    parser.add_argument("--query", required=True, help="Natural-language query string.")
    parser.add_argument("--k", type=int, default=5, help="Number of results to return (default 5).")
    parser.add_argument("--model", default="nomic-embed-text", help="Ollama embedding model.")
    parser.add_argument(
        "--offline", action="store_true", help="Use the offline embedder (no Ollama/network)."
    )
    parser.add_argument(
        "--audit",
        type=Path,
        default=DEFAULT_AUDIT,
        help="audit chain for the model gate's decisions (not used with --offline)",
    )
    parser.add_argument(
        "--policy",
        type=Path,
        default=DEFAULT_BUNDLE_PATH,
        help="policy bundle that decides each embedding request (class model_inference)",
    )
    parser.add_argument(
        "--caller",
        default=None,
        help="who this run is for, recorded in the audit chain (explicit or absent)",
    )
    args = parser.parse_args(argv)

    try:
        context: ModelContext | None = None
        if not args.offline:
            # Principal raises a ValueError (PrincipalError) on a caller that is not
            # audit-safe; ModelContext.open raises ModelGateError, a ValidationError.
            context = ModelContext.open(
                principal=Principal(COMPONENT, args.caller),
                audit_path=args.audit,
                policy_path=args.policy,
            )
        store, embedder = build_index(
            args.corpus, offline=args.offline, model=args.model, context=context
        )
        results = run_query(store, embedder, args.query, args.k)
    except (ValidationError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if not results:
        print("no results (empty corpus?)")
        return 1
    for line in results:
        print(line)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
