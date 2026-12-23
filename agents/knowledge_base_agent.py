# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Knowledge Base Agent — grounds analysis in the curated cybersecurity corpus.

Given a query (or a SOC/MITRE result), this agent retrieves the most relevant
references from the local ``knowledge-base/`` corpus so incident reports can cite
authoritative framework context (MITRE ATT&CK, OWASP, NIST CSF, CIS, etc.).

Two retrieval modes (DESIGN.md §5):
- **lexical** (default) — a deterministic, dependency-free, rarity-weighted (IDF)
  term-overlap score: query terms are weighted by how rare they are across the
  corpus, so discriminative terms ("kerberoasting") outrank ubiquitous ones
  ("security") instead of tying with them. No network, fully reproducible,
  CI-safe. This is what the agent pipeline uses.
- **semantic** — embeds the query and corpus chunks via the local ``OllamaEmbedder``
  and ranks by cosine similarity. The embedder is behind the model gate
  (``agents/tools/llm.py``): the caller passes a ``model_context`` (policy engine,
  audit chain, explicit principal), every request is decided under class
  ``model_inference``, label ``llm:embed``, and recorded before it is sent. An agent
  built in this mode with neither an ``embedder`` nor a ``model_context`` is refused
  at construction. If Ollama is unreachable, or the policy does not allow the
  request, retrieval **falls back to lexical**, so callers never break. The whole
  corpus is re-embedded on every query: ``ceil((chunks + 1) / 8)`` requests and
  audit records each time.

Other guarantees:
- **Trusted, confined corpus.** Documents are loaded through ``rag.ingest.ingest()``,
  which enforces an extension allow-list, rejects symlinks, and confines reads to the
  corpus root (path-traversal safe).
- **Fails soft.** A missing or unreadable corpus yields no references rather than an
  error, so the agent pipeline degrades gracefully.
"""

from __future__ import annotations

import math
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

from agents.tools.validation import ValidationError
from rag.citations import Citation, build_citations, verify_citation
from rag.embeddings import ModelContext, OllamaEmbedder
from rag.ingest import Chunk, Embedder, ingest, read_documents
from rag.retrieve import _cosine

RetrievalMode = Literal["lexical", "semantic"]

# Default location of the curated corpus, relative to the working directory.
DEFAULT_KB_ROOT = Path("knowledge-base")

# Tokenizer: lowercase alphanumeric words of length >= 3 (drops noise like "a", "of").
_TOKEN_RE = re.compile(r"[a-z0-9]{3,}")

# Common words that would otherwise inflate overlap scores without adding signal.
_STOPWORDS: frozenset[str] = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "that",
        "this",
        "from",
        "are",
        "was",
        "were",
        "has",
        "have",
        "may",
        "any",
        "into",
        "use",
        "used",
        "uses",
        "per",
        "via",
        "not",
    }
)


def _tokenize(text: str) -> set[str]:
    """Return the set of meaningful lowercase tokens in ``text``."""
    return {tok for tok in _TOKEN_RE.findall(text.lower()) if tok not in _STOPWORDS}


@dataclass(frozen=True)
class KnowledgeReference:
    """A single retrieved knowledge-base reference with provenance."""

    source: str
    score: float
    snippet: str


class KnowledgeBaseAgent:
    """Retrieve relevant references from the local cybersecurity knowledge base."""

    def __init__(
        self,
        kb_root: Path | str = DEFAULT_KB_ROOT,
        *,
        snippet_chars: int = 160,
        mode: RetrievalMode = "lexical",
        embedder: Embedder | None = None,
        model_context: ModelContext | None = None,
    ) -> None:
        """Build the agent.

        ``model_context`` is what a semantic-mode agent's ``OllamaEmbedder`` is
        decided and recorded under. Lexical mode calls no model and needs none.
        Semantic mode with neither an injected ``embedder`` nor a ``model_context``
        raises ``ValidationError``: it could only ever fall back to lexical, and
        would do so without saying why.
        """
        if model_context is not None and not isinstance(model_context, ModelContext):
            raise ValidationError("model_context must be a ModelContext")
        if mode == "semantic" and embedder is None and model_context is None:
            raise ValidationError(
                "semantic mode needs an embedder or a model_context (policy, audit, principal)"
            )
        self.kb_root = Path(kb_root)
        self.snippet_chars = snippet_chars
        self.mode = mode
        self.model_context = model_context
        # Injectable for tests; constructed lazily for semantic mode otherwise.
        self.embedder = embedder

    def _embedder(self) -> Embedder:
        """The injected embedder, or a gated ``OllamaEmbedder`` under ``model_context``.

        The attributes are plain and can be reassigned, so the context is checked
        again here: with none, this raises ``ValidationError`` and nothing is sent.
        """
        if self.embedder is not None:
            return self.embedder
        if self.model_context is None:
            raise ValidationError("semantic retrieval has no model context; nothing was sent")
        return OllamaEmbedder(context=self.model_context)

    def retrieve(self, query: str, k: int = 3) -> list[KnowledgeReference]:
        """Return the top-``k`` knowledge-base documents most relevant to ``query``.

        Results are aggregated to one reference per source document, ranked by the
        document's best-scoring chunk, with a clean snippet drawn from the document's
        opening. Only positive-scoring documents are returned. In ``semantic`` mode,
        an unreachable embedder falls back to ``lexical`` so callers never break.
        """
        if k <= 0:
            raise ValidationError("k must be positive")
        if not query.strip():
            return []

        try:
            chunks = ingest(self.kb_root)
        except ValidationError:
            # Missing/unreadable corpus: fail soft with no references.
            return []
        if not chunks:
            return []

        openings = self._openings(chunks)

        if self.mode == "semantic":
            try:
                scores = self._semantic_scores(query, chunks)
                return self._aggregate(scores, openings, k)
            except ValidationError:
                # Ollama unreachable, or the model gate refused -> lexical fallback.
                pass

        return self._aggregate(self._lexical_scores(query, chunks), openings, k)

    def _openings(self, chunks: list[Chunk]) -> dict[str, str]:
        """Map each source to a clean snippet drawn from its opening chunk."""
        return {
            c.source: " ".join(c.text.split())[: self.snippet_chars] for c in chunks if c.index == 0
        }

    @staticmethod
    def _idf_weights(query_terms: set[str], chunk_term_sets: list[set[str]]) -> dict[str, float]:
        """Corpus-derived inverse-document-frequency weight per query term.

        ``log1p(N / (1 + df))`` over the chunk corpus: a term appearing in few
        chunks weighs more than one appearing everywhere. Deterministic and
        dependency-free. A query term absent from the corpus keeps its (high)
        weight in the denominator — it deflates every score equally, exactly as
        it did under plain fraction-of-query-terms scoring, so ranking is
        unaffected by unmatched terms.
        """
        n = len(chunk_term_sets)
        return {
            term: math.log1p(n / (1 + sum(1 for terms in chunk_term_sets if term in terms)))
            for term in query_terms
        }

    @staticmethod
    def _weighted_overlap(
        query_terms: set[str],
        chunk_terms: set[str],
        weights: dict[str, float],
    ) -> float:
        """IDF-weighted overlap in [0, 1]; 1.0 iff every query term is present.

        With uniform document frequencies this reduces exactly to the previous
        plain fraction-of-query-terms score — the change only sharpens ranking
        where term rarity differs.
        """
        total = sum(weights.values())
        if not total or not chunk_terms:
            return 0.0
        return sum(weights[t] for t in query_terms & chunk_terms) / total

    @staticmethod
    def _lexical_scores(query: str, chunks: list[Chunk]) -> dict[str, float]:
        """Best per-source rarity-weighted (IDF) term-overlap score."""
        query_terms = _tokenize(query)
        if not query_terms:
            return {}
        chunk_term_sets = [_tokenize(chunk.text) for chunk in chunks]
        weights = KnowledgeBaseAgent._idf_weights(query_terms, chunk_term_sets)
        best: dict[str, float] = {}
        for chunk, chunk_terms in zip(chunks, chunk_term_sets, strict=True):
            score = KnowledgeBaseAgent._weighted_overlap(query_terms, chunk_terms, weights)
            if score > best.get(chunk.source, 0.0):
                best[chunk.source] = score
        return best

    def _semantic_scores(self, query: str, chunks: list[Chunk]) -> dict[str, float]:
        """Best per-source cosine similarity using the local embedder."""
        embedder = self._embedder()
        vectors = embedder.embed([query, *(c.text for c in chunks)])
        query_vec = vectors[0]
        best: dict[str, float] = {}
        for chunk, vec in zip(chunks, vectors[1:], strict=True):
            score = _cosine(query_vec, vec)
            if score > best.get(chunk.source, 0.0):
                best[chunk.source] = score
        return best

    @staticmethod
    def _aggregate(
        scores: dict[str, float], openings: dict[str, str], k: int
    ) -> list[KnowledgeReference]:
        """Build positive-scoring references, ranked high-first (stable by source)."""
        refs = [
            KnowledgeReference(source=source, score=score, snippet=openings.get(source, ""))
            for source, score in scores.items()
            if score > 0.0
        ]
        refs.sort(key=lambda ref: (-ref.score, ref.source))
        return refs[:k]

    def reference_for_event(
        self,
        soc_result: dict[str, Any],
        mitre_result: dict[str, Any] | None = None,
        k: int = 3,
    ) -> list[dict[str, Any]]:
        """Build a query from a SOC (+ optional MITRE) result and retrieve references.

        Returns plain dicts (via ``asdict``) so the output composes cleanly with the
        rest of the agent pipeline's JSON-serializable results.
        """
        parts: list[str] = []
        for key in ("event_type", "summary"):
            value = soc_result.get(key)
            if isinstance(value, str):
                parts.append(value)
        if mitre_result is not None:
            for key in ("tactic", "technique"):
                value = mitre_result.get(key)
                if isinstance(value, str):
                    parts.append(value)

        query = " ".join(parts)
        return [asdict(ref) for ref in self.retrieve(query, k=k)]

    def cite(
        self,
        query: str,
        k: int = 3,
        *,
        per_source: int = 1,
        max_quote_chars: int = 240,
    ) -> list[Citation]:
        """Return passage-level, verifiable citations for ``query``.

        Unlike :meth:`retrieve` (source + document-opening snippet), each
        :class:`~rag.citations.Citation` quotes the *actual matching passage*
        with an exact source char-offset locator, so the grounding can be shown
        and checked. Respects the configured retrieval mode with the same
        semantic→lexical fallback. Fails soft (``[]``) on a missing corpus.
        """
        if k <= 0:
            raise ValidationError("k must be positive")
        if not query.strip():
            return []
        try:
            chunks = ingest(self.kb_root)
        except ValidationError:
            return []
        if not chunks:
            return []
        return build_citations(
            query,
            self._chunk_scores(query, chunks),
            per_source=per_source,
            max_quote_chars=max_quote_chars,
            k=k,
        )

    def verify_citations(self, citations: list[Citation]) -> bool:
        """True iff every citation quotes verbatim text at its offset in the corpus.

        Re-reads the corpus and checks each citation against its source — the
        anti-hallucination guard for citations a caller (or a model narrative)
        claims to have used.
        """
        try:
            sources = read_documents(self.kb_root)
        except ValidationError:
            return False
        return all(verify_citation(c, sources) for c in citations)

    def _chunk_scores(self, query: str, chunks: list[Chunk]) -> list[tuple[Chunk, float]]:
        """Per-chunk relevance scores (semantic with lexical fallback)."""
        if self.mode == "semantic":
            try:
                embedder = self._embedder()
                vectors = embedder.embed([query, *(c.text for c in chunks)])
                query_vec = vectors[0]
                return [
                    (chunk, _cosine(query_vec, vec))
                    for chunk, vec in zip(chunks, vectors[1:], strict=True)
                ]
            except ValidationError:
                pass  # Ollama unreachable, or the model gate refused -> lexical fallback
        query_terms = _tokenize(query)
        if not query_terms:
            return [(chunk, 0.0) for chunk in chunks]
        chunk_term_sets = [_tokenize(chunk.text) for chunk in chunks]
        weights = self._idf_weights(query_terms, chunk_term_sets)
        return [
            (chunk, self._weighted_overlap(query_terms, chunk_terms, weights))
            for chunk, chunk_terms in zip(chunks, chunk_term_sets, strict=True)
        ]


if __name__ == "__main__":
    agent = KnowledgeBaseAgent()
    for ref in agent.retrieve("brute force authentication failure credential access", k=3):
        print(f"[{ref.score:.2f}] {ref.source}: {ref.snippet}")
