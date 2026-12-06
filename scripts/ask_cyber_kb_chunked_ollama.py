# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""One-off: citation-aware answer from the chunked KB with a local Ollama model.

Generation goes through ``agents.tools.llm.OllamaGenerator``: the host comes
from ``OLLAMA_HOST`` (loopback by default) and must be an IP literal, has a
bounded timeout and fails closed -- no hard-coded host literal and no
third-party HTTP client. Every model call is decided by the policy bundle at
``--policy`` (class ``model_inference``, label ``llm:generate``) and recorded to
the audit chain at ``--audit`` before it is sent; if either cannot happen,
nothing is sent. ``--caller`` names who the run is for; it is explicit or
absent, never read from the environment. Retrieved passages are untrusted
content (DESIGN.md section 5, boundary 3); they reach the prompt and the
printed answer only, never a tool call.

Before the prompt is built, every retrieved passage crosses the prompt-injection
screen (``agents/policies/injection_screen.py``) as *indirect* input. A flagged
passage is withheld from the prompt and named on stderr. If every passage is
withheld, nothing is sent. Each decision, allow or deny, is recorded to the audit
chain at ``--audit``. ``--screen-report-only`` records without withholding; use it
only during a deliberate staged rollout.
"""

import argparse
import sys
from pathlib import Path
from urllib import request as _rq

from sentence_transformers import SentenceTransformer

from agents.policies.audit import AuditLogger, signer_from_env
from agents.policies.bundle import DEFAULT_BUNDLE_PATH, load_bundle
from agents.policies.injection_screen import Segment, screen
from agents.policies.principal import Principal
from agents.tools.llm import ModelContext, OllamaGenerator
from agents.tools.validation import ValidationError
from rag.qdrant import make_client

REPO_ROOT = Path(__file__).resolve().parents[1]
#: Gitignored lab data (AGENTS.md section 4). Override with --audit.
DEFAULT_SCREEN_AUDIT = REPO_ROOT / "data" / "rag" / "screen_audit.log"
COMPONENT = "kb-answer"
WITHHELD = "[passage withheld by the prompt-injection screen]"

parser = argparse.ArgumentParser(description=__doc__.splitlines()[0] if __doc__ else None)
parser.add_argument(
    "--audit",
    type=Path,
    default=DEFAULT_SCREEN_AUDIT,
    help="audit chain for the prompt-injection screen's and the model gate's decisions",
)
parser.add_argument(
    "--policy",
    type=Path,
    default=DEFAULT_BUNDLE_PATH,
    help="policy bundle that decides the model call (class model_inference)",
)
parser.add_argument(
    "--caller",
    default=None,
    help="who this run is for, recorded in the audit chain (explicit or absent)",
)
parser.add_argument(
    "--screen-report-only",
    action="store_true",
    help="record what the screen would withhold, without withholding it (staged rollout only)",
)
args = parser.parse_args()

MODEL = "qwen3:4b"
COLLECTION = "cybersecurity_kb_chunks"
TIMEOUT_SECONDS = 180.0

embedder = SentenceTransformer("all-MiniLM-L6-v2")
client = make_client()
_opener = _rq.OpenerDirector()  # direct HTTP(S): no ProxyHandler, no HTTPRedirectHandler
for _h in (_rq.HTTPHandler, _rq.HTTPSHandler, _rq.HTTPErrorProcessor, _rq.HTTPDefaultErrorHandler):
    _opener.add_handler(_h())
_rq.install_opener(_opener)  # the default dialled http(s)_proxy and followed a 3xx (measured)
try:
    actor = Principal(COMPONENT, args.caller)
    screen_audit = AuditLogger(args.audit, signer=signer_from_env())
    model_context = ModelContext(
        engine=load_bundle(args.policy), audit=screen_audit, principal=actor
    )
except ValueError as exc:  # bad --caller, signing-key configuration or policy bundle
    sys.exit(f"error: {exc}")

try:
    generator = OllamaGenerator(context=model_context, model=MODEL, timeout=TIMEOUT_SECONDS)
except ValidationError as exc:  # host is not an IP literal, or not loopback / declared
    sys.exit(f"error: {exc}")

question = input("Ask chunked cybersecurity KB: ")
vector = embedder.encode(question).tolist()

results = client.query_points(
    collection_name=COLLECTION,
    query=vector,
    limit=5,
)

passages = []
for point in results.points:
    # Same rule as search_cyber_kb.py: a non-dict payload, or a ``text`` that is
    # absent, null or not a str, contributes an empty passage instead of an
    # AttributeError, or a repr formatted into the prompt.
    payload = point.payload if isinstance(point.payload, dict) else {}
    text = payload.get("text")
    passages.append((point, payload, text if isinstance(text, str) else ""))

admitted = [True] * len(passages)
if passages:
    segments = []
    for _, payload, text in passages:
        label = payload.get("source")
        segments.append(Segment(text, label if isinstance(label, str) else None))
    try:
        verdict = screen(
            segments,
            channel="indirect",
            actor=actor,
            audit=screen_audit,
            report_only=args.screen_report_only,
        )
    except ValidationError as exc:  # cannot screen or cannot record: send nothing
        sys.exit(f"error: {exc}")
    admitted = [verdict.admits(i) for i in range(len(passages))]
    for i in verdict.flagged:
        # No module-level name for the outcome: a lowercase name bound to string
        # literals here joins tests/security/test_sql_provenance.py's protected set.
        print(
            f"note: passage {i + 1} from {passages[i][1].get('source', 'unknown')!r} matched "
            f"the prompt-injection screen ({', '.join(verdict.verdicts[i].rule_ids)}): "
            + ("recorded, not withheld (report-only)" if verdict.report_only else "withheld"),
            file=sys.stderr,
        )
    if not any(admitted):
        sys.exit(
            "error: every retrieved passage was withheld by the prompt-injection screen; "
            f"nothing was sent to the model (decisions recorded in {args.audit})"
        )

context_blocks = []

for i, ((point, payload, text), keep) in enumerate(zip(passages, admitted, strict=True), start=1):
    source = payload.get("source", "unknown")
    chunk = payload.get("chunk_index", "unknown")
    text = text if keep else WITHHELD

    context_blocks.append(
        f"[Source {i}]\n"
        f"File: {source}\n"
        f"Chunk: {chunk}\n"
        f"Relevance Score: {point.score}\n"
        f"Text:\n{text}"
    )

context = "\n\n---\n\n".join(context_blocks)

prompt = f"""
You are a cybersecurity knowledge assistant.

Use only the supplied context. If the answer is not supported by the context, say so.

Answer format:
1. Direct answer
2. Supporting evidence with source numbers
3. Assumptions
4. Unknowns
5. Recommended next step

Question:
{question}

Context:
{context}
"""

try:
    answer = generator.generate(prompt)
except ValidationError as exc:  # gate refusal, unreachable model, empty response
    sys.exit(f"error: {exc}")

print("\n===== CITATION-AWARE ANSWER =====\n")
print(answer)
