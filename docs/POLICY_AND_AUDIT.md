# Policy & Audit Layer

## Executive Summary

The `agents/policies/` layer turns the AGENTS.md §5 / §5.1 security boundaries from
documentation into **enforced, testable code**: a default-deny **policy engine** that
classifies an intended action and returns *allow / require-approval / deny*, and a
**tamper-evident audit log** that records security-relevant decisions in a hash chain.

| | |
|---|---|
| **Purpose** | Enforce approval gates and produce an auditable trail of security-relevant decisions |
| **Risk level** | Low — read-only evaluation + append-only logging; no destructive or external actions |
| **Skill level required** | Developer to integrate; analyst to read the audit log |
| **Deployment complexity** | Low — pure Python standard library, deterministic, network-free |

## Objectives

1. Make the charter's approval gates (§5.1) executable, not aspirational.
2. Keep §5 prohibitions **non-negotiable** — no override can allow them.
3. Provide **auditability** (§3): security-relevant decisions leave a tamper-evident record.
4. Stay deterministic, dependency-free, and fully tested.

## Architecture / Process

```
intended action ─▶ PolicyEngine.evaluate()
                      │  classify → map to decision (default-deny, fail-closed)
                      ▼
                 PolicyDecision (allow | require_approval | deny)
                      │
        guard() ──────┴────▶ AuditLogger.record()  ─▶  hash-chained JSONL
                                                         (verify() detects tampering)
```

- **`approval.py`** — `classify_action()` maps a description to an `ActionClass`
  (read_only · collection · model_inference · containment · destructive ·
  external_network · deployment · dependency · secret_handling · boundary_crossing ·
  unknown). `collection` and `model_inference` are never produced by classification:
  the only route to each is the gate that declares it (`collect/` and
  `agents/tools/llm.py`). `PolicyEngine.evaluate()` applies
  the policy: read-only → allow; `containment` (defensive payload containment:
  quarantine, process stop, host isolation, indicator block, account disable) → allow,
  audited, reversible-by-design (sole exception: the SIGKILL variant
  `stop_process(force=True)`, separately deny-listable as `stop_process_force`) —
  classified *after every gated class* so hybrid phrasing ("quarantine and
  delete…", "quarantine the sample and upload it…") still gates (DESIGN.md
  decision log, 2026-08-21); gated classes → require_approval; `boundary_crossing`
  → deny; **unknown → require_approval (fail closed)**.
- **`audit.py`** — `AuditLogger.record()` appends a JSON line whose `entry_hash`
  chains the previous entry's hash. `verify()` recomputes the chain end-to-end and
  returns `False` on any edit, insertion, or deletion.
- **`guard()`** — evaluate + record in one call.

## Implementation Steps (to adopt in a tool)

```python
from agents.policies import PolicyEngine, AuditLogger, guard

engine = PolicyEngine(allow=["deploy to staging"])     # optional operator overrides
logger = AuditLogger("data/audit/audit.log")            # data/ is gitignored

decision = guard("Delete the database", engine=engine, logger=logger, actor="orchestrator")
if decision.requires_human:
    ...  # stop and obtain approval (AGENTS.md §5.1) — do not proceed
elif decision.decision == "deny":
    ...  # refuse — §5 prohibition
```

## Risks

| Risk | Mitigation |
|------|-----------|
| Misclassification of a novel action | Unknown class **fails closed** to require_approval |
| Allow-list used to smuggle a prohibition | Allow-list **cannot** override `boundary_crossing` |
| Destructive action disguised as containment | Containment is classified **after every gated class** (offensive/secret/destructive/deployment/dependency/network keywords) — hybrid phrasing stays gated; the toolkit's primitives are reversible and lab-scoped |
| Auto-containment misfire (false positive) | Reversible primitives with rollback counterparts; every action audited; operators can re-gate the class or deny-list capabilities in the bundle |
| Audit log edited to hide an action | Hash chain — `verify()` detects edits/insertions/deletions |
| Secrets written into the audit log | Log records decisions/short reasons only; callers must not pass payloads (§5) |

## Cost Considerations

Zero runtime cost beyond local file I/O; pure standard library, no external services.

## Adoption status

- ✅ **MCP tool surface (`mcp/server.py`)** — `ToolRegistry.dispatch` gates every
  tool call through the policy engine: each `Tool` declares an `action_class`, and
  only `allow` decisions execute (`require_approval`/`deny` fail closed). An optional
  `AuditLogger` records every decision, including blocked attempts. Read-only tools
  run as before; apart from the auto-allowed read-only and defensive containment
  classes, a tool needs an operator allow-list entry to run.

- ✅ **Text-generation model calls (`agents/tools/llm.py`)** — every request either
  generator makes passes through one function, `_send_gated`, which checks the
  destination, asks the engine (`action_class="model_inference"`, label
  `llm:generate`), writes an audit record (`action="model:llm:generate"`), and only
  then sends. See *Model inference* below.

- ✅ **Embedding requests (`OllamaEmbedder`, in `agents/tools/llm.py` and re-exported
  by `rag/embeddings.py`)** — the same function, under the label `llm:embed`, recorded
  as `action="model:llm:embed"`. See *Model inference* below.

## Model inference (`model_inference`)

| | |
|---|---|
| **Purpose** | Put a policy decision and an audit record behind every request to a text-generation or embedding model server |
| **Risk level** | Low — the class ships as `allow`; the gate adds a refusal path and a record, not a new capability |
| **Skill level required** | Operator: edit one line of the policy bundle to stop model calls |
| **Deployment complexity** | Low — callers pass a `ModelContext`; no new dependency |

- **Shipped answer: `allow`.** Like `collection`, this makes the class a **kill switch
  plus an audit trail**, not a restriction (owner decision, 2026-12-06). What restricts a
  model call is its destination.
- **To stop text generation:** add `"llm:generate"` to the bundle's `deny` list. The
  report's AI narrative then says the call was withheld, and the rest of the report is
  unchanged.
- **To stop embeddings:** add `"llm:embed"` to the `deny` list. `scripts/rag_cli.py`
  exits with an error, and a semantic `KnowledgeBaseAgent` answers from lexical scoring.
- **To stop both:** set `"model_inference": "require_approval"` (or `"deny"`) under
  `policy`. Neither label stops the dashboard's status check (see the residuals).
- **Destination.** `OLLAMA_HOST` / `LLAMACPP_HOST` must be an http(s) URL naming an **IP
  literal**. `127.0.0.1` and `::1` are allowed. A hostname, `localhost` included, is
  refused: use `http://127.0.0.1:11434`. A refused setting is named in the report's AI
  narrative section and in the dashboard sidebar (it used to read "not enabled").
- **A model host that is not loopback** needs two edits, and neither alone is enough:
  an entry in `agents/policies/egress.json`, and `"llm:remote"` in the bundle's `allow`
  list (an `external_network` grant). Both ship empty. That sends prompts built from
  telemetry off the node, so it is an owner decision (AGENTS.md §5.1). An **embedding**
  host that is not loopback needs its own grant, `"llm:embed-remote"`, beside the
  `egress.json` entry; `"llm:remote"` does not cover it. The embedder's host is a
  constructor argument that defaults to `http://127.0.0.1:11434`; it does not read
  `OLLAMA_HOST`.
- **Context is required.** A generator is built with a frozen `ModelContext` (policy
  engine, `AuditLogger`, `Principal`). There is no `audit=None` form, unlike
  `guarded.enforce`. With no context, a decision other than `allow`, or a record that
  cannot be written, **nothing is sent**.
- **What a record holds.** `actor` is the principal; `reason` is
  `backend=<ollama|llamacpp>; model=<name>; dest=<ip:port or ?>; endpoint=<path>;
  gate=<policy|destination|egress>`, parsed strictly by `agents.tools.llm.parse_reason`.
  It never holds the prompt, the response, a digest of either, or their lengths. A
  refused destination is recorded as `deny` with `gate=destination`; a non-loopback host
  with no `llm:remote` grant is recorded as `require_approval` with `gate=egress`.
  An embedding record has the same shape with `endpoint=/api/embed`, and holds no
  embedding input, vector, digest, length or count.
- **Embedding requests are batched.** One request carries up to 8 texts and writes one
  record, so embedding *n* texts writes `ceil(n / 8)` records. Measured: the shipped
  42-chunk knowledge base writes 6 records (2.7 KB) per ingest and per semantic query;
  5,000 chunks write 625 (277 KB). A record per text would have been 5,000 records and
  2.2 MB, and the cost of each record grows with the length of the chain.
- **Callers.** `cli/run_incident.py` and `cli/batch_run_incidents.py` take `--caller`,
  `--audit` (default `data/agents/audit.log`) and `--policy`; the KB-answer scripts take
  `--caller` and `--policy` and reuse `--audit`; `scripts/rag_cli.py` takes `--caller`,
  `--audit` (default `data/rag/screen_audit.log`) and `--policy`, and with `--offline`
  calls no model and writes nothing; `KnowledgeBaseAgent(mode="semantic")` takes
  `model_context=`; the dashboard records the signed-in identity. A caller is explicit
  or absent, never read from the environment.

| Residual | Detail |
|---|---|
| No report-only mode | A re-gated class blocks at once; there is no staged rollout flag |
| A record is a decision, not delivery | It is written before the request, so it does not show that the server answered |
| The batch endpoint is not verified against a live server | `/api/embed` request and response shapes follow Ollama's documentation; tests use a stub. A server without that endpoint returns an error and nothing is embedded |
| A semantic KB query writes as many records as an ingest | It re-embeds the whole corpus each time: `ceil((chunks + 1) / 8)` records per query |
| The dashboard's Ollama status check is not gated | `dashboard/ollama_service.py` sends a fixed `GET` to `127.0.0.1:11434`, with no model input and no body read, on every page rerun; it is not recorded, and no deny-list label stops it or the one-time `ollama serve` start |
| `ollama list` is outside the gate | `dashboard/system_health.py` runs the `ollama` binary, whose own client reads `OLLAMA_HOST` from the environment |
| In-process embedding models are outside the gate | The Qdrant scripts and the dashboard's KB search use `sentence-transformers` in-process; no model server is called |
| `data/rag/screen_audit.log` is not in the backup set | `scripts/rag_cli.py` and the KB-answer scripts record there by default |
| An injected `transport` is trusted | It is the test seam; the gate decides and records, then calls whatever it was given |
| The dashboard caller is as strong as its sign-in | The signed-in identity is recorded; a passkey or hardware-key factor is a separate, owner-directed change to the dashboard's sign-in |
| `data/agents/audit.log` is not in the backup set | `scripts/run_backup.py` names its chains explicitly and this one is new |

## When an audit writer stalls

A gated action does not run until its audit record is written, and the writer
waits on the chain's lock (`audit.log.lock`) with no deadline, so that no record
is ever refused. If something holds that lock and does not let go, every action
gated on that chain waits with it. Three things report it:

| Signal | When | Where to look |
|---|---|---|
| A warning from the waiting process | After 10 seconds, then every 60 | The `ianua.audit.lock` logger; stderr unless a handler is configured |
| `audit-writers-stalled` breached | The next `scripts/report_sli.py` run after a writer has waited 10 seconds | The SLI report; its exit code is non-zero |
| A red notice at the top of the dashboard | The next time the page is drawn | `dashboard/app.py` |

What to do: find the process holding the lock with `lslocks` on Linux, or
`lsof <path to audit.log.lock>` on macOS, and decide whether to wait for it or
stop it. The lock is released when its holder exits. None of the three signals
names the holder.

What the signals do not cover:

- A writer that has waited less than 10 seconds has reported nothing.
- A *reader* waiting behind a writer (a verification) logs the warning but posts
  no marker, so the SLI and the dashboard do not count it.
- Only the four declared chains (`data/collect`, `data/events`, `data/pipeline`,
  `data/compliance`) are looked at. A chain under `data/containment/` or
  `data/rag/` is not.
- The dashboard has no push: the notice appears when the page is next drawn.

While a writer is stalled, the file `.waiting.audit.log.lock.<pid>.<thread>`
sits beside the chain. It is removed when the wait ends. One left behind by a
process that was killed is ignored (nothing holds a lock on it) and is safe to
delete. `scripts/report_sli.py` gives each chain's lock 10 seconds and then
reports that chain as unreadable, so the report returns even when a writer
holds a lock for good.

## Future Enhancements

- Extend `action_class` declarations as write/network tools are added.
- Optional signing of the audit chain head for stronger tamper-evidence.
- A policy-as-code config file for per-environment allow/deny lists.
