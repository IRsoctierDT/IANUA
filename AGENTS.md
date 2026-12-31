# AGENTS.md — IANUA

> **Platform-neutral agent operating charter.** This file is the single source of truth for
> any autonomous or semi-autonomous coding agent operating in this repository — Codex,
> Claude Code, Cursor, Aider, or a custom orchestrator. Where a platform looks for a
> differently named file (e.g. `CLAUDE.md`), symlink or copy this file so the rules stay
> identical across agents.
>
> | | |
> |---|---|
> | **Document** | Agent Operating Charter |
> | **Status** | Authoritative — supersedes ad-hoc instructions |
> | **Owner** | Repository maintainer (human) |
> | **Companion docs** | [`DESIGN.md`](./DESIGN.md), `SECURITY.md`, `CONTRIBUTING.md` |
> | **Review cadence** | Re-read on every session start; revise on architecture change |

---

## 1. Repository Mission

This repository is the **IANUA**: a portfolio-grade environment
for **AI operations, cybersecurity automation, retrieval-augmented generation (RAG)
systems, and agentic workflows**.

It exists to demonstrate, and to operate, production-quality engineering across four
domains:

1. **Defensive security automation** — detection engineering, log enrichment, alert
   triage, and lab-scoped tooling that improves a defender's posture.
2. **AI/agent infrastructure** — local-LLM serving, MCP servers, RAG pipelines, and
   orchestrated multi-agent workflows.
3. **Secure-by-default systems engineering** — every component ships with least privilege,
   auditability, and defense in depth as first-class requirements, not afterthoughts.
4. **Professional, reviewable artifacts** — code, tests, and documentation suitable for a
   portfolio, a client engagement, an investor, a grantor, or a regulator.

Every change an agent makes must serve this mission **and** leave the repository in a state
that a senior security engineer would sign off on.

---

## 2. Mandatory Pre-Flight (read before touching anything)

Before modifying **any** code or documentation, an agent **must** complete this sequence and
state, in its working notes, that it has done so:

1. **Inspect repository structure** — enumerate the tree, identify the affected module(s),
   and confirm the change belongs where you intend to put it (see §4).
2. **Read [`DESIGN.md`](./DESIGN.md)** — understand the intended architecture, data flows,
   and the trust boundaries you may be crossing.
3. **Read this file (`AGENTS.md`) in full** — the rules below are binding.
4. **Read the nearest local context** — any `README.md`, module docstring, or `AGENTS.md`
   override in the subdirectory you are editing. **Deeper files win** on conflicts.
5. **Preserve existing naming conventions** — match file, module, function, and variable
   naming already present. Do not introduce a competing style.
6. **Keep security controls visible** — never remove, weaken, comment out, or bypass an
   existing control (auth check, validation, sandbox, rate limit, audit log) to make a test
   pass or a feature work. If a control is genuinely wrong, fix it openly and flag it.
7. **Confirm scope** — if the requested change is ambiguous, exceeds the stated task, or
   would touch a security boundary (§5), **stop and ask the human** before proceeding.
8. **Check for concurrent work** — list the open pull requests that touch the files you
   intend to change and, where your tools can see them, the running sessions on this
   repository (each one's branch and task). If any covers the same files or the same
   defect, **stop and ask the human which one proceeds**; never build a parallel fix. The
   append-only logs (`DESIGN.md` §11 and `docs/Changelog.md`) do not count: nearly every
   change adds to both, their conflicts are mechanical, and a rule that fired on every
   pair of sessions would be switched off rather than obeyed. If you cannot check (no
   GitHub access), say so in your working notes and ask. Measured on 2026-10-23: three
   sessions opened within six minutes on `store/events.py`, and two defects were each
   fixed twice (#275 against #276, #277 against #278), with one fix of each pair thrown
   away after review. See §6.4.

   **Exempting them from the overlap rule is not exempting them from review.** Because
   the conflicts are mechanical, nobody reads the resolution, and five times a merge has
   resolved one by keeping a side and silently dropping the other's entries: `697df79`
   (five conflicts, one side of each), `76b3e96` (main's side of the SBOM documents),
   `0b7f4fb` (main's Penthera §11 row, caught in review as #306), `0608b79a` (#301's and
   #304's entries reverted on main, which #313 exists to restore), and `2b3f6b6c`, which
   overwrote the §11 row recording *these very rules* with its own row at the same date —
   one insertion, one deletion, so the row count held and nothing noticed. That row is
   absent from `DESIGN.md` and from every tracked markdown file to this day. Nothing in
   CI detected any of the five. `scripts/check_append_only_logs.py` (§7) now fails a pull
   request whose tree has lost an entry either log held at the merge base, keyed on the
   entry's title so an in-place correction still passes; a deliberate removal is declared
   in `docs/log_removals.json` with a reason, which ships empty.

> **Fail-closed rule:** if any pre-flight step cannot be completed (missing `DESIGN.md`,
> unreadable module, unclear ownership), **do not guess** — halt and report.

---

## 3. Operating Principles (how every decision is weighed)

When more than one valid implementation exists, prefer them in this order, and make the
trade-off explicit in your summary:

1. **Most secure** — least privilege, smallest attack surface, fail-closed.
2. **Most scalable / maintainable** — clear interfaces, testable units, low coupling.
3. **Most cost-effective** — open-source and local-first where practical.

Cross-cutting principles that apply to **every** change:

- **Least privilege** — request the minimum scope, the minimum filesystem reach, the
  minimum network access. Default deny.
- **Defense in depth** — never rely on a single control; layer validation, authz, sandbox,
  and monitoring.
- **Secure defaults** — the safe configuration must be the one you get with no flags set.
- **Auditability** — security-relevant actions emit structured, tamper-evident logs.
- **Determinism & idempotence** — re-running a task must not corrupt state.
- **Human-in-the-loop for irreversibility** — see §5 approval gates.
- **Long-term maintainability over short-term convenience** — no clever hacks that the next
  engineer (or agent) cannot safely modify.

---

## 4. Repository Structure & Conventions

The repository follows a predictable layout so that both humans and agents can locate
responsibility quickly. Treat this as the canonical map; `DESIGN.md` holds the detailed
rationale.

```
ianua/
├── AGENTS.md                  # This charter (source of truth for agents)
├── CLAUDE.md                  # Symlink to AGENTS.md for Claude-based agents
├── DESIGN.md                  # Architecture, data flows, trust boundaries, decisions
├── SECURITY.md                # Vulnerability reporting & security policy
├── CONTRIBUTING.md            # Human + agent contribution workflow
├── README.md                  # Project overview & quickstart
├── pyproject.toml             # Version source of truth + ruff/mypy/pytest/bandit config
├── uv.lock                    # Dependency source of truth (locks/SBOM derive from it)
├── .pre-commit-config.yaml    # Local quality gates (mirror of CI)
├── .env.example               # Documented config keys — NEVER real secrets
├── .devcontainer/             # One-click Codespaces test environment (dashboard)
├── .github/                   # CI pipeline, drift gates, Pages deploy (human-gated)
├── agents/                    # Agent implementations, orchestration, versioning
│   ├── roles/                 # Role specs (planner, builder, reviewer, security)
│   ├── tools/                 # Tool adapters; each validates its own input
│   ├── policies/              # Policy engine, audit chain, signing, approval logic
│   ├── mapping/               # Event→technique engine + committed ruleset
│   └── response/              # Draft containment plans (plan-only; no executor)
├── attack/                    # Pinned local MITRE ATT&CK corpus (committed shards + signed pin)
│   ├── data/                  # Distilled technique/detection/relationship shards (drift-gated)
│   └── pins/                  # Version pin manifest (sha256 per shard; Ed25519-signable)
├── compliance/                # Control registry, framework mappings, evidence engine
├── intel/                     # Local threat-intel library (first-party behavioral + synthetic seed)
├── ingest/                    # Multi-source telemetry normalization (XDR front door)
│   └── parsers/               # One module per domain: endpoint, network, cloud, identity, email
├── store/                     # Durable append-only event store (SOC memory; stdlib sqlite3)
├── correlation/               # Entity resolution across domains + incident assembly
├── pipeline/                  # Scheduled detection cycle (at-least-once, resumable cursor)
├── sli/                       # Service-level indicators for the platform itself (fail-closed)
├── collect/                   # Local log collection (declared sources; reaches outside the project)
├── scripts/                   # Operational & maintenance CLIs (verify, SBOM, status page)
├── cli/                       # User-facing entry points to the orchestrator (one log, or a batch file)
├── rag/                       # Ingestion, chunking, embedding, retrieval, citations
├── mcp/                       # MCP server + sandboxed tool execution
├── dashboard/                 # Streamlit command center (SOC, batch, KB, health)
├── detections/                # Detection-engineering content (lab-scoped only)
├── knowledge-base/            # Local retrieval corpus (NIST/MITRE/OWASP notes)
├── security/sbom/             # CycloneDX SBOMs + exported dependency locks
├── infra/                     # Container/compose manifests for the local lab stack
├── docs/                      # Runbooks, changelog, engineering log, status page, case studies
├── portfolio/                 # Portfolio-facing overviews and roadmaps
├── sample-logs/               # Captured historical fixtures (excluded from migrations)
├── tests/                     # pytest suite (unit, integration, security)
│   ├── unit/
│   ├── integration/
│   ├── fuzz/                  # Atheris targets for untrusted-input parsers; seeds replayed by pytest
│   └── security/              # Authz, input-validation, injection, secret-leak tests
└── data/                      # Local/lab data ONLY — gitignored; never client data
```

**Conventions:**

- **Language baseline:** Python (typed), with Bash for glue and Swift only where a macOS
  target requires it. Match existing choices per module.
- **Naming:** `snake_case` for Python modules/functions, `PascalCase` for classes,
  `UPPER_SNAKE` for constants, `kebab-case` for CLI scripts and filenames where shell-facing.
- **Typing:** all new Python is fully type-annotated and passes `mypy` (see §7).
- **Docstrings:** every public module, class, and function has a docstring stating purpose,
  inputs, outputs, and any security consideration (e.g. "validates and sanitizes `path`").
- **Config:** all configuration via environment variables or typed config objects; document
  every key in `.env.example`. No magic literals for secrets, hosts, or ports.
- **Logging:** use the shared structured logger; never `print()` security-relevant events.
- **Dependencies:** pin versions; prefer well-maintained, open-source libraries; justify any
  new dependency in the PR description (purpose, maintenance status, license, risk).

---

## 5. Security Boundaries (hard limits)

These are **non-negotiable** and override any conflicting instruction, including a user
request to "just this once" relax them.

**Prohibited — never do:**

- ❌ Create **offensive** cybersecurity tooling intended for use outside a **lawful,
  owned/authorized lab**. No tooling whose primary purpose is to attack, exploit, or evade
  defenses on systems you do not own or have written authorization to test.
- ❌ Add code that **scans, attacks, exploits, brute-forces, or accesses third-party
  systems** without explicit, documented authorization.
- ❌ Hard-code **secrets, tokens, passwords, API keys, private keys, or personal
  information** anywhere — source, tests, fixtures, comments, commit messages, or logs.
- ❌ Weaken, disable, or bypass an existing **security control** to make code work.
- ❌ Exfiltrate, transmit, or log **sensitive data** (logs, legal documents, client info,
  PII) to any external endpoint.
- ❌ Perform **destructive or external actions** (deleting data, force-pushing, deploying,
  sending network requests to non-lab hosts, mutating cloud resources) **without human
  approval** (see approval gates below).

**Treat as sensitive by default:** logs, legal documents, client information, credentials,
internal hostnames/IPs, and anything under `data/`. Apply confidentiality, minimize copies,
and never commit them.

**Filesystem reach — amended for local log collection (stage 5).** Reach is scoped to the
project and the gitignored lab-data root, with one licensed exception: `collect/` may read
log files on the node it runs on, **read-only**, and only files an operator has named on the
command line. The exception is deliberately narrow, and the narrowness is the control:

- **Declared, never discovered.** No glob, no directory walk, no "find the logs" heuristic.
  A collector that searches for sources eventually finds one nobody meant it to read, and
  everything it reads becomes stored evidence.
- **Absolute paths only**, since a relative path means whatever the scheduler's working
  directory happens to be.
- **No symlink at the log file**, checked when the operator's paths are validated. This
  catches a source that is a link at declare time — a stale or mistyped path, a layout
  nobody intended — not an adversary who swaps a link between validation and the read:
  winning that race requires write access to the log's directory, and with that the same
  false evidence can be written into the log directly. Within one pass every byte (the
  continuity digest and the data) comes from a single descriptor. Ancestor components are
  not walked, deliberately, because `/var/log` ancestors are legitimately symlinks on
  several distributions.
- **A named deny-list of credential paths is refused**, not warned about. A collector
  copies what it reads into `data/`, so collecting a private key would put a secret there.
  Read `_DENIED` in `collect/sources.py` for what it actually covers, and do not read this
  bullet as a general credential detector — it is not one, and the code's own comment says
  why ("a broader list would start refusing real logs, and a collector that refuses real
  logs gets switched off"). Measured through `collect.declare`: `id_rsa`, `id_ed25519`,
  `server.key` and `.env` are refused; `credentials.json`, `secrets.yaml` and
  `api_token.txt` are **accepted**. An earlier version of this bullet said
  "credential-shaped paths are refused", which an operator could reasonably read as a
  guarantee the list does not provide. The control that actually bounds this is the
  declared-paths rule above — a human types every source — and this list catches the
  common mistakes, not an adversary and not every spelling.
- **Read-only, always.** Sources are opened `"rb"`; a security test asserts no write mode
  reaches a source path. A collector that could modify the logs it reads could destroy the
  evidence it exists to preserve.
- **No subprocess**, which is why `journald` is out of scope: reading it means running
  `journalctl`.

This amendment covers **inbound reads of this node's own files only**. It does not license
outbound network egress and it does not license an inbound listener. Both are licensed
separately and much more narrowly by the stage 7 amendment below, which supersedes this
sentence and nothing else in this bullet list. See `DESIGN.md` §5 boundary 14 and
boundary 15.

**The network — amended for the active/passive peer channel (stage 7).** The owner approved
an inbound listener and egress to a declared peer. Both were previously refused, and the
refusals are not being waved away: this amendment is narrower than either thing it permits,
and the narrowness is again the control.

**What the prior refusals actually said, because the answer has to meet it.** Egress was
refused twice — the ATT&CK bundle and the threat-intel feed — on the ground that
`guarded.enforce()` cannot express *per-invocation* human approval, so the only ways to make
a fetch pass were an allow-list label or `report_only`, both permanent and unscoped. That
objection stands and is not answered by an approval. It is answered the way
`run_retention.py --apply` answered the same shape: a **standing grant for one named label
in a committed, reviewable file**, scoped to this one action, which a reviewer can see in a
diff. Paired with a committed host allow-list that is **empty by default and therefore
denies**, the grant names the action and the allow-list names the destination, and neither
alone is sufficient. The listener was refused for a different reason — that it "adds an
**unauthenticated** network surface" — and that word is the whole of it: the surface
licensed here authenticates every request before it does anything.

- **Read-only, and health/state only.** The listener serves a projection of state the node
  has already computed: the `attest()` digest, the event count, the high-water mark, each
  chain's verdict, and when the last backup and last promotion verification ran. It accepts
  **no** mutation, **no** file upload, and **no** command.

  **No *application or store* mutation — and audit writes are required, not merely
  permitted.** The first version of this bullet forbade any "code path from a request to a
  write" at all, and review was right that the absolute conflicts with §3's auditability
  principle: a failed HMAC verification *is* a security-relevant action, so a listener that
  cannot record one lets an attacker probe it indefinitely and invisibly. The narrow rule is
  that a request may reach **the audit chain and nothing else** — never the event store,
  never a position file, never any other file. Both outcomes are recorded: an accepted
  request and a rejected one, since only the rejections reveal probing.

  **Bounded on *both* outcomes, because an audit write per request is a denial-of-service
  amplifier.** `AuditLogger.record` is a lock-serialised append to a hash chain, so a flood
  would otherwise convert cheap requests into contended disk writes on the active node — and
  #53 exists because that chain is fragile under concurrency. Accepted and rejected requests
  are therefore both aggregated or rate-limited rather than written one-for-one, and the
  implementation PR owes a measured figure for the bound rather than a claim that one exists.
  A security test asserts the store and the positions are unreachable from a request, rather
  than a docstring claiming it.

  The first version of this paragraph bounded **rejections only**, and review was right that
  this leaves the amplifier open on the path that is not bounded. Three ways in, and the
  third needs no key at all: an authorized passive node polling faster than its schedule; a
  compromised one, which holds the key and can poll without limit; and a **replayed** valid
  request, which has a valid MAC and so takes the *accepted* path. An on-path attacker who
  captures one valid request can therefore flood the active node's audit chain without ever
  knowing the key.

  **Request freshness is therefore server-enforced, not merely echoed.** The nonce above was
  specified as binding the *response*, which does nothing for the request: the listener must
  **reject** a nonce it has seen, or one outside a bounded freshness window, before the
  request reaches the audit chain at all. That is the third time on this amendment that the
  first draft protected the direction that does not matter — request MAC without response
  MAC, and now response freshness without request freshness — and it is recorded as a
  pattern because the next reviewer should expect to find a fourth.
- **A versioned, committed allow-list of named fields — not a category.** The first
  version of this bullet licensed "aggregates and digests", and review was right that a
  *category* is the wrong enforcement point: it would make a digest of a low-entropy
  observable look licensed when it is dictionary-testable, and a per-identity count look
  licensed when a small domain discloses the identity. A category cannot distinguish those
  from a row count, so the rule is an allow-list of **exact fields, committed and
  versioned**, and any field not on it requires another boundary review rather than an
  argument that it belongs to a permitted kind.

  Licensed by name, each with the reason it is safe: the `attest()` digest **as a
  comparison and not as a value, and only above a declared cardinality floor** (see
  below); the total event count; the ingestion high-water mark; each chain's
  present/intact/entry-count verdict; and the timestamps of the last backup and last
  promotion verification. **Explicitly not licensed**, and named because they are the
  plausible next additions: a digest or count scoped to any subset an adversary can choose
  or guess, anything per-identity, per-host or per-source, and any field derived from a
  single event. The distinction is entropy, not aggregation — "it's only a hash" and "it's
  only a count" are both how this erodes.

  **The digest's safety was asserted and is now a condition, because at low cardinality it
  is a presence oracle.** The first version of this bullet licensed it on the grounds that
  it is "a fingerprint of the whole, not of any member, and the set is large" — and review
  was right that the parenthesis is not guaranteed by anything. `event_id` is a sha256 over
  the canonical projection with **no store-injected entropy** (`ingested_at` is a separate
  column), `DIGEST_PREFIX` is a public constant, and `attest()` hashes the count followed by
  the sorted ids. So the whole preimage is known except the ids themselves.

  Measured, through the shipped code, with the attacker computing the id offline from a raw
  log line and no access to the store: **at `count == 1` a guess alone reproduces the served
  digest exactly** (a wrong guess does not, so the oracle discriminates), and at `count` of
  2, 5 and 40 a guess alone fails while a guess plus every *other* id succeeds. Two
  consequences, and the second is the sharper one:

  - The forging work is **multiplicative in cardinality** against an attacker who knows
    nothing else, which is why a floor helps at all.
  - It collapses to **one guess** for an attacker who already knows the other events. For a
    real store holding every source's telemetry that means they already hold the evidence,
    which is why the floor is still worth having — but it is a bound and not an
    elimination, and saying otherwise is how the first version of this bullet went wrong.

  It also **contradicted the not-licensed list three lines above it**: at `count == 1` the
  digest *is* "a field derived from a single event", which that list already forbids. The
  document disagreed with itself, and the mechanism followed the permissive half.

  So: the digest crosses as a **comparison**. The passive node puts its own locally computed
  digest in the (already authenticated) request and the active node answers match or differ,
  which discloses one bit instead of a preimage and removes the on-path offline oracle
  entirely at no operational cost — the passive already knows its own digest. And the
  comparison is **withheld below a declared minimum cardinality of at least 1000 events**,
  below which only the count crosses. That floor is deliberately generous: withholding costs
  almost nothing (a store that small is a freshly restored or near-empty node, where the
  count alone answers the operator's question) while being wrong costs a presence oracle, and
  an asymmetric cost is a reason to err high rather than to tune.

  **The residual, stated rather than implied.** Against an *authorized* peer — or anyone
  holding its key — the comparison is an **interactive** oracle: guess, send, read match.
  Rate-limiting bounds that and does not remove it, and nothing here defends against a
  compromised holder of the channel key, which is equally true of everything else the
  channel serves.

  This is §5's exfiltration prohibition applied to a socket. An event, a `raw_excerpt`, an
  observable, an indicator or an assembled incident is **evidence**, and evidence does not
  leave the node over this channel. The stage 6 amendment's reasoning carries over
  unchanged: what a parser modelled is what the store holds, and none of it is what this
  serves.
- **Authenticated in both directions, and the response is the direction that matters.**
  Every request carries an HMAC over its body, keyed from the environment and verified with
  `hmac.compare_digest`. **And so does every response**, bound to a fresh nonce the request
  supplies.

  The first version of this bullet authenticated the request only, and review found the
  hole: a request MAC proves the caller knew the key and says nothing about whether the
  *answer* is genuine. But the answer is the entire point of this channel — it is what
  informs a promotion decision. An on-path attacker who cannot forge a request can still
  forge "peer is dead", or alter the digest and chain verdicts the operator is reading, and
  either one corrupts exactly the decision the channel exists to support. Authenticating
  the request protected the direction that does not matter. The nonce is not decoration
  either: without it a captured valid response replays later, presenting an hour-old
  "healthy" as current, which is the same stale-truth failure an unsigned audit chain has.

  **No key configured means the listener refuses to start**, never that it serves openly —
  the same fail-closed shape as the rest of the platform, and the opposite of the default
  that made an unsigned audit chain verify as intact. The key is never committed, never
  logged and never in an error message, exactly as `AUDIT_HMAC_KEY` already is.
- **Bound to a declared address, never discovered — and the refusal is on the *parsed*
  value.** The operator names the interface and port on the command line; there is no
  default that listens everywhere. Any address that parses as **unspecified, in either
  family**, is refused outright rather than warned about, for the same reason `collect/`
  refuses a glob: a surface that binds to whatever it finds eventually binds to something
  nobody meant to expose.

  The first version of this bullet refused the literal string `0.0.0.0`, and review found
  the bypass. Measured with `ipaddress.ip_address(x).is_unspecified`, **six spellings are
  unspecified and a literal rule catches one of them**: `0.0.0.0`, `::`, `::0`,
  `0:0:0:0:0:0:0:0`, the fully expanded `0000:…:0000`, and the IPv4-mapped
  `::ffff:0.0.0.0`. `::` binds every IPv6 interface and, depending on `IPV6_V6ONLY`, accepts
  IPv4-mapped connections too — so the literal rule was satisfiable while exposing precisely
  the all-interface surface it existed to prevent. This is the defect class this repository
  keeps finding in its own controls: a rule written as a string that the thing it means to
  stop can simply spell differently.

  **And "parses as" has to mean the address a mapped form *denotes*, because the stdlib's
  answer is interpreter-dependent.** The measurement above holds on CPython 3.11.17 and
  3.13.16. On **3.12.3**, Ubuntu 24.04's system Python and inside `requires-python`,
  `ip_address("::ffff:0.0.0.0").is_unspecified` is **False**, and `is_link_local` and
  `is_multicast` drift the same way for `::ffff:169.254.169.254` and `::ffff:224.0.0.1`
  (measured). A refusal written as `is_unspecified` on the parsed object therefore passes
  the sixth spelling there, and CI cannot see it, because it installs the latest 3.12
  patch, which delegates. `agents/policies/egress.py` reads `ipv4_mapped` before its shape
  refusals and keeps its IPv4-mapped refusal as a second layer. The listener's bind refusal
  owes the same. It is the string defect one level down: a rule written as a library
  property that a different patch release answers differently.
- **The active node listens; the passive node reaches out.** So the node that will be
  *promoted* — the one whose integrity matters most at the moment it matters — has no
  inbound surface at all. Egress is therefore from the passive node only, to a single host
  that appears in its committed allow-list.
- **Still no automatic promotion, and this changes nothing about the fence.** The channel
  tells an operator what the other node holds. It cannot promote, and the puller cannot
  promote. Promotion stays procedural because nothing here can verify that the former
  active's timers were stopped, which `DESIGN.md`'s active/passive row establishes and
  `scripts/run_backup.py --verify-restore` says on every success. A health response that
  reads "peer is dead" is an input to a human decision, never a trigger.
- **No subprocess, no shell, and stdlib only.** `http.server`, `ssl`, `hmac`, `hashlib`,
  `socket` — `dependencies = []` stands, and **five** security test files assert it — `test_collect_hardening.py`, `test_correlation_hardening.py`, `test_ingest_hardening.py`, `test_pipeline_hardening.py`, `test_store_hardening.py`, each asserting `config["project"]["dependencies"] == []`. An earlier version of this bullet said six; the number is named here so it is checkable rather than asserted. A consensus
  system would have been the one candidate needing a package, and it is not what was
  approved.
- **Bounded at the connection, because the mandated primitives default to a listener one
  connection can stall.** The audit bound above is on *floods*, which is the path that
  carries a key. This is the opposite attack: it needs no key, no valid MAC and no nonce,
  because the connection never reaches verification — so it writes **no audit entry at
  all** and is invisible to precisely the logging that bullet added to make probing
  detectable. It is the fourth the bullet above told the next reviewer to expect, and it
  is that pattern one step out: not a direction confused, but a **bound placed where the
  key is**. Three times the draft protected the authenticated direction; here it bounded
  the authenticated path and left the unauthenticated one open.

  Measured on CPython 3.13.17 and identically on 3.11.17 and 3.12.3 — so unlike the
  `is_unspecified` drift above, this one needs no per-patch re-measurement:
  `issubclass(http.server.HTTPServer, socketserver.ThreadingMixIn)` is **False**, so the
  server handles one request at a time; `BaseHTTPRequestHandler.timeout` is **None**, so
  `handle_one_request` blocks in `rfile.readline()` with no read deadline; and
  `socketserver.TCPServer.request_queue_size` is **5**, inherited rather than chosen.
  Every default this bullet pins was read on all three — those three, `protocol_version`
  and the two `http.client` size limits below — as was the denial that follows. What is
  3.13.17 only is stated rather than smoothed over: the latency and thread figures, the
  status codes the size thresholds return, and the slow drip. Each follows from those same
  uniform defaults, so the risk in not re-running them is low; it is not zero, and the next
  reviewer should know which is which.

  **One connection, not six, and the backlog does not enter into it.** Measured on all
  three interpreters: a single socket that connects and sends nothing denied a legitimate
  `GET /health` outright, and service returned the instant that socket closed — so an
  attacker picks the duration and leaves nothing behind. The backlog only decides when
  *connecting* starts to fail: attempting twelve, seven connected and five were refused.
  The first harness written to time this deadlocked in `shutdown()`, which is the defect
  demonstrating itself — the flag `shutdown()` sets is read between requests, and on a
  stalled serial server there is no between.

  **Neither half of the fix is sufficient alone, which is why both are required.** A
  finite handler `timeout` on the serial server removed the denial and left a queue:
  measured at `timeout = 1.0`, six held connections delayed a legitimate request 5.71 s
  and twelve delayed it 6.59 s, bounded by `timeout × (request_queue_size + 1)` — which
  is why the queue size is a **chosen** number and not an inherited one.
  `ThreadingHTTPServer` alone removed the delay (0.0 s at sixty held connections) and
  replaced it with a leak, since `ThreadingMixIn` spawns one thread per connection with
  no ceiling: measured at exactly one parked thread per silent connection — 50, 200 and
  500 connections parked 50, 200 and 500 threads and added 1,280, 3,836 and 7,928 KiB of
  RSS, reaped only when the client closes. So the listener is `ThreadingHTTPServer`
  **with a declared worker cap that refuses over the cap**, an explicit
  `request_queue_size`, and an explicit finite handler `timeout`. Threading without a cap
  is the same amplifier the audit bound exists to close, one layer down.

  **`protocol_version` stays `HTTP/1.0`, which is a bound and not a formatting default.**
  Measured as the `BaseHTTPRequestHandler` default on all three interpreters. It closes
  the connection after each response, so a worker is held for one request; `HTTP/1.1`
  makes connections persistent and returns indefinite occupancy to a caller who has
  already been answered. Raising it is a boundary decision, not a protocol upgrade.

  **And an explicit request-size bound, because the stdlib's is four orders of magnitude
  too large.** Measured: 99 header lines pass and the 100th answers `431 Too many
  headers` (the blank terminator counts toward `_MAXHEADERS`); a request line of 65,536
  bytes passes and 65,537 answers `414 URI Too Long`; one header line over `_MAXLINE`
  answers `431 Line too long`. The ceiling before dispatch is therefore
  65,536 + 99 × 65,536 = **6,553,600 bytes**, and one client measured 7,201,104 bytes
  written before its 431 came back. A health request is a nonce, a digest and a MAC — a
  few hundred bytes — so the listener declares its own ceiling in the low kilobytes and
  refuses past it, rather than inheriting 6.25 MiB of unauthenticated read per
  connection.

  **The residual the bound does not remove, stated rather than implied.** `timeout` is a
  **per-read** deadline and not a request deadline, so a slow drip resets it: measured,
  23 one-byte writes at 0.8 s intervals against `timeout = 1.0` held a worker **18.4 s**
  and were answered `200 OK`. A worker cap turns that from unbounded occupancy into a
  bounded number of held workers; it does not stop the hold, and only an absolute
  deadline across reads would. Whichever the implementation PR ships, it owes the
  measured figure for it, exactly as the audit bound above owes its own.
  `tests/security/test_ha_listener_bounds.py` pins the defaults, shows the default form
  denied and the bounded form served against the identical probe, and guards the shipped
  packages against a bare `HTTPServer`, an inherited queue size and a `None` timeout —
  each rule driven against planted hostile source, because a guard over zero listener
  files is otherwise vacuous. The worker cap is deliberately **not** claimed there: it is
  a runtime quantity an AST walk cannot read.

  **And the guard reads base *order*, because a threading mixin that comes second does
  nothing.** Review of the first version of this test found four bypasses, all one root
  cause — it matched *names* and read *a* binding rather than the effective one — and all
  four are measured as having been accepted by it. `class L(HTTPServer, ThreadingMixIn)`
  linearizes to `L, HTTPServer, TCPServer, BaseServer, ThreadingMixIn`, so
  `process_request` resolves to **`BaseServer`** and the listener is serial while an
  unordered membership test sees a mixin and passes it: measured on that base order with
  `timeout = 1.0` and a 16-deep queue, one silent connection delayed a legitimate request
  0.80 s, eight delayed it 7.81 s and seventeen delayed it **16.82 s**, against 0.00 s
  with the mixin first. So the consequence of this one is a delay that grows one timeout
  per held connection rather than the outright denial the no-timeout default gives — which
  is still a bad answer from a channel whose question is "is the peer alive?" before an
  operator promotes. The other three: an aliased import
  (`from http.server import HTTPServer as Server`) hid a whole serial listener, which is
  this bullet's own string defect one level down; a class attribute rebound later in the
  body (`timeout: float = 5.0` then `timeout = None`) read as bounded, so every binding
  on every path must now be sound rather than the first; and a module constant **shadowed
  by a parameter** resolved to the module's value, because `ast.arg` is not a `Name`
  store, so any binding of a name anywhere now disqualifies it.

**What this still does not license**, stated because an amendment is read by whoever wants
the next thing: shipping the store over this channel (an operator's existing transport moves
the file, which `DESIGN.md`'s active/passive row already decided); any egress to a host not
in the committed allow-list; any third-party fetch, which the two prior refusals still
govern; automatic failover; and a listener on the passive node.

**What is retained — amended for real telemetry (stage 6).** Real logs describe people:
a sign-in record *is* a username, a mail record *is* two addresses, a process record *is*
whoever was at the keyboard. A platform that ingests them and claims to hold no personal
identifiers would be claiming not to work. So the posture is not "no personal data under
`data/`" — it is **retain only what a parser modelled**, and say plainly what that means:

- **The excerpt is rebuilt, never copied.** Each signature in `ingest/parsers/` declares
  the payload paths it reads, and `raw_excerpt` is re-serialized from those paths alone
  (`ingest/_coerce.py::project`). **For any record that decodes to a mapping**, a field
  no parser models — a mail `Body`, a column a vendor added last week, a key an attacker
  chose — has no route into a stored event. That qualifier is load-bearing and was missing
  from the first version of this amendment: see the residual below, which is wider than
  that version said. A declared path that lands on an object contributes its key *names*
  and not its values, so an over-broad declaration degrades to shape rather than to
  content — for an object. A declared path landing on a *list* contributes its values, up
  to the entry bound.
- **Because redaction is not available.** The store refuses `UPDATE` and `event_id` is a
  sha256 over the projection, so a stored event cannot be edited — only the whole row can
  be pruned. That is deliberate (evidence integrity), and its consequence is that
  *what `ingest/` writes is the whole of the retention posture*. There is no later
  redaction pass to rely on, and no agent should write code that assumes one.
- **An unclaimed record is projected, not quoted.** A record no signature claims is
  rebuilt from the union of every parser's declared paths, with a note naming the keys
  whose values were withheld. Recognition breaking upstream is the likeliest route by
  which a body would otherwise reach an append-only store, so this path carries the same
  rule as the recognized one rather than falling back to the raw text. **Anything that
  never decoded into a mapping is still carried verbatim**, and that is not only prose:
  measured on merged code, a JSON record with a trailing comma, a JSON *array* rather
  than an object, and a record over the `MAX_RAW_BYTES` ceiling each carried an
  un-modelled mail body into both `message` and `raw_excerpt`. A log line truncated
  mid-write by rotation is a realistic instance, not a contrived one. There is no mapping
  to project in those cases and dropping the text would manufacture the blind spot rule 2
  exists to close, so the behaviour stands — but it is a residual of the control, not an
  exception for prose, and the earlier wording here understated it.
- **Indicators come from modelled content wherever a mapping was decoded**, and this
  replaces an earlier rule that said the opposite. An earlier version of this bullet said
  "on every path", and an audit measured that false: where nothing decodes to a mapping —
  the three regimes the residual above names, and bare non-JSON prose — the retained
  evidence *is* the verbatim record, extraction reads the retained evidence, and so the
  charter's own worked example below is extracted in full. Measured on merged code, all
  four regimes yield all five of its names. That is a consequence of the residual above
  and not a second defect (retaining the text while refusing to scan it would be the
  inconsistent posture), but the word "every" was wrong, and the security test that
  pinned the rule was named for the wrong scope while exercising only the two mapping
  paths. Both are corrected. The residual is now **labelled rather than merely pinned**:
  every verbatim regime carries `parse_status="text"` (the schema's documented meaning,
  "no parser claimed it; carried as opaque text") — measured before the change, three of
  the four read `"partial"`, indistinguishable from a projected unclaimed record — so a
  dashboard, an SLI or a retention pass can select verbatim-retained events from the store
  and judge their fragments accordingly. `test_verbatim_retention_carries_a_uniform_marker`
  in `tests/security/test_ingest_hardening.py` asserts the marker, that it discriminates
  from the projected control, and that the stored row carries it. **Whether that residual should be closed is an open decision for the
  owner**, and closing it means accepting a further detection cost on records that never
  parsed. An unclaimed record used to be *scanned* in full
  for indicators while only its modelled paths were retained, on the reasoning that "the
  indicator survives the narrowing; the sentence around it does not". **The sentence
  survived too.** `_DOMAIN` matches any `word.Word` with no plausibility check, so an
  un-modelled `Body` reading "Dear Mr.Jones, please urgently.Reply … invoice 44.Smith at
  acct-7781.Watson" produced a `raw_excerpt` of `{}` — the withholding worked — and five
  observables: `Mr.Jones`, `urgently.Reply`, `44.Smith`, `acct-7781.Watson`,
  `Ms.Delacroix`. Personal names, in a table that is indexed, append-only and clearable
  only by deleting whole rows. Measured on merged code, not argued. An earlier version of
  this sentence added "and false correlation join keys besides", and that part was never
  measured: `correlation/entities.py` builds entity references from typed fields only and
  never reads `observables`, so two verbatim records sharing all five names resolve to no
  entity. Their reach is the store's indexed table (a pivot key for
  `query(observable=…)`) and the backup attestation — not correlation. That is now a
  guard, not a claim: `tests/security/test_correlation_hardening.py` asserts it
  behaviourally and over `correlation/`'s AST, so wiring observables into entity
  resolution later has to answer the plausibility question below in the open first.

  Extraction now reads the *retained* evidence, so there is no wider string to read and the
  separate one that existed for it is gone. **The cost is real and is the trade:** an
  indicator appearing only in an un-modelled field is no longer extracted, which is exactly
  the route the previous rule cared about — a vendor renaming the key a signature matches.
  What compensates is the withheld-key note, which names what was dropped so an operator
  can write the signature; what does not compensate is anything automatic. A
  plausible-TLD check was weighed and refused: a public-suffix list is a third-party
  dependency that goes stale, and a hand-kept allow-list would silently drop legitimate
  internal domains like `host.corp`. Indicators remain typed, bounded fields with their own
  join deny-list in `correlation/entities.py`, and the `MAX_FIELD_LEN` bound still applies —
  an indicator past character 2048 of one field is not extracted.
- **Volume is bounded by a gated pass, not by hope.** `scripts/run_retention.py` reports
  by default and deletes only under a committed `destructive` grant. Measured at roughly
  1.8 KB per event, a `*/5` schedule at the default batch size is ~15 GB/month, so a
  retention decision is an operational requirement and not a tidiness preference.

  **What "bounded" means, precisely, because a pass returns no disk.** `prune` is a
  `DELETE`, which moves pages onto SQLite's free list without truncating the file, and the
  store runs at `auto_vacuum=0` — measured on a store `EventStore.open` just created, and
  it is SQLite's *default*, not a pragma this repository sets: `auto_vacuum` appears
  nowhere in `store/`, so nothing pins it and a future migration could change it without
  touching this bullet. Measured through the shipped CLI with the grant: a
  20,889,600-byte store, `events_removed: 10200` of 12000, exit 0 — and the file was
  **20,889,600 bytes afterwards**, same inode, `page_count` unchanged, `freelist_count`
  0 → 4247. The report has no byte, size or disk field, so nothing in the output says so.
  What a pass buys is a **plateau**: freed pages are reused by later appends and the file
  grows only when they run out (measured — 15,000 further events moved it not one byte
  while the free list drained to 87), so the store settles at the largest live set it has
  ever held. That is a real bound and the sentence above stands, but it bounds the *live
  set*, not the filesystem. Returning bytes is a manual `VACUUM` which this repository does
  not ship — no `vacuum` in any tracked *code* file (`docs/RETENTION.md`, `docs/RESTORE.md`
  and this charter now document the procedure, so the `grep -rni vacuum .` an earlier
  version of this bullet offered as the check returns five files and not zero; scope it to
  code), `EventStore` exposes no vacuum method and its connection is private (`_conn`;
  measured, its public surface is append/append_many/attest/close/count/count_before/
  high_water_mark/next_stamp/open/path/prune/query/verify_integrity) — and which an
  operator runs themselves against the
  database (measured: -84.9% on a pruned store in 21.9 ms, inode, mode, `attest()` digest,
  `event_id`s, `meta`, indexes and both append-only triggers all preserved). An agent
  should not write code that *assumes* a pass reclaims disk, and should not read this
  bullet as a claim that it does; `docs/RETENTION.md` carries the procedure and its costs.
- **And a pass never deletes past the detection cycle, which is a second grant.** The
  threshold is clamped to the pipeline cursor, because the two used to be mutually
  invisible: measured, 40 events with only the oldest 5 processed and `--keep-days 3
  --apply` destroyed **24 events the cycle had never looked at**, exit 0. An absent cursor
  (step 3 of `docs/RESTORE.md` deletes one by design) and a cursor ahead of the newest
  stored event both clamp to *nothing*. The honest shape of the trade is that clamping
  does **not** bound the disk — measured over a 40-day stall, clamping and refusing grow
  the store at the same rate and only deleting unprocessed evidence holds it flat — so
  nothing bounds the disk during a detection stall except destroying evidence nobody has
  analysed. That cannot be engineered away; it is *authorized*, by
  `--include-unprocessed` under its own `retain_events:apply-unprocessed` grant, which
  `retain_events:apply` deliberately does not confer.
- **And it stops short of the cursor, because the cycle reads back into it.** The clamp
  above bounds a pass to *processed* events; the detection cycle's lookback exists to
  re-read *processed* events as correlation context. Those are the same rows. Measured
  with no concurrency, no unusual flag and no short window: a three-step story straddling
  the 90-day boundary, all three steps inside one default 900s lookback, was reported by
  the cycle at **score 52 over three domains** before the documented retention pass and
  **score 30 over two** after it. The damage is not an error an operator sees — what they
  read is still an incident, only smaller and quieter, which is indistinguishable from a
  quieter attack. A pass therefore leaves `--lookback-margin` seconds of processed history
  behind the cursor, defaulting to `pipeline.DEFAULT_LOOKBACK` (imported, not restated, so
  the two cannot drift apart). An operator who raises the pipeline's `--lookback` **must**
  raise this to match: the cycle's flag is not recorded anywhere this pass can read, so
  the mismatch is undetectable by design rather than by omission. The margin is 900
  seconds and not an amnesty — a 200-day-old event is still reclaimed — and
  `--include-unprocessed` bypasses it, since that flag is where an operator says they mean
  it.

  An agent should note what this is *instead of*: the hazard was first written down as a
  locking problem ("retention and the cycle hold different locks, so a prune can run
  mid-cycle") and that framing is **refuted by measurement**. Driving a prune
  deterministically between the cycle's two queries produced the same degraded score as
  running the passes strictly in sequence, so a lock would have serialised them and
  changed nothing. The margin makes the two passes touch disjoint row ranges, which is a
  stronger guarantee than mutual exclusion precisely because it does not depend on every
  future writer remembering to take a lock. Do not add one here on the theory that
  concurrent passes are the risk.

This amendment changes **nothing** about secrets: a credential, token, key or password is
never written to source, tests, fixtures, comments, commit messages, or logs, and
credential-shaped source paths are still refused outright by `collect/`.

**Lawful-lab scope:** security tooling in this repo is for **defensive purposes and
authorized lab exercises only**. Detection content, parsers, and analysis tooling are
welcome; weaponized exploit chains aimed at unowned targets are not. When in doubt about
whether something is offensive vs. defensive, **ask the human and document the
authorization basis**.

**"Lab host" is a declaration, not a property of an address.** The prohibition above
turns on the term ("sending network requests to non-lab hosts"), and so does the §5.1
external-network gate ("requests to any non-lab host") — and until `agents/policies/egress.py`
neither said what one *was*, so the term the whole egress permission rests on was
enforced by whoever happened to be reading it. It is now defined, and the definition is
declarative because **no property of an address can answer it**: RFC1918 is not a proxy
for "lab" (a corporate LAN and a cloud VPC are both private and neither is one), a
routable address is not a disqualifier (a lab VM with a public address is still yours),
and reverse DNS is whatever the other side's operator says it is.

A lab host is therefore **one named in `agents/policies/egress.json`**, with the
authorization basis this paragraph already demanded recorded in the entry beside it.
Everything else is not a lab host. The file ships **empty**, so the default answer is
no — and it is no because nothing has been declared, not because a rule failed to
match. This is `collect/`'s control with one word changed: **declared, never
discovered.**

What the mechanism refuses, and why, since each refusal is a decision rather than
tidiness — all of it measured against `ipaddress` rather than assumed:

- **A hostname. IP literals only.** A name is resolved at connect time, so the
  committed file would name a *name* while the socket goes wherever resolution
  answers — the SSRF and rebinding class §6.1 ranks first, plus a
  time-of-check/time-of-use gap. This is the same argument as `collect/`'s
  absolute-paths-only rule: a relative path means whatever the working directory
  happens to be, and a hostname means whatever the resolver happens to say. **The
  cost is real and is the trade**: an operator whose peer moves edits a committed
  file and has the change reviewed.
- **Anything that is not a JSON string.** `ipaddress.ip_address` accepts integers and
  JSON carries them: measured, `ip_address(2130706433)` is `127.0.0.1`,
  `ip_address(0)` is `0.0.0.0`, and — `bool` being an `int` subclass —
  `ip_address(True)` is `0.0.0.1`. So `{"address": 3232235777}` would have loaded as
  `192.168.1.1`: a declared destination no reviewer can see in a diff.
- **Unspecified, multicast, limited-broadcast, link-local**, on the **parsed** value,
  and for an IPv4-mapped form on the IPv4 address it denotes, because on CPython 3.12.3
  the IPv6 object's own `is_unspecified`, `is_link_local` and `is_multicast` answer
  False for mapped forms (measured; 3.11.17 and 3.13.16 answer True). See the stage 7
  bullet above.
  Six spellings are unspecified and a literal-string rule catches one of them;
  `169.254.169.254` is the cloud instance-metadata address and the canonical SSRF
  target. Note that a *positive* shape test would not do: measured, `224.0.0.1` is
  `is_multicast` **and** `is_global`, so "allow if global" would allow multicast.
  Note also that `is_reserved` cannot stand in for a broadcast check — measured,
  `ip_address("::1").is_reserved` is **True**, so refusing everything reserved would
  refuse IPv6 loopback and make a single-box lab undeclarable.
- **IPv4-mapped and scoped IPv6 forms**, because they *alias*: measured,
  `::ffff:127.0.0.1 != 127.0.0.1` and `fe80::1%2 != fe80::1`, with unequal hashes. Every
  mapped form is refused here, so for a mapped spelling of a shape refused above this is
  the second layer on every interpreter, not the only one. A
  declared host that silently does not match itself written the other way is a
  confusing non-match, not a control.
- **A duplicate after normalization**, since `::1` and `0:0:0:0:0:0:0:1` are one entry
  written twice and the authorization basis that goes unread is the second one.
- **An entry with no authorization basis.** This paragraph's own requirement, made
  mechanical rather than aspirational.

**Loopback and routable addresses are deliberately declarable.** Loopback because a
single-box lab and this repository's own tests need it, and a control that cannot be
exercised is one an operator switches off rather than uses. Routable because the
definition is declarative — refusing `is_global` would contradict it. What makes an
entry reviewable is the authorization field, not the address class.

**Two controls, and neither alone is sufficient.** The policy bundle's `allow` list
names the *action* that may egress (the standing-grant shape `run_retention.py --apply`
established); `egress.json` names the *destination*. Comparison is on the parsed
address and the integer port, never on text. A missing, unreadable or malformed
allow-list **raises** rather than resolving to "empty, so deny" — both refuse egress,
but one of them tells the operator their file is broken instead of behaving as though
they had declared nothing.

**Containment execution — amended for the approval primitive (stage 8, phase 1).** On
2026-11-13 the owner directed that IANUA gain a containment executor: first against the
lab pfSense firewall, authorized **per action by a signed approval**, delivered as phased
pull requests. This amendment licenses **phase 1 only — the approval gate**. It licenses
no executor, no adapter, no egress and no change to `agents/response/`;
`tests/security/test_response_no_executor.py` stands unchanged and still passes.

- **What phase 1 is.** `agents/policies/execution_approval.py`: an Ed25519-signed
  approval bound to exactly one capability, one target and one plan, with a lifetime of
  at most 900 seconds, consumed once in a durable owner-only ledger, and recorded to the
  audit chain on **both** outcomes. It answers *did a named human authorize exactly this
  action, recently, and is the authorization unspent?* and executes nothing — the
  module's import surface and function names are asserted by
  `tests/security/test_execution_approval.py`, which also proves each control by
  failing against a version with that control removed.
- **It answers the four gaps `docs/RESPONSE_LAYER.md` names.** Not a standing grant (one
  capability, one target, one plan, expiring); no reporting mode (verify-or-raise, no
  flag); a payload slot (the approval's sha256 digest rides in the hashed `reason`
  field); and a **verified** identity, which `principal.py` deliberately is not — the
  approver is whoever holds the private key registered under that id.
- **Approvers are declared, never discovered.** `agents/policies/approvers.json` names
  each approver's public key beside an authorization basis, and ships **empty**, so the
  default answer is no for the same reason `egress.json`'s is. Adding an approver is a
  reviewed diff. A missing or malformed registry raises rather than meaning "nobody".
- **Private keys never enter this repository** — not source, tests, fixtures, `.env`
  files, CI secrets or logs. The human approver generates and holds theirs; this is the
  §5.1 secret-handling row, unchanged. **Ed25519 only**: HMAC is refused at issue and at
  verify, because a symmetric verifier holds the key that forges.
- **What each later phase owes, stated now so it cannot be argued later.** *Phase 2*
  (pfSense adapter, dry-run): computes and audits the exact API request and sends
  nothing, and takes a `VerifiedApproval` as a required argument rather than the fields
  separately. *Phase 3* (live): its own amendment here; one declared pfSense address in
  `egress.json` plus a committed grant naming the action — neither alone sufficient, as
  stage 7 established; the API credential through the secure credential form, never in
  chat or the repository; and the §5.1 external-network gate, approved again. Whether a
  `ResponsePlan` may feed the adapter at all is a phase 3 decision and is **not** made
  here.
- **Residuals.** The ledger keeps each consumed approval for 30 days after it expired and
  then prunes it (amended 2026-11-13: a separate lock file guards the rewrite), so a clock
  set back by more than that could revive a pruned approval; a compromised approver key
  authorizes anything in `CAPABILITIES` until it is removed from the registry; and the
  gate cannot verify that the caller then does what it described — that is phase 2's
  obligation and phase 2's security tests.

**Containment execution — amended for the pfSense adapter, dry run (stage 8, phase 2).**
Licensed by the phased plan the owner approved on 2026-11-13. `agents/tools/pfsense.py`
turns a `VerifiedApproval` into the exact pfREST v2 requests that would edit one
operator-created alias, audits them, and **sends nothing**. It still licenses no egress,
no transport and no change to `agents/response/`.

- **No transport exists, by construction.** The module imports no socket, HTTP, TLS,
  subprocess or `os` module and calls no `open`, asserted over its AST by
  `tests/security/test_pfsense_adapter.py`. There is no flag that makes it send.
- **The phase 1 residual is closed for this adapter.** The approval is the adapter's
  only input that names an action or a target, so the prepared request cannot describe
  anything but what was signed. Only the exact `VerifiedApproval` type is accepted, and
  a guard asserts no shipped module other than `execution_approval.py` constructs one.
- **The blast radius is an alias entry, never a rule.** Every action adds or removes one
  canonical IP literal (validated by `egress.parse_address`, plus loopback and
  non-canonical spellings refused) in `IANUA_BLOCK` or `IANUA_ISOLATE`, which the operator
  creates and references from rules they reviewed. No prefixes. Configured protected
  addresses cannot be added to either alias, and can always be removed.
- **Phase 3 still owes** everything the phase 1 bullet lists, plus: verifying the request
  shapes against the device's own `/api/v2/documentation`, which has not been done; the
  alias lookup precondition each prepared change carries (exactly one alias, exact name,
  type `host`, else refuse); and certificate pinning to the firewall. The operator
  procedure is `docs/PFSENSE_CONTAINMENT.md`.

**Containment execution — amended for live pfSense sends (stage 8, phase 3).** On
2026-11-13 the owner directed phase 3 and decided its two open questions. This licenses
**outbound HTTPS from `agents/tools/pfsense_live.py` alone, to one declared firewall, for
two labels** — and nothing wider. It supersedes stage 7's "no egress to a host not in the
committed allow-list" **for this path only**, for the reason in the second bullet.

- **Two separate standing grants, neither shipped.** `pfsense:probe` (alias lookups only)
  and `pfsense:send` (the alias `PATCH`) are each gated by `guarded.enforce` under
  `external_network`, which the shipped bundle answers `require_approval`. An operator
  grants each by adding its label to the `allow` list of their policy bundle, a reviewed
  edit. Granting the probe does not grant a send. A test asserts the shipped bundle
  grants neither.
- **The destination is declared locally, not committed — by owner decision, and this is
  a real departure.** Phase 1 and stage 7 both said "committed allow-list". The owner
  chose a gitignored `data/egress.local.json` plus `data/pfsense.local.json`, because the
  repository was public at the time and this section lists internal addresses as
  sensitive. **The decision holds whatever the repository's visibility, and the visibility
  has since changed twice.** It was made private on 2026-11-21 and is **public again**:
  measured on 2026-12-24, the GitHub API reports `visibility: public` and an anonymous
  request reads it. The change is bracketed by `ci.yml`'s attestation steps, which skip on
  a private repository: skipped on `main` on 2026-12-15, run on 2026-12-23. An earlier
  version of this bullet said "now that the repository is private", which the tree went on
  asserting after it stopped being true. Private was never confidential — every
  collaborator, CI token, installed integration and clone could read it — and it could be
  made public again, which publishes its whole history; that is what has now happened. So
  internal addresses stay out of it whatever its visibility, and a private spell is not a
  reason to commit them. **The
  cost:** a change of destination is not reviewed in a diff. **What bounds it:** the
  address must match in both files and pass the egress validator; the TLS pin means a
  redirected address must still present the one pinned certificate; and the committed
  grant still names the action. **The residual, stated:** whoever can write `data/` on
  the node can retarget the send — and could equally edit the code, so this is not a new
  class of attacker, only a lost review step. A test asserts both files are gitignored.
- **Pinned TLS, checked before any byte is written.** The handshake completes, the peer
  certificate's SHA-256 is compared with `hmac.compare_digest`, and a mismatch closes the
  socket having sent nothing — asserted against a real TLS stub that records every
  request. Chain validation is replaced by the pin (pfSense's default certificate is
  self-signed), not skipped. `http.client` connects directly, so an environment proxy is
  never used (asserted with a bogus `HTTPS_PROXY` set).
- **The key is environment-only and never echoed.** `IANUA_PFSENSE_API_KEY`, validated as
  a bounded printable token (so it cannot inject a header), read at send time, sent only
  to the pinned peer, absent from every exception and audit record (asserted).
- **Every send still needs a signed, unexpired, unused approval**, re-checked immediately
  before the change, and the alias precondition (exactly one alias, exact name, type
  `host`, integer `id`) before any change is written.
- **An unknown outcome is reported as unknown.** A change written whose answer was lost
  is audited `unknown` and exits `4`, telling the operator to check the alias before
  retrying, rather than being guessed as success or failure. `verify` (added 2026-11-13)
  is that check: a read-only alias read-back under the **existing** `pfsense:probe`
  grant, with no approval because it changes nothing — so this amendment still licenses
  exactly two labels. It exits `5` when the address is not where the capability would
  leave it, and refuses an alias whose address list it cannot read rather than calling
  the address absent.
- **Nothing automatic may send.** A whole-tree guard asserts no shipped module other than
  `scripts/pfsense_containment.py` imports the transport — no scheduler, pipeline, agent,
  MCP tool or dashboard — proven by planting an import. `agents/response/` is untouched,
  and no plan is executed: the operator names the capability, target and plan on the
  command line and signs the approval themselves.
- **Not verified against the owner's firewall.** This session cannot reach the owner's
  LAN. The request shapes follow pfREST's documentation; the read-only `probe` exists so
  the first contact with the real device changes nothing.

**What this still does not license:** any other destination; any label but the two
above; a plan executor or any code path from a `ResponsePlan` to the transport; any
automatic, scheduled or agent-initiated send; prefixes or more than one address per
approval; and any third-party fetch, which stage 7's refusals still govern.

**The network — amended for dashboard sign-in (2026-11-15).** The owner approved OIDC
sign-in for the Streamlit dashboard, which is egress from the dashboard process to an
identity provider and a callback on the dashboard's own port. The approval names no
destination, so it grants none: `dashboard/idp_allowlist.json` **ships empty and denies**,
and sign-in works only when the issuer host in the gitignored `.streamlit/secrets.toml` is
also in that committed file. Adding a host is a reviewed change and is the *External
network* gate (§5.1) for that provider. The dashboard's access rule lives in one place,
`dashboard/auth_gate.py`, and every Streamlit script calls it before rendering
(`tests/security/test_dashboard_auth_gate.py`); a new page with its own check, or none, fails
that test. The agent never writes `.streamlit/secrets.toml`: the client secret and the
cookie secret are the *Secret / credential handling* row, and the human performs it.

**Model inference — a gated, audited class (2026-12-06).** Until this amendment no path
to a text-generation model had a policy decision or a principal on the call, and
`guarded.enforce`'s docstring said otherwise. The owner decided four things, and they are
the whole of what is licensed:

- **The gate is inside the transport.** Every request a generator in
  `agents/tools/llm.py` makes passes through one function, `_send_gated`: destination,
  decide, record, send. A call with no policy context, a decision other than `allow`, or
  an audit record that cannot be written **sends nothing**. Unlike `guarded.enforce`
  there is no `audit=None` form. `tests/security/test_model_gate.py` asserts that no
  shipped module (`cli/` included) builds a generator without a context and that
  `llm.py` touches its transport nowhere else, each rule driven against planted source.
- **A class of its own, `model_inference`, which ships `allow`.** That makes it a kill
  switch plus an audit trail, the shape `collection` has, and not a restriction: an
  operator stops every model call with one deny-list label, `llm:generate`. An agent
  must not read "gated" as "approved per call".
- **The destination is an IP literal.** `127.0.0.1` and `::1` are a fixed set no caller
  can widen. A hostname is refused for the reason the lab-host definition above gives,
  and that includes `localhost`, which the previous allow-list accepted. A refused
  configuration is named in the report and on the dashboard, without quoting the value,
  where it used to read "not enabled".
- **A model host that is not loopback is egress, and takes both controls.** It must be
  declared in `agents/policies/egress.json` **and** the bundle's `allow` list must grant
  the label `llm:remote` under `external_network`. Both ship empty, so the default answer
  is no twice over. This is stage 7's "neither alone is sufficient" applied here; the
  first version of this amendment let the class's standing `allow` stand in for the
  grant, and the owner closed that the same day. The grant does not override the kill
  switch: a deny-listed `llm:generate` still stops the call.
- **Embedding requests pass the same gate under their own label, `llm:embed`
  (2026-12-23).** `OllamaEmbedder` is defined in `agents/tools/llm.py` and reaches its
  transport only through `_send_gated`; `rag/embeddings.py` re-exports it and defines
  nothing. Deny-listing `llm:embed` stops embeddings alone, `llm:generate` stops text
  generation alone, and re-gating the class stops both. A request carries up to eight
  texts, so one record covers one request and not one text. An embedding host that is not
  loopback takes both controls with its own grant label, `llm:embed-remote`, which the
  owner decided on 2026-12-23 to keep separate from `llm:remote`: a grant written for
  remote text generation does not also send corpus text off the node. The record never
  holds an embedding input, a vector, a digest of either, a length or a count.
- **The record holds the principal, backend, model name, destination and endpoint —
  never the prompt, the response, a digest of either, or their lengths.** The prompt is
  built from telemetry; a digest of a low-entropy prompt is a dictionary oracle.

- **The response bound is asserted in bytes read, because the error wording is
  interpreter-dependent (2026-12-31).** The transport reads at most 64 KiB past
  `MAX_RESPONSE_BYTES`, and the test for a hostile chunk size of `-1` asserted that by
  matching the word "exceeds". On Ubuntu 24.04's system Python (3.12.3-1ubuntu0.19,
  inside `requires-python`) that test failed, and the failure was the test's: measured
  through the shipped transport with 64 MiB behind the `-1`, that interpreter read
  **8,192 bytes** and raised `IncompleteRead`, while 3.11.18, 3.12.13 and 3.13.18 read
  1,052,160 to 1,056,662 bytes and were stopped by the bound. The control held on all
  four; the interpreter that failed the test read the least.

  **The cause is a security backport, not the patch number, and it runs the opposite way
  to the `ipaddress` drift above.** Ubuntu's package changelog names it: gh-150751,
  "validate http.client Content-Length and chunk-size", which matches the size line
  against RFC 9112's `1*HEXDIG` before `int()` sees it. Read from upstream's sources on
  2026-12-31, that check is on the `3.12`, `3.13`, `3.14` and `main` branches and in
  **none** of the release tags `v3.12.3`, `v3.12.13` to `v3.12.16`, `v3.13.18`,
  `v3.14.6` and `v3.14.7`; it is absent from the `3.11` branch and `v3.11.18`. So the
  distribution's 3.12.3 is ahead of CI's 3.12.16 here, `sys.version_info` cannot answer
  which behaviour is present, and CI, which installs the latest 3.12 patch, would have
  turned red on the old assertion at the first upstream release to carry the check
  without a line of this repository changing. 3.12.16 itself was not run here: its
  chunked-read code is byte-identical to 3.12.13's, which was.

  `tests/security/test_llm_transport.py` therefore counts the bytes the client reads
  from its socket and asserts the ceiling on every interpreter, accepts either refusal
  for the `-1` case, and proves the bound under chunked encoding with well-formed
  oversized bodies that no interpreter refuses early. Measured with the loop's bound
  removed: those cases fail on both kinds of interpreter. It is the `is_unspecified`
  defect in a test: a rule written as a library's error text that a different build
  words differently. Any assertion on a message that originates in the stdlib owes the
  same check.

**Residuals, stated rather than implied.** The batch embedding endpoint is not
verified against a live Ollama server. Three paths stay outside the gate: the dashboard's
Ollama status check (`dashboard/ollama_service.py`), a bare `GET` to `127.0.0.1` with no
model input, unrecorded by decision because it runs on every rerun; `ollama list` in
`dashboard/system_health.py`, a subprocess whose client reads `OLLAMA_HOST` itself; and
in-process `sentence-transformers` models, which call no server. The gate
has no report-only mode. A record is written before the request, so it shows a call was
decided, not that the server answered. The principal is what the caller claimed
(`agents/policies/principal.py`), not a verified identity. An injected `transport` is the
test seam and is trusted to go where the gate tells it. Granting `llm:remote` or
`llm:embed-remote` and declaring a host sends prompts built from telemetry, or corpus
text and queries, off the node, so both edits are the
owner's decision under the §5.1 external-network gate and never an agent's; and because
an allow-list entry matches on the label alone (`docs/POLICY_AND_AUDIT.md`), the grant is
for that string in any class. The dashboard records the signed-in identity as the
caller, which is only as strong as the sign-in behind it: the owner has directed a
passkey or hardware-key factor for the dashboard, which is a separate change to
`dashboard/auth_gate.py` and the identity provider's configuration and is **not** made
here. The dashboard labels its screen records `direct`, since the log there is the
signed-in user's own input; every other path stays `indirect`.
`cli/` supplies the context and, since 2026-12-23, is inside every gate the other
packages are: mypy, bandit, the coverage floor and `packages.find`. Its input boundary is
`cli/_input.py`, held by `tests/security/test_cli_input_boundary.py`.

### 5.1 Approval Gates (human-in-the-loop)

An agent must **pause and obtain explicit human approval** before any action that is
irreversible, externally visible, or security-sensitive:

| Action class | Examples | Gate |
|---|---|---|
| **Destructive** | `rm -rf`, dropping tables, history rewrite, `git push --force` | Human approval, dry-run first |
| **External network** | requests to any non-lab host, publishing packages, webhooks | Human approval + URL shown in full |
| **Deployment / infra mutation** | applying IaC, restarting prod services, cloud changes | Human approval, plan/diff shown |
| **Dependency addition** | new third-party package | Justification in PR; human review |
| **Secret / credential handling** | reading/rotating keys, touching `.env` | Human performs; agent never stores |
| **Boundary-crossing** | anything touching §5 prohibitions | Stop; do not proceed |

When a gate is hit, the agent presents: *what* it intends to do, *why*, the *blast radius*,
and a *rollback plan* — then waits.

**A third-party GitHub Action is a dependency, and its acceptance is now recorded rather
than remembered.** A vendor action runs over this repository with a token on every pull
request, so taking one on is the **Dependency addition** row above. #305 made that
decision for `danoszz/penthera` by reading the action's own definition at a pinned SHA and
enumerating what it checked — and then nothing held the result. Measured on #314:
Dependabot moved the pin two majors, 1.9.0 to 2.2.0, and the only thing that objected was
the vendor's own `penthera-version` input. That input is a courtesy; a vendor who drops it
in a later release silently removes this repository's control, which means the control was
never ours.

`security/third-party-actions.json` therefore names every pinned action whose owner is not
GitHub's own platform, with the version a human reviewed, what they verified, **what they
did not**, and what bounds the blast radius.
`tests/security/test_third_party_actions.py` fails a pull request that pins a vendor action
with no record, or whose pinned **major** has moved past the reviewed one. Patch and minor
bumps pass deliberately: `.github/dependabot.yml` bumps actions daily, and a rule that
fired on every patch would be switched off rather than obeyed — the failure mode this
charter names elsewhere in the same terms. A major is where an action's internals change,
which is also why #316 made majors arrive as their own pull request.

**A 40-hex pin does not always fix the code that runs, so each record declares what
executes.** The pin was treated as the whole control, and it is one for a composite action
(the steps are in the file) and for a node action (the `dist/` bundle is in the vendor's
tree at that commit). It is **not** one for a **Docker** action: the pin fixes `action.yml`,
and `action.yml` names an image. Measured at the four pinned SHAs on 2026-11-05,
`ossf/scorecard-action` declares `image: "docker://ghcr.io/ossf/scorecard-action:v2.5.0"` —
a **mutable tag** — so whoever can push that tag in `ghcr.io/ossf` chooses the container
this repository executes, and nothing already here could see it: the `uses:` SHA does not
change, so Dependabot never fires, and the permissions gate sees a correctly pinned action
because it is one. Each record therefore carries an `execution` block and the gate
**derives** whether the pin suffices from the entrypoint rather than trusting the
declaration.

**Where prevention is not available, detection is required.** Referencing the image by
digest would close the gap outright and is upstream's to do; a fork of the action pinning it
ourselves was weighed and refused, because it costs a repository to maintain and — the
deciding reason — ends Dependabot coverage for that action, trading a tag-move risk for a
staleness risk. So the tag is **watched** instead: `execution.image_digest` commits the
digest the tag resolved to when measured, and `scripts/check_action_image_digest.py`
re-resolves it. Three properties of that mechanism are deliberate. It runs as **its own
job** which the protected job declares `needs:` on, because a Docker action's image is
pulled during job *preparation* (measured in `actions/runner`,
`ActionManager.PrepareRepositoryActionAsync`), so a check running as an earlier step in the
same job would report on an image already pulled. A **moved tag exits 1 and an
undetermined answer exits 2**, kept distinct because a gate that conflated an outage with an
attack would teach an operator to ignore the one that matters — and both stop the dependent
job, since a check that cannot answer must not report success. And the registries it will
contact are an **allow-list in the script**, not a value read from the record: `collect/`'s
control with one word changed, declared and never discovered. **The record keeps
`pinned_by_sha: false` and keeps its `pin_gap`**: detection is the weaker property and is
recorded as the weaker property.

Two properties of the mechanism are load-bearing. The **first-party owner list lives in the
test module, not in the JSON**: if the declaration file could name exempt owners, the bypass
for any vendor would be to add its owner there, and the gate would approve its own
exemption (`actions/`, `github/` and `dependabot/` are the platform; everything else is a
vendor, `astral-sh` included). And a record may read **`accepted_unreviewed`**, meaning
pinned and bounded but unread — recording such an entry as reviewed would assert what was
never measured, so the gate requires it to claim nothing verified. The gain is that the
debt is enumerable, not that it is gone.

**All four entries read `reviewed`** as of 2026-11-05. Three were promoted that day, each
read at its pinned SHA. There are three entries now: `danoszz/penthera`'s record was
removed with its workflow on 2026-11-24, by owner decision. The debt that status tracked is therefore discharged, and this
paragraph is updated rather than left asserting three unread entries — a charter that
describes a state the tree has left is the drift §8's branch-protection table was written
to stop.

**What a review establishes, stated because "reviewed" is the stronger-sounding word.** It
is provenance and blast radius, not safety. Every one of the remaining three names what was
*not* read, and for all three that includes the bundle or image the action actually executes: a Docker
action's image is its code and cannot be read from here, and a node action's `dist/` bundle
is minified vendor output. Three findings came out of those reviews and are recorded rather
than fixed, because each is an owner decision and not a defect: `gitleaks-action` is
**proprietary** (a Gitleaks LLC EULA, where `gitleaks` the scanner is MIT) and needs a
licence key for an *organization* account, so moving this repository under one breaks the
required secret-scanning check until a key is obtained.

**The second finding is closed, and it could only be closed by moving a job boundary.**
#324 recorded that `scorecard-action`'s container receives a token carrying
`security-events: write` for an upload it never performs. The cause is that **a workflow
token is job-scoped, not step-scoped**: while the SARIF upload shared a job with the
analysis, that job's write was handed to the container through two inputs that default to
`${{ github.token }}` (`repo_token` and `internal_default_token`, read at the pinned SHA) —
and because it is a Docker action whose image our SHA does not fix, that write reached code
this repository cannot read. Least privilege was therefore **not expressible inside one
job**, which is why the fix is structural rather than a permissions edit: the write now
lives in a `code-scanning` job that runs only GitHub's own actions, and the SARIF crosses
as a run artifact. `tests/security/test_scorecard_boundary.py` asserts the split in **both**
directions — no write in a job running a vendor action, and no vendor action in a job
holding a write — because the second is the easier mistake, since adding a step to an
existing job looks smaller than adding a job. **What this buys is narrow and is stated
narrowly:** the write-capable token is now only ever handed to first-party code. It does
not make the SARIF trustworthy; that file is still produced by the unreviewed image and
uploaded verbatim.

**The third finding is closed, and the way it was wrong is worth more than the fix.** #324
recorded that `setup-uv` was passed no inputs and so pinned no `checksum`, and left whether
anything verified the download as unread. Measured since: the action **does** validate by
default — but only against its own bundled table or the manifest's hash
(`src/download/checksum/checksum.ts`), and with neither it "returns without validating".
The bundled table holds 5630 entries topping out at uv **0.13.6**, while an unpinned
`version` resolved **0.13.7**. So the gap was never "no verification": it was that
**`latest` plus a bundle that necessarily lags new uv releases lands outside the bundled set
every time**, leaving an expected hash served by `releases.astral.sh` — the same host that
serves the artifact — or nothing at all. Both halves are closed by pinning an exact version
**and** supplying our own checksum from `github.com`, so CI compares across origins on every
run; neither input is sufficient alone, since a hash cannot describe a floating version.
`tests/security/test_uv_toolchain_pin.py` fails if either is dropped. The lesson for the next
reviewer is that "we pass no checksum" was a true observation attached to a wrong conclusion,
and only reading the vendor's validation *order* distinguished the two.

**One consequence for whoever edits the gate.** Promoting the last unreviewed entry made
the `accepted_unreviewed` rules vacuous on the shipped record — a conditional guard with
nothing to iterate is proven by absence, which is not proof. The rule is now a callable
function driven against planted records, so it still has teeth while no shipped entry
carries that status. Any future conditional rule here owes the same.

---

## 6. Agent Roles & Workflow

Work in this repository is organized around four cooperating roles. A single agent may play
several roles in sequence, but it must **announce which role it is in** and honor that
role's responsibilities.

| Role | Mandate | Must produce |
|---|---|---|
| **Planner** | Decompose the request; map it to modules; identify trust boundaries crossed; surface risks, assumptions, dependencies. | A short plan + task list before code. |
| **Builder** | Implement the smallest correct change; follow conventions (§4); keep controls visible (§5). | Working, typed, documented code. |
| **Reviewer** | Apply the review priorities (§6.1); run required checks (§7); reject anything that fails. | Pass/fail with specific findings. |
| **Security** | Independent pass focused only on the security boundaries (§5) and `tests/security`. | Sign-off or blocking findings. |

### 6.1 Review Priorities (in order)

When reviewing any change — your own or another agent's — evaluate in this order and stop to
fix before moving on:

1. **Security defects** — broken authz, injection, secret leakage, unsafe deserialization,
   SSRF, path traversal, weakened controls.
2. **Logic errors** — incorrect behavior, wrong results, race conditions.
3. **Unhandled edge cases** — empty/oversized/malformed inputs, partial failures, timeouts.
4. **Unsafe tool execution** — shell/exec with unsanitized input, unsandboxed agent tools,
   missing allow-lists.
5. **Poor input validation** — untyped boundaries, missing schema validation, trust of
   external/LLM-supplied data.
6. **Broken tests** — failing, flaky, skipped, or missing coverage for new logic.
7. **Incomplete documentation** — undocumented public surface, stale README/DESIGN.
8. **Violations of `DESIGN.md`** — architectural drift, boundary erosion, naming breakage.

### 6.2 Task Lifecycle & Definition of Done

`pending → in_progress → in_review → done` (or `blocked`).

A task is **done** only when **all** of the following hold:

- [ ] Change is scoped to the request; no unrelated edits.
- [ ] Existing security controls preserved or improved (none weakened).
- [ ] New/changed logic has tests, including a `tests/security` case where a boundary is
      involved.
- [ ] **All required checks (§7) pass locally.**
- [ ] Public surface is documented; `DESIGN.md` updated if architecture changed.
- [ ] No secrets, credentials, or client data added anywhere — and no personal identifier
      hard-coded into source, tests, or fixtures. Telemetry under `data/` describes people
      by its nature; the control there is what `ingest/` retains (§5, stage 6 amendment),
      not a claim that the data is anonymous.
- [ ] Summary states what changed, why, residual risks, and rollback.
- [ ] Any approval gate (§5.1) that was hit has a recorded human approval.

If a task cannot reach this bar, it stays `in_progress` or moves to `blocked` with a clear
note — **never** marked done.

### 6.3 Escalation

Escalate to the human (do not improvise) when: a security boundary is implicated; the plan
requires an approval gate; `DESIGN.md` is missing or contradicts the request; required
checks reveal a defect you cannot safely fix within scope; or the request itself appears to
ask for prohibited behavior.

### 6.4 Concurrent Sessions

Several sessions can work this repository at once, and nothing in Git or GitHub stops two of
them editing the same file. These rules keep them apart, as far as advisory rules can:

- **One item, one owner.** A defect, residual or task has exactly one session working it. An
  agent that queues work for another session (a task card, a spawned session) does not then
  do that work itself. If asked to, it first withdraws the queued item, or confirms it was
  never started.
- **Briefs name their files.** When work is split across sessions, each brief names the files
  it may change, and no two open briefs share a file. A file set (`store/`, say) is a
  *lane*: one open job per lane at a time. The append-only logs belong to no lane.
- **A coordinator, when there is one, is the only dispatcher.** It starts each session with a
  scoped brief and a lane tag, checks running sessions and open pull requests before every
  dispatch, starts a lane's next job only after the previous pull request merges, and is the
  only session that queues new work. Sessions started outside it are still bound by §2 step
  8, which is the control that holds whoever started a session.
- **None of this is a lock.** Every check is advisory, and a session that skips §2 step 8 can
  still collide. When two finished fixes meet, the human picks. The agent's job is to
  surface the overlap before the second fix is built, not to win it.

---

## 7. Required Checks (quality gates)

Every change must pass the full gate **locally before review**, and again in CI. These are
the minimum bar — green is required, not optional.

```bash
# 1. Everything compiles
python -m compileall .

# 2. Full test suite (unit, integration, security) — CI adds an 85% coverage gate
python -m pytest

# 3. Lint & style (formatting is CI-enforced too: ruff format --check .)
ruff check .

# 4. Static type checking (full CI scope)
#    The interpreter flag is NOT decoration: mypy resolves imports against its
#    own interpreter, so a standalone install does not share one with the
#    project. Measured without it on a fresh container: 134 errors in 132
#    files, 132 of them a missing `pytest` stub. CI carries it too.
mypy --python-executable "$(command -v python)" agents attack intel ingest store correlation pipeline collect scripts tests dashboard mcp rag compliance sli cli

# 5. Security static analysis (SAST) — same config and scope as CI
bandit -c pyproject.toml -r agents attack intel ingest store correlation pipeline collect scripts mcp sli dashboard cli

# 6. Drift gates — derived artifacts must match their sources
python scripts/check_locks.py           # exported pip locks ↔ uv.lock
python scripts/build_status_page.py --check   # status page ↔ status.data.json
python scripts/build_trust_page.py --check    # trust page ↔ trust.data.json
python scripts/build_readme.py --check        # README generated sections ↔ their sources
python scripts/rename_to_ianua.py --check     # no legacy pre-IANUA identifiers
python scripts/build_attack_navigator.py --check  # Navigator layer ↔ Sigma corpus + attack/ pin
python scripts/update_attack.py --check       # ATT&CK shards ↔ signed pin; revocation invariants
python scripts/check_mapping_rules.py --check # mapping ruleset ↔ digest; techniques resolve in the pin
python scripts/check_intel_store.py --check   # intel library ↔ digest; licenses, TLP, anchors validate
python scripts/build_behavior_index.py --check # behavioral index ↔ corpus; anchors resolve active
python scripts/check_append_only_logs.py      # DESIGN.md §11 + Changelog lose no entry vs the merge base
python scripts/check_action_image_digest.py --offline  # every tag-referenced Docker action commits its digest
```

### 7.1 Extended gate (run when the change warrants it)

```bash
# Auto-formatting (must produce no diff in CI)
ruff format --check .

# Coverage threshold — new logic must not lower it
python -m pytest --cov=agents --cov=scripts --cov-report=term-missing --cov-fail-under=85

# Dependency vulnerability scan (SCA) — the committed lock, as CI's Security
# job and the daily scan run it. NOT bare `pip-audit`, which audits whatever is
# installed in the current environment and knows nothing of
# `security/pip-audit-ignores.json`: an advisory the owner accepted there (one
# package version, 30 days at most, a guard string) would be reported locally
# and pass in CI. The script adds one `--ignore-vuln` per unexpired entry and
# exits 2, without auditing, if an entry is expired, stale or malformed.
python scripts/pip_audit_gate.py

# Secret scanning — fail the build on any detected credential.
#
# `detect-secrets-hook`, NOT `detect-secrets scan`. Measured: `scan --baseline`
# rescans and *rewrites* the tracked baseline in place — bumping
# `generated_at`, shifting line numbers, and silently absorbing any NEW finding
# as an accepted entry — and it exits 0 either way. So the command this block
# used to give could not fail the build on a detected credential, which is the
# one thing the line above claims it does, and it dirtied a tracked file as a
# side effect. `detect-secrets-hook` exits 1 on a secret not in the baseline
# and 0 when clean. It is also what `.pre-commit-config.yaml` already runs,
# so the charter was the only place disagreeing with the repo.
#
# It does NOT always leave the baseline alone, and an earlier version of this
# block claimed it did ("untouched in both cases, measured, both directions").
# Measured since, in a third case that version did not test: when an accepted
# finding's LINE NUMBER has shifted — any edit above it in the same file — the
# hook rewrites the baseline to refresh it, prints "The baseline file was
# updated. Probably to keep line numbers of secrets up-to-date. Please `git
# add .secrets.baseline`", and exits **3** — when invoked directly. Through the
# `xargs` form below it surfaces as **123**, exactly as a finding does: xargs
# reports any child exit in 1..125 as 123, so the documented command cannot
# tell a refresh from a finding by exit code at all, and an earlier version of
# this block implied it could. Read the message, or run the hook without xargs
# (`scripts/secret_gate.py` does, and sees the real codes). Measured on this
# tree: 123 printed above the "baseline file was updated" text and a script
# that checked for 3 misread it as a finding. That is not a finding and not the
# `scan --baseline` hazard above: no entry appears, no surviving entry changes
# beyond its line number, and the version, the plugin set and every other key
# are identical (verify that, stage it, then **run the gate again and require
# exit 0**: the checks prove the rewrite was a refresh, and only the re-scan
# proves the gate passes — measured, a finding present in the same scan
# suppresses the refresh entirely, so the sequence is finished when a run exits
# 0 against the staged baseline and not before). An earlier version of this
# block said the FILTER set was unchanged too, and that is false — measured on
# detect-secrets 1.5.0, the first such rewrite ADDS
# `detect_secrets.filters.common.is_baseline_file` pinned to
# `.secrets.baseline` and bumps `generated_at`. An agent told to verify an
# unchanged filter set would refuse to stage a legitimate rewrite. And it said
# the ENTRY COUNT was unchanged and that the hook "only ever moves a line
# number of one already reviewed" — false too, measured the same way: delete an
# accepted literal from its file and the hook exits 3, prints the same "keep
# line numbers" message, and RETIRES the entry, so `results` shrinks. That is
# the second thing a refresh may do, and the only other one. It cannot hide a
# relocation: a literal moved to another tracked file is a new finding there,
# exit 1, and the refresh is suppressed. The difference that matters is that
# `scan` can absorb a NEW finding silently, while the hook's own rewrite can
# only move or retire one already reviewed.
#
# NUL-delimited, and that is not style. An unquoted `$(git ls-files)` here —
# which is what this block gave until measured — word-splits the 58 tracked
# paths that contain spaces under `sample-logs/github log debugging/`. One of
# them is `5_Run python -m build.txt`, so argparse receives a bare `-m` and
# the command dies with `error: unrecognized arguments: -m build.txt ...` at
# **exit 2, having scanned nothing**. A gate that cannot run cannot "fail the
# build on any detected credential", which is the one thing the line above
# claims it does, so the previous form was a second way of saying the same
# defect this block already records.
#
# The trailing `--` is the same defect's third route, and it is the worst of
# the three because it exits **0**. `xargs` appends the paths as plain
# arguments, so one tracked file whose name begins with a dash is read as a
# flag: measured in a throwaway repo holding one AWS-access-key-shaped
# literal and a file named `--help`, the form without a terminator printed
# usage and exited 0 with that key unscanned — a secret-scanning gate
# reporting green over a committed credential. With `--` the same repo names
# `AWS Access Key` at `planted.py:1` and exits **123** — not 1, which an
# earlier version of this block claimed: the hook exits 1 and `xargs` reports
# any child exit in 1..125 as its own 123. Check for non-zero, not for 1. (The literal itself is
# deliberately not reproduced here: this gate flags it, correctly, and §5
# forbids a key in a comment as much as in source.) A dash-led name is legal
# and `git add -- --help` commits it, so this is reachable from any pull
# request. Found by review, not by us.
git ls-files -z | xargs -0 detect-secrets-hook --baseline .secrets.baseline --
#
# If this prints "Your baseline file (.secrets.baseline) is unstaged", that is
# not a finding — the hook refuses to run against a baseline with uncommitted
# edits, so `git add .secrets.baseline` first. It is the state you are in
# immediately after accepting a finding below. It exits **1**, not 3 as an
# earlier version of this block said, which is the SAME code as a real
# finding: tell the two apart by the message, never by the exit code. The
# refusal fires only when the baseline is tracked and has UNSTAGED edits — an
# untracked baseline, a tracked clean one, or one whose edits are already
# staged does not trigger it (measured: the hook's check is `git diff
# --name-only`, which lists unstaged changes only).
#
# Or run the whole sequence, including the result the procedure above used to
# stop short of: `python scripts/secret_gate.py`. It invokes the hook WITHOUT
# xargs (so it sees the real exit codes — through xargs a finding's 1 and a
# refresh's 3 both arrive as 123). Before the hook runs it refuses every state
# the hook would misreport or silently accept: a root that is not a directory
# or not the repository top level (a sub-directory root scans a fraction of the
# tree); a baseline that is missing, a symlink, a hard link, untracked,
# unparseable, or carrying UNSTAGED edits — the hook reports an unparseable or
# an unstaged baseline at exit 1, a finding's code, runs over a symlinked or
# untracked one as if it were reviewed, and rewrites a hard-linked one through
# the shared inode; and ANY tracked file with unstaged changes, because the
# hook scans the work tree while a commit records the index — measured on
# #242, a key-shaped literal staged and then removed by an unstaged edit scanned
# clean at exit 0 while `git show :file` still held it (found by review). A
# STAGED edit is what the ACCEPT procedure below leaves behind and is gated,
# not refused. On exit 3 it verifies that the rewrite is a
# refresh — line numbers may move, an entry may be retired, `generated_at` may
# change, the filter set may gain only `is_baseline_file`; no entry may appear,
# no surviving entry may change, and the version, the plugin set and every
# other key must be identical — stages that one file, and then RE-RUNS the hook
# and requires exit 0. On every other path the pre-run bytes and the pre-run
# index entry are put back, so a failed run leaves the tree as it found it.
# Verifying the rewrite proves it was a refresh; only the re-scan proves the
# gate passes. `tests/security/test_secret_gate.py` pins every exit code and
# every refusal in throwaway repositories with the real hook, drives the outcomes the real hook
# cannot produce on demand (a code it does not have, a rewrite that is not a
# refresh, a re-scan that fails after staging) with a stand-in named as such,
# and in its last case requires this repository's own committed baseline to
# pass the hook at exit 0 — so a stale baseline (an edit above an accepted
# literal, or the removal of one, committed without running the gate) turns
# the suite red locally, before CI's own copy of this gate does.
#
# `gitleaks detect --no-banner` is NOT an equivalent — an earlier version of
# this block offered it as "or:", and the two demonstrably disagree. CI runs
# gitleaks; §7.1 runs detect-secrets. Measured on one tree: gitleaks green
# while detect-secrets was red on two findings that had been unbaselined since
# `2496c2e` (#217) — three merges with a §7.1 gate red and a green pipeline,
# because nothing in CI ran this one. Both now run in CI (`ci.yml` stage 2) and
# both are required; treat them as two gates that catch different things.
#
# To ACCEPT a new finding, updating the baseline is a deliberate, reviewable
# act: `detect-secrets scan --baseline .secrets.baseline`, then read the diff
# and commit it. Read **all** of that diff — the same `scan --baseline`
# rewrite-in-place described above will absorb anything else that has drifted
# in the same opaque write, so the review is the control, not the command.

# Optional: type-strictness on new modules
mypy --python-executable "$(command -v python)" --strict <changed_module>
```

> If a tool above is not yet wired into the repo, the **first** task is to add it to
> `pyproject.toml` / `.pre-commit-config.yaml` rather than skipping the check.

---

## 8. CI/CD & Branch Policy

Local checks (§7) are mirrored exactly in CI so that "passes on my machine" equals "passes
in the pipeline."

**Pipeline stages (fail-fast, ordered):**

1. **Setup** — pinned toolchain, cached deps, reproducible install.
2. **Static analysis** — `ruff check`, `ruff format --check`, `mypy` over the same
   sixteen packages §7 names (`agents attack intel ingest store correlation pipeline
   collect scripts tests dashboard mcp rag compliance sli cli`). §8 claims §7 is mirrored
   exactly, so this list is part of that claim: it had drifted to six of the fourteen,
   and `tests/unit/test_gate_scope_parity.py` now pins this prose as well as the §7
   block. Keep the two in step — the parity test is what caught `sli` missing here.
3. **Security** — `bandit` (SAST), `pip-audit` (SCA), **both** secret scanners
   (`detect-secrets` against the reviewed baseline, and `gitleaks`), CodeQL.
   The two are not interchangeable and both are required: measured on one tree,
   `gitleaks` was green while `detect-secrets` was red on two findings — which
   is how a red §7.1 gate sat behind a green pipeline for three merges while
   CI ran only `gitleaks`.
   Any finding above the agreed severity threshold **blocks merge**.
4. **Tests** — `pytest` on 3.11 and 3.12 with coverage gate (`--cov-fail-under=85`);
   `tests/security` must be green; sandbox enforcement runs in a Linux container.
5. **Drift gates** — derived artifacts are regenerated and diffed read-only, never
   auto-committed: SBOM + exported pip locks ↔ `uv.lock`; status page ↔ its source
   data; the IANUA-rename guard checks the ref under test.
6. **Build / package** — only on a fully green pipeline.
7. **Deploy (GitHub Pages)** — **human approval gate on the `github-pages`
   environment, kept by design**; deploys are never automatic, and the gate is
   never to be weakened or bypassed.
8. **Release** — after a `release: prepare` PR (built by `scripts/prepare_release.py`)
   merges and CI is green, `release-on-merge.yml` tags the CI-verified commit and
   dispatches `release.yml` — **only after human approval on the `release`
   environment**; tags are never moved. Runbook: `docs/RELEASING.md`.

**Branch protection — required, and measured as partly unset.** This list read
"recommended" until 2026-11-05, which is why nothing ever reconciled it with the
repository's actual settings: a recommendation cannot drift, so no one checked. It is a
requirement, and the gap between it and reality is recorded here rather than left for the
next reader to discover.

**Measured on 2026-11-05**, from the OpenSSF Scorecard `Branch-Protection` check (score
**3**, severity High) plus direct reads of the GitHub API. `main` *is* protected, so this
is an incomplete configuration and not an absent one:

| Setting | State | Consequence while unset |
|---|---|---|
| Do not allow bypassing the above settings | **off** | An administrator — the owner — can push straight to `main`, which makes every other row on this list advisory. This is the one to fix first. |
| Require review from Code Owners | **off** | `.github/CODEOWNERS` exists and covers `/agents/`, `/mcp/`, `/infra/`, `/.github/`, `AGENTS.md`, `DESIGN.md` and `SECURITY.md`, but it only *requests* a reviewer. Its own header comment says exactly this. So the §8 row below requiring a human review on those paths is currently unenforced. |
| Require branches to be up to date before merging | **off** | Measured the same day: #315 and #318 each went stale and conflicted after other pull requests merged, and #310 merged while behind `main`. |
| Require a pull request before merging | **unknown** | Scorecard cannot read it with the default `GITHUB_TOKEN` and says so in its own warning. Every one of the last fourteen commits on `main` carries a `(#N)` suffix, so pull requests are the practice; whether they are *enforced* is not readable from here. |

Two of Scorecard's four warnings are its own blind spots rather than defects, and an agent
should not "fix" either by editing this tree: "could not determine whether codeowners
review is allowed" is a data-access limit — the file is present — and the pull-request
warning is the one Scorecard itself qualifies with "or we don't have data to detect it".

**Configure it as a repository ruleset, not classic branch protection.** Scorecard notes
that rulesets are always publicly readable, so using one also closes the fourth warning's
blind spot instead of leaving it permanently unknowable. Settings → Rules → Rulesets → new
branch ruleset targeting `main`, with: require a pull request before merging, **with
required approvals set to `0`** while there is one maintainer (see below); require status
checks to pass, selecting all of stages 2–4 above; require branches to be up to date; block
force pushes; restrict deletions; require linear history; and **do not allow bypassing**,
with no bypass actors.

**Three of those rows cannot be satisfied by a single maintainer, and an earlier version of
this paragraph mandated two of them.** It said "one approval; require review from Code
Owners", and that configuration deadlocks the repository on its first pull request.
**GitHub never permits an author to approve their own pull request** — it is not a
permission, a role, or a reviewer list anyone can be added to, so an owner with full admin
cannot satisfy it. Measured on #319, which is the change that wrote this table: with the
ruleset configured as the sentence above instructed, the owner's own review on it came back
`state: COMMENTED` (the Approve control is disabled, reading "Can not approve your own pull
request") and the pull request sat at `mergeable_state: blocked` with no action available on
it. Two further rows fail the same way and are named because they are the plausible next
additions: **require review from Code Owners**, since `.github/CODEOWNERS` names
`@IRsoctierDT` for `*` and therefore for every file; and **require approval of the most
recent reviewable push**, which by construction needs an approver who is not the pusher.

This is the failure mode this charter names elsewhere in the same terms — a rule that
cannot be met is not obeyed, it is switched off — arriving as a rule that could not be met
*at all*. And the correction is **not** a bypass actor, a second account belonging to the
owner, or an app configured to approve: each of those raises the Scorecard tier while
removing the control it scores, and the first one reintroduces precisely the
`do not allow bypassing` warning this table calls the one to fix first. Approvals at `0` is
what makes keeping that row switched on affordable, so the trade is deliberate: the
enforceable rows are enforced, against everyone including the owner, and the unenforceable
ones are recorded as unenforceable instead of asserted.

**The ceiling is real and is stated rather than engineered around.** Scorecard's
`Branch-Protection` check is tiered and its upper tiers require at least one approving
review, so a one-maintainer repository cannot reach the top band however it is configured,
and the score will settle in the middle. **The condition under which these rows become
satisfiable is a second human with write access** (Settings → Collaborators) — not a
setting, and not something an agent can arrange. On the day that happens, required
approvals and Code Owners review should both be switched on, and this paragraph revisited.

**The up-to-date requirement has a real cost, and a merge queue is the better form of it.**
`.github/dependabot.yml` opens action bumps daily and the pipeline runs about eight minutes,
so the raw checkbox means every merge to `main` invalidates every open pull request, each
then needing a base merge and a full re-run — precisely the serial churn that was done by
hand on #315 and #318. GitHub's merge queue gives the same guarantee without it, and
composes with the auto-merge `dependabot-automerge.yml` already enables.

**No agent can set any of this, and none should try.** These are repository settings rather
than files in this tree, so they fall under §5.1's deployment/infra-mutation gate and under
`docs/PATH_RECONCILIATION_AUDIT.md`'s "Stage 0 — not autonomously fixable" bucket. An agent
that finds this list unsatisfied reports it and stops. **Residual:** nothing in CI verifies
these settings, so this table is a measurement with a date on it and not a gate. Closing
that would take a scheduled workflow reading the ruleset through the API with a PAT carrying
`admin:read` — a §5.1 secret-handling decision for the owner, not an agent.

- No direct commits to `main`; changes land via reviewed pull request.
- Required status checks: all of stages 2–4 above.
- At least one human review on any change touching `agents/`, `mcp/`, `infra/`, or §5
  boundaries. **Unenforced until Code Owners review is required** (see the table above).
- Signed commits where supported; linear history; no force-push to protected branches.
- **No stacking.** Start every branch from current `main`, never from a branch whose pull
  request is still open. `main` squash-merges, so a stacked branch conflicts the moment its
  base lands (measured on #277 and #278). If new work depends on an open pull request, wait
  for it to merge.
- **Owner attribution (required):** every commit an agent makes is **authored as the
  owner** (`git config user.name/user.email` = `IDRozenblad <44316408+IRsoctierDT@users.noreply.github.com>`, GitHub's private noreply
  address, never a personal email), so the owner appears as the commit author on GitHub.
  The agent is credited only through its own `Co-Authored-By:` trailer.
- Secrets live only in the CI secret store — never in the repo, never echoed in logs.

**Pre-commit** (`.pre-commit-config.yaml`) runs the fast subset (ruff, mypy on changed
files, secret scan) so problems are caught before they reach CI.

---

## 9. Documentation Standards

Deliverables (runbooks, design notes, client/portfolio docs) follow a consistent,
review-ready structure:

**Executive Summary · Objectives · Architecture/Process · Implementation Steps · Risks ·
Cost Considerations · Future Enhancements**

For tool or component documentation, also state: **Purpose · Risk level · Skill level
required · Deployment complexity.** Use professional formatting suitable for client
delivery, distinguish **facts from assumptions**, and **cite authoritative sources** for any
legal, regulatory, compliance, or grant claim — never invent statutes, deadlines, or
requirements, and flag when professional legal/financial review is advisable.

---

## 10. Quick Reference Card

```
BEFORE YOU START:  open PRs + running sessions on your files → any overlap: stop and ask
BEFORE YOU EDIT:   inspect tree → read DESIGN.md → read AGENTS.md → read local context
WHILE YOU EDIT:    least privilege · secure defaults · controls stay visible · types + docs
NEVER:             hard-code secrets · weaken controls · attack 3rd parties · exfiltrate data
ASK FIRST (gate):  destructive · external network · deploy · new dependency · secrets
BEFORE DONE:       compileall · pytest · ruff · mypy · bandit  (all green)
WHEN UNSURE:       stop and ask the human — fail closed, never guess
```

---

*This charter is intentionally strict. Its purpose is to make the safe path the default
path, so that every contribution — human or agent — leaves IANUA more secure, more maintainable, and more credible than it was before.*
