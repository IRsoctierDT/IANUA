# Changelog

All notable changes to this project. Versions correspond to git tags.

## Unreleased

### Added
- **Both `cli/` entry points now exit `2` on a refusal, and refuse a symlinked log file.**
  A refused argument, log, caller, policy bundle or audit chain used to exit `1` with the
  message as the exit value; it now writes one `error:` line to standard error and exits
  `2`, the status `argparse` and the `scripts/` CLIs already use, so a scheduler can tell a
  refused input from a failure during the run. `--file` naming a symbolic link is refused by
  `O_NOFOLLOW` on the open itself, where the link used to be followed; a symlinked parent
  directory is still read. **This reverses the choice recorded on 2026-12-23**, and an
  operator who passed a link must now name its target.
- **`AGENTS.md` §7.1 gives the dependency audit as CI runs it**,
  `python scripts/pip_audit_gate.py`, in place of bare `pip-audit`, which audits the
  installed environment and does not read `security/pip-audit-ignores.json`.
  `DESIGN.md` §4 gains the `cli/` row it never had.
- **`AGENTS.md` no longer says the repository is private.** Measured on 2026-12-24, the
  GitHub API reports it public and an anonymous request reads it; `ci.yml`'s attestation
  steps, which skip on a private repository, were skipped on `main` on 2026-12-15 and ran on
  2026-12-23, so it changed between those dates. §5 (stage 8, phase 3) now records both
  changes of visibility; its conclusion is unchanged, since internal addresses stay out of
  the repository either way.
- **Nine more files no longer describe the repository as private** (owner request):
  `SECURITY.md`, `docs/IP_AND_LICENSING.md`, `docs/PROJECT_STATUS.md`,
  `docs/HARDENING_ROADMAP.md`, `docs/RELEASING.md`, `docs/TELEMETRY_EVIDENCE.md`,
  `security/sbom/README.md`, `scorecard.yml` and `agents/tools/pfsense_live.py`. Each now
  gives both changes of visibility with the measured dates. Wording only: no trigger, guard,
  permission or code path changed. Two things follow from the facts and are recorded, not
  acted on. Artifact attestation is running on `main` again (both steps ran on 2026-12-23);
  no release has been cut since, so a release with bundles is expected and not yet observed.
  Scorecard stays manual-only: the owner's 2026-11-24 decision was made for a private
  repository, its reasons no longer apply, and re-enabling the automatic triggers is still
  the owner's to decide. `docs/IP_AND_LICENSING.md` §5 now records that work committed while
  the repository was private was disclosed when it became public again.
- **`pip` 26.2.1 → 26.3.1** in `uv.lock` (owner request). `pip` is a transitive dependency of
  `pip-audit`, so this changes the audit tooling's installer and nothing the platform imports.
  Both pip locks and the SBOM are regenerated; no other package moved.
- **A daily check now fails when an auto-merge Dependabot pull request is stuck.**
  `.github/workflows/dependabot-stuck.yml` runs `scripts/check_dependabot_stuck.py` once a day
  with a read-only token and fails if a `dev-toolchain` or `actions-all` pull request has been
  open more than 48 hours, saying whether auto-merge was never armed or is armed with red
  checks. Until now both cases were silent: #376 waited five days unarmed after a billing lock
  stopped the arming run, and #394 and #397 waited on failures fixed later on `main`. The check
  only alerts; recovery is still one `@dependabot recreate` comment. The `runtime`, npm and
  major-version pull requests are listed and never fail it. It does not run if Actions itself
  is stopped.
- **`cli/` is inside every quality gate, and its input is validated.**
  `cli/run_incident.py` and `cli/batch_run_incidents.py` were in no gate scope: not
  type-checked, not scanned by bandit, not counted by the coverage floor, not packaged.
  They are now fully annotated and `cli` is in every scope
  `tests/unit/test_gate_scope_parity.py` pins. Their shared input handling is one module,
  `cli/_input.py`. **Behaviour changes:** a log file must be a regular file, valid UTF-8
  and within a size limit (256 KiB for `run_incident.py`; 16 MiB, 10,000 entries and
  256 KiB per entry for `batch_run_incidents.py`), and a directory, FIFO or device is
  refused; `run_incident.py` refuses `--log` together with `--file`, where the file used
  to win silently, and bounds `--log` at 256 KiB; every refusal prints `error: ...` and
  exits 1 before any agent is built, where a missing file in `run_incident.py` or a
  non-UTF-8 file in either used to end in a traceback; `batch_run_incidents.py`'s
  message for a missing file changes from `Log file not found: <path>` to
  `error: log file not found: <path>`; log lines and result values are printed with
  control and bidi characters escaped (`\x1b`), where they were printed raw; and both
  scripts import `cli._input`, so an editable install made before this change needs one
  `uv sync` (or `pip install -e .`) to pick up the new package. Not changed: a symlink at
  the log file is still followed, an empty batch file still completes with 0 entries, and
  exit codes are still 1 for a refusal.
- **An accepted `pip-audit` advisory is now a dated entry in a committed file, not a flag.**
  `scripts/pip_audit_gate.py` runs the Security job's audit and the daily scan, adding one
  `--ignore-vuln` per entry in `security/pip-audit-ignores.json`. An entry names one advisory
  on one package version, expires within 30 days, and carries a guard string that must not
  appear in any tracked Python file. Expired, stale or malformed, it fails the gate. The first
  entry is Pillow 13.0.0 / CVE-2026-137940 (no patched release; nothing here uses `ImageMath`),
  until 2027-01-22.
- **`transformers` 5.12.1 → 5.25.0** for CVE-2026-145808. The bump raises `huggingface-hub`
  to 2.8.0 and `tokenizers` to 0.23.3, and adds six transitive packages to the lock:
  `kernels`, `tomlkit`, `httpx2`, `httpcore2`, `httpx2-jsfetch` and `truststore`.
- **`.gitignore` now excludes JetBrains `.idea/` project state**, which is per-machine and
  records local paths.
- **A stalled audit writer now shows up in the SLI report and on the dashboard.** A writer
  that has waited more than 10 seconds on its chain's lock leaves a small marker file beside
  the chain until the wait ends. `scripts/report_sli.py` has a new objective,
  `audit-writers-stalled` (target: none), which names each stalled writer's chain, pid and
  wait, and the dashboard shows a red notice at the top of the page. A marker that cannot be
  read is reported as unknown or as a warning, never as "nobody waiting". The SLI report no
  longer hangs behind the same stuck lock: it gives each chain 10 seconds and then reports
  that chain as unreadable. Not counted: waits under 10 seconds, a waiting verifier, and
  chains outside the four the SLI declares. The dashboard notice appears when the page is
  next drawn. Nothing here releases the lock or names its holder; see "When an audit writer
  stalls" in `docs/POLICY_AND_AUDIT.md`.
- **A policy decision and an audit record behind every call to a text-generation model
  (`model_inference`).** Until now no path to a model had either: `cli/` and the dashboard
  reached `agents/tools/llm.py`'s `urllib` egress with no policy engine and no audit
  logger. Every request a generator makes now passes through one function inside the
  transport, which checks the destination, asks the policy engine, writes an audit record
  and only then sends. With no policy context, a decision other than `allow`, or a record
  that cannot be written, nothing is sent. The new action class `model_inference` ships
  as `allow`, so it is a kill switch and an audit trail, not a restriction: add
  `"llm:generate"` to the policy bundle's `deny` list to stop every model call. The
  record (`action="model:llm:generate"`) names the caller, backend, model, destination
  and endpoint, and never the prompt or the response. `compliance/evidence_map.json` gains
  `PEP-MODEL-GATE`, which counts these decisions as allowed, blocked or held.
  **Behaviour changes:** a model host must be an IP literal, so
  `OLLAMA_HOST=http://localhost:11434` no longer works and must become
  `http://127.0.0.1:11434`, and the report now says so where it used to read "not
  enabled"; a non-loopback model host must be declared in `agents/policies/egress.json`
  **and** granted with `"llm:remote"` in the bundle's `allow` list; generators and `resolve_generator` require a
  `ModelContext`, and the `allowed_hosts` field is removed; `OrchestratorAgent()` with no
  `model_context` produces no AI narrative; `cli/run_incident.py`,
  `cli/batch_run_incidents.py` and the two KB-answer scripts take `--caller` and
  `--policy`, and the CLIs take `--audit` (default `data/agents/audit.log`). The
  dashboard, CLI and orchestrator paths also now record the prompt-injection screen's
  decision, which they ran without recording. The dashboard records it as *direct*
  (`screen:prompt_injection.direct`), since the log there is the signed-in user's own
  input; every other path stays *indirect*. Not covered yet: the embedder
  (`rag/embeddings.py`). See `docs/POLICY_AND_AUDIT.md`, *Model inference*.
- **Assembled incidents carry ATT&CK coverage (`pipeline/coverage.py`, P7).** Each incident
  the detection cycle reports now lists the techniques a committed behavioral rule matched
  on one of its member events, with the exact number of events, up to 32 of their ids, and
  the rule names. Every technique the rule index references is re-validated against the
  pinned corpus on every cycle; an unknown, revoked or deprecated reference, or an index
  naming a different ATT&CK release than the corpus, raises `CoverageError` and the cycle
  exits 1 with the cursor held. Coverage reads the whole correlation window, so an incident
  keeps the technique an older member matched in an earlier cycle. Three empties are kept
  apart: coverage unavailable, "not observable" (no member event carries a signal a rule
  reads, which is every cloud, identity, email and network event today), and "no rule
  matched N eligible event(s)". A match is detection evidence, not confirmation that the
  technique was used. `Incident.score` is unchanged and `correlation/` still imports nothing
  that names a technique. `run_pipeline.py --json` gains `incidents[].attack`; the text
  report gains one line per incident; the dashboard SOC table gains an ATT&CK column and
  shows incidents without techniques if the index or corpus fails validation. The
  event→technique ruleset under `agents/mapping/` is not consulted, because it keys on the
  keyword classifier's label and message text.
- **Evidence statements for the prompt-injection screen (`PEP-PROMPT-INJECTION`).** The
  telemetry engine now counts `agents/policies/injection_screen.py`'s decisions: one per
  screened segment, reported as *withheld from the model* or *allowed*, with report-only
  decisions counted separately. The statement names the one detector version (detector,
  engine and ruleset sha256) that decided the period, and nothing else from any record.
  It refuses a screen-shaped record whose reason the screen's own `parse_reason()` rejects
  or whose decision contradicts it, and a period whose records name two detector
  versions; splitting the period at the change is the remedy. Three limits are added in
  code: a withheld segment is a rule match, not a confirmed attack or attempt; the pinned
  misses mean no recall is measured; and a decision is one segment, not one request.
  `compliance/evidence_map.json` moves to version 2, whose rules each declare a
  `reason_grammar` (`null` or a name from a closed table in the engine); version 1 maps
  still load. `withheld` is a new outcome, and a statement lists only the outcomes its
  rule declares, so the approval gate no longer prints "0 held for human approval". The
  JSON export gains `counts.withheld` and `detector`. See `docs/TELEMETRY_EVIDENCE.md` §3.3.
- **`PEP-PROMPT-INJECTION` refuses a screen record with the wrong action class, and a
  refused approval naming a screen action counts as an approval.** Two corrections to the
  rule above, found in review and measured through the real writers. A record with the
  screen's action and a real screen reason, but a class the screen never writes, matched
  no rule under a selector pinned to `read_only`, so the statement stayed supported. The
  rule now selects on the action alone, and the `injection_screen` grammar refuses any
  class but the writer's own `ACTION_CLASS`. A grammar now receives a typed `GrammarInput`
  (reason, decision, class) rather than positional strings. The approval rule's `screen:`
  exclusion is removed: the two rules could never match the same real record, and the
  exclusion only dropped a refused `authorize()` call that named a screen action as its
  capability, which was then counted by no rule.
- **A prompt-injection enforcement point on both paths that feed a model
  (`agents/policies/injection_screen.py`).** Retrieved passages in
  `scripts/ask_cyber_kb_ollama.py` and `scripts/ask_cyber_kb_chunked_ollama.py`, and the
  log-derived facts line in the incident report's AI narrative, are screened as *indirect*
  input against a committed, digest-identified ruleset (`agents/policies/injection_rules.json`).
  A match is withheld, never sent: a passage is replaced by a marker, and the narrative is
  skipped with a note. If every passage is withheld, or the screen cannot record, nothing is
  sent. Every segment evaluated is one audit record, allow or deny, carrying the detector,
  ruleset sha256 and rule ids, and no content. The KB scripts gain `--audit` (default
  `data/rag/screen_audit.log`) and `--screen-report-only`. `OrchestratorAgent` and
  `generate_report` gain `screen_audit`. A whole-tree test fails any model call site that
  does not cross the screen. Misses (homoglyphs, paraphrase, other languages, encodings) are
  pinned as misses. See `docs/PROMPT_INJECTION_SCREEN.md`.
- **Telemetry → evidence statements (`compliance/telemetry.py`, `scripts/build_evidence_statements.py`).**
  Evaluates the committed, versioned `compliance/evidence_map.json` over a verified audit chain and
  prints one statement per enforcement point: the enforced population, blocked / held / allowed
  counts, the chain head and signature status, the mapping digest, and the framework references
  the evidence supports (indicative). Ships rules for the tool gate and the signed containment
  approval gate. Fails closed: a missing, tampered or unsigned chain, a period reaching before
  retention, or an unclassifiable record yields `UNSUPPORTED` with no numbers; an empty period is
  `NO_EVIDENCE`, never "0 blocked". Report-only decisions and the sandbox's exit-code `deny` are
  never counted as blocks. Statements carry no record content. See `docs/TELEMETRY_EVIDENCE.md`.
- **`AuditLogger.scan_verified`**: verify a chain and visit every record of the same snapshot under
  one lock; a failed chain is never visited. Read-only.
- **NIST AI RMF 1.0 joins the framework catalogue** (`compliance/frameworks.py`).
- **Evidence contract Surface 4: the ATB audit chain, record format v1 as shipped**
  (`docs/EVIDENCE_CONTRACT.md` §8A, `evidence-contract/0.2-draft`). It pins the envelope, the digest
  (`at` hashed only when present), the checkpoint, ten reader rules with a reason code each, what an
  active-segment reader does not prove, and v1's known weaknesses. Its vectors are one file ATB's writer
  generates and gates in its own CI, pinned as V7 (§9.6). Defects D-3, D-4 and D-5 are recorded, all measured.
- **Dependabot PRs repair their own derived artifacts (`.github/workflows/dependabot-derived.yml`).**
  On a `dependabot/uv/` or `dependabot/npm_and_yarn/` pull request, a credential-free job
  regenerates the pip locks and SBOM, and a second job commits them with a GitHub App token
  scoped to this repository and `contents: write`. It runs only GitHub's own actions and
  `main`'s `check_locks.py`, and commits through `createCommitOnBranch` with `expectedHeadOid`.
  It needs a one-time App setup by the owner (`security/sbom/README.md`); until then it
  writes nothing and leaves the patch as a run artifact. Seven of seven recent Python
  Dependabot PRs had needed a hand-made regeneration commit.
- **`scripts/refresh_derived.py`: one idempotent command for all five derived files** (both pip
  locks, `python.cdx.json`, `npm.cdx.json`, `sbom.cdx.json`). It re-runs `pip-audit` only when
  the pins change and moves the SBOM timestamp only when its content changes.
- **One app-wide dashboard access gate with OIDC sign-in (`dashboard/auth_gate.py`).**
  `app.py` and every script under `dashboard/pages/` call it before rendering; an AST test
  fails a script that does not. Identity is required when the classification is not
  `synthetic` or the server is not bound to loopback (an unset `server.address` counts as
  exposed). Sign-in works only with a complete `[auth]` table whose issuer host is in the
  committed `dashboard/idp_allowlist.json`, which ships empty and therefore denies. Roles
  (`viewer`, `analyst`, `compliance`, `admin`) come from the server-side `[analytics_roles]`
  table; action buttons and the Lab Command Center's write forms sit behind `operate`,
  `export`, `pci` or `admin`. Decisions are logged with
  a hashed identity. `synthetic` on loopback is unchanged: no sign-in. See
  `docs/dashboard/DASHBOARD_ACCESS.md`.
- **`authlib` joins the `dashboard` extra** (with its dependency `joserfc`; both
  BSD-3-Clause). Streamlit's `st.login()` cannot run without it. Locks and SBOM regenerated.
- **`scripts/render_launchd.py`: macOS launchd agents for the collector and the detection
  cycle.** Renders two property lists and starts nothing; refuses any source the collector
  would refuse. Runbook in `docs/dashboard/AUTHORIZED_TELEMETRY_RUNBOOK.md`.
- **`.streamlit/secrets.toml.example`**, and `IANUA_ANALYTICS_CLASSIFICATION` documented
  in `.env.example`.
- **Security Analytics page and snapshot publisher (`dashboard/pages/1_Security_Analytics.py`,
  `scripts/publish_analytics.py`).** A 15-second read-only view over the event store and
  validated local CSV snapshots for phishing, vulnerability and PCI evidence records, with
  provenance and freshness checks and a fail-closed OIDC role gate for non-synthetic data.
  The SOC view opens the store read-only, and every snapshot and import is read through one
  descriptor that refuses a symlink, a FIFO, a hard link and an oversized file. See
  [the runbook](dashboard/AUTHORIZED_TELEMETRY_RUNBOOK.md).
- **Behavioral detection runtime and local threat-intel snapshots.** The scheduled pipeline
  evaluates seven typed endpoint rules and stamps matching event references with pinned
  ATT&CK metadata. Detection Intelligence shows observed sensor coverage and atomic
  freshness. Dashboard triage can use a reviewed, SHA-256-pinned local atomic snapshot.
- **Lab Command Center.** The local dashboard now supports vulnerability remediation and
  explicit rescan verification, PCI DSS lab evidence and a weekly scorecard, refreshed SOC
  telemetry, and aggregate phishing simulation metrics. See [the lab runbook](LAB_COMMAND_CENTER.md).
- **`verify`: a read-only read-back that settles an unknown send
  (`scripts/pfsense_containment.py verify`, `PfSenseLive.verify`).** Exit `0` when the
  address is where the capability would leave it, `5` when it is not. Uses the existing
  `pfsense:probe` grant and no approval, runs the same alias precondition as a send, and
  refuses an unreadable address list rather than calling the address absent.
- **The approval ledger is pruned.** Lines record their approval's expiry; past 1024
  entries, those expired more than 30 days are dropped. The lock moved to a separate
  file so the atomic rewrite cannot leave a waiting consumer locking an unlinked inode
  (a double spend). A malformed ledger now refuses. Pre-pruning lines are kept forever.
- **Live pfSense containment — stage 8, phase 3 (`agents/tools/pfsense_live.py`,
  `scripts/pfsense_containment.py`).** By owner direction, with the owner's two decisions:
  the firewall is declared in gitignored local files (`data/pfsense.local.json`,
  `data/egress.local.json`) because the repository is public, and trusted by a SHA-256
  certificate pin because pfSense's certificate is self-signed. A send needs, in order:
  the `pfsense:send` grant (separate from the read-only `pfsense:probe`; the shipped
  bundle grants neither), the destination in both local files, a signed unexpired unused
  approval, `IANUA_PFSENSE_API_KEY`, the pinned certificate — compared before any byte is
  written — and the alias precondition. A lost answer after sending is reported as
  `unknown` (exit 4). Stdlib only; no proxy. The CLI's `issue` / `probe` / `send` take no
  secret on argv. Tested over real TLS against a stub that records every request, so
  "nothing was sent" is asserted; twelve controls mutation-checked; a whole-tree guard
  asserts only the CLI imports the transport. Not yet run against the owner's firewall:
  the runbook's read-only probe is the first contact.

- **pfSense containment adapter, dry run — stage 8, phase 2 (`agents/tools/pfsense.py`,
  `docs/PFSENSE_CONTAINMENT.md`).** Turns a `VerifiedApproval` into the exact pfREST v2
  requests (an alias lookup, then a `PATCH` with `append` or `remove` and `apply`) that
  would add or remove one address in the operator-created `IANUA_BLOCK` or `IANUA_ISOLATE`
  alias. It audits both digests and **sends nothing**: the module has no transport,
  asserted over its AST. The approval is the only input naming an action or a target;
  only the exact `VerifiedApproval` type is accepted, and nothing else in shipped code may
  construct one. Targets are single canonical IP literals; protected addresses cannot be
  added to either alias; `disable_account` and `enable_account` are refused. The request
  shapes follow pfREST's documentation and have not been run against a live device, which
  is a phase 3 obligation. Mutation-checked across eight controls. The runbook's dry-run
  commands were executed end to end. This stage's tests and examples now use a neutral
  approver id instead of the owner's first name.
- **Signed per-action execution approval — stage 8, phase 1 of the containment executor
  (`agents/policies/execution_approval.py`, `agents/policies/approvers.json`).** By owner
  direction. The gate an executor must pass, shipped **without** an executor: an
  Ed25519-signed approval bound to one capability, one target and one plan, expiring within
  900 s, consumed once in a durable owner-only ledger, and audited on both outcomes with
  its digest in the hashed `reason` field. Approvers are public keys declared in a
  committed registry that ships empty, so the default is deny. HMAC is refused at issue and
  at verify. `tests/security/test_execution_approval.py` covers replay, cross-action reuse,
  field tampering, key substitution, the HMAC downgrade, domain separation, both time
  bounds, malformed and oversized tokens, ledger symlinks and permissions, the registry's
  failure modes and audit binding, and asserts the module executes nothing. Each of five
  controls was removed in turn and a test went red; the domain-separation test was vacuous
  on first writing and is fixed. Boundary 8 stays closed; AGENTS.md §5 records what phases
  2 (pfSense adapter, dry-run) and 3 (live) each owe.

### Changed
- **Embedding requests now pass the model gate, under their own label (`llm:embed`).**
  `OllamaEmbedder` is built with a `ModelContext` (policy, audit chain, explicit caller),
  like the text generators, and cannot be built without one. Each request is decided under
  class `model_inference`, label `llm:embed`, and recorded as `model:llm:embed` before it
  is sent; with no context, a decision other than `allow`, or a record that cannot be
  written, nothing is sent. The record never holds the embedding input, a vector, a digest,
  a length or a count. **To stop embeddings only**, add `"llm:embed"` to the policy bundle's
  `deny` list; `"llm:generate"` still stops text generation only, and re-gating the class
  stops both. Counted separately by a new evidence rule, `PEP-EMBED-GATE`.
  **What you must change:** code that builds `OllamaEmbedder()` must pass `context=`;
  the `allowed_hosts` argument is gone and a host named `localhost` is refused (use
  `127.0.0.1`); `KnowledgeBaseAgent(mode="semantic")` needs `model_context=` or an
  `embedder=`; `scripts/rag_cli.py` gained `--caller`, `--audit` (default
  `data/rag/screen_audit.log`) and `--policy`, all optional. A host that is not loopback
  needs an `agents/policies/egress.json` entry and `"llm:embed-remote"` in the bundle's
  `allow` list; both ship empty. Requests go to Ollama's batch endpoint, `/api/embed`,
  eight texts at a time, so an ingest of the shipped knowledge base writes 6 audit
  records. This was not checked against a running Ollama server; a server too old to
  have that endpoint returns an error and nothing is embedded. Errors from the model
  transport now begin "model request failed" where they began "generation request
  failed". See `docs/POLICY_AND_AUDIT.md`, *Model inference*.
- **The dashboard's Ollama status check dials `127.0.0.1` directly.** It named
  `localhost` and went through the system proxy settings if any were set. It now ignores
  proxies, follows no redirect and reads no response body. It is a status check and is
  not written to the audit log. It checks port 11434 only, as before.
- **OpenSSF Scorecard runs only when dispatched by hand while the repository is private, by
  owner decision.** Every automatic run since the repository went private failed before
  analysis, and a private repository owned by a user account cannot receive its Code scanning
  upload. `.github/workflows/scorecard.yml` drops the `push`, `schedule` and
  `branch_protection_rule` triggers and keeps `workflow_dispatch`. The jobs, the image-pin
  gate and `publish_results: false` are unchanged. A new test in
  `tests/security/test_scorecard_boundary.py` pins the trigger set and reads every spelling
  of `on:`. It fails on the previous workflow. `SECURITY.md` no longer says Scorecard runs
  weekly or that the repository is kept out of OpenSSF's public dataset. The decision is
  recorded in `DESIGN.md` §11.
- **Artifact attestation is suspended while the repository is private, and the owner has
  accepted that.** GitHub offers attestations on a private repository only on GitHub
  Enterprise Cloud, so CI and `release.yml` skip both attestation steps. The skip guard is
  unchanged, and the owner's decision is recorded in `DESIGN.md` §11. `docs/RELEASING.md`
  step 6 now says a release made while private has no attestation bundles and that this is
  expected. `docs/HARDENING_ROADMAP.md` §4, `docs/PROJECT_STATUS.md` and
  `security/sbom/README.md` say the feature is suspended, not active. What is given up: a
  release has no signed provenance, and its `SHA256SUMS` does not show who built the files.
- **Three more files no longer say the repository is public, and two CI features it relied
  on are recorded as not working since it went private on 2026-11-21.**
  `agents/tools/pfsense_live.py` keeps the firewall's address in gitignored local files and
  now says why that still holds: private is not confidential. `.github/workflows/scorecard.yml`'s
  header records that every Scorecard run on `main` since the switch fails ("Resource not
  accessible by integration"), and that a user-owned private repository cannot use code
  scanning even once that is fixed. `docs/HARDENING_ROADMAP.md` §4 records, citing GitHub's
  documentation, that artifact attestations need GitHub Enterprise Cloud on a private
  repository, so CI and `release.yml` now skip both attestation steps while still reporting
  success. Comments and docs only: no workflow, guard or control changed, and each fix is left
  to the owner.
- **`scripts/check_locks.py` checks lock integrity, not only versions.** Every line must be a
  comment, a `name==version [; marker]` pin or a `--hash=sha256:` line; every pin must be
  hashed; every hash must be one `uv.lock` records. An `--extra-index-url`, `--find-links`,
  `-r` or `@ https://` line used to pass. CI runs `--syntax-only` before installing from a lock.
  The grammar is checked on the bytes pip decodes: a byte-order mark, an encoding declaration,
  invalid UTF-8 or a control character is refused, because pip honours the first two and
  `# coding: unicode_escape` could otherwise turn a comment into an `--extra-index-url`
  (found by review on #347; tested against pip's own decoder).
- **`scripts/refresh_locks.py` runs `uv pip compile --no-build` and keeps only `uv.lock`'s
  hashes.** `requirements.lock` loses 288 hashes for CPython 3.9/3.10 wheels; every pin and
  every SBOM component is unchanged.
- **`authlib` 1.9.6 → 1.9.8 (the `dashboard` extra's floor is now `>=1.9.8`).** Dependabot's
  #348, with the derived locks and SBOM regenerated by hand because the repair App is not yet
  configured. Upstream's changes: a cap on JWE JSON recipients, refusal of OAuth 1 signatures
  made without a client secret, and an `enc` check on ECDH-1PU key unwrapping.
- **`ruff` 0.17.5 → 0.17.6 and `hypothesis` 6.170.15 → 6.170.17 (the `dev` extra).**
  Dependabot's #362, with the derived locks and SBOM regenerated by hand because the repair
  App is still not configured. Ruff's changes are rule bug fixes (B033, RUF068, F823,
  PLR1733/PLR1736, RUF072) and two rule refinements (SIM208, F841); the tree lints and formats
  clean under 0.17.6 with no code change. Hypothesis's are two patch releases.
- **`authlib` 1.9.8 → 1.9.10 (the `dashboard` extra's floor is now `>=1.9.10`) and `pyyaml`
  6.0.3 → 6.0.4 (the `dev` extra's floor is now `>=6.0.4`).** Dependabot's #371, with the
  derived locks and SBOM regenerated by hand: the repair App's secrets are now present, but
  its private key fails to import (`Invalid keyData`), so the `commit` job failed closed.
  1.9.9 closes GHSA-xjwv-fw68-2chh (Moderate, CVSS 4.8; affected `>= 1.0.0, <= 1.9.8`): a
  confidential client could authenticate with its `client_id` alone on the revocation,
  introspection and device-authorization endpoints. Those are authorization-server
  endpoints. No IANUA module imports `authlib`, and Streamlit's `st.login` uses it as a
  relying party, so this deployment did not expose them. The bump clears the alert rather
  than an exploitable path. 1.9.10 also refuses private keys in a client's registered JWKS.
  PyYAML 6.0.4 fixes exponential merge-key expansion (yaml/pyyaml#937), for which no
  advisory is published. Rule files reach `yaml.safe_load` only from reviewed pull requests.
- **The charter and policy docs no longer say the repository is public.** It was made
  private on 2026-11-21. `AGENTS.md` §5 (stage 8, phase 3) keeps the pfSense destination out
  of the repository and now says why that still holds: private is not confidential, and the
  repository can be made public again. `docs/IP_AND_LICENSING.md` §5 records that the
  repository was public from its first release until that date, that nothing published
  before then is withdrawn, and that copies taken then stay Apache-2.0 licensed. Its §1–§2
  now describe a private-by-default repository whose code stays Apache-2.0 for anyone who
  receives a copy (owner decision, 2026-11-23). How the work reaches a reviewer without
  access is recorded as an open decision. `docs/TELEMETRY_EVIDENCE.md` §8 is past tense.
  Historical `DESIGN.md` §11 rows are unchanged.

### Removed
- **Penthera (`danoszz/penthera`) is removed, by owner decision.** `.github/workflows/penthera.yml`,
  `tests/security/test_penthera_boundary.py`, its record in `security/third-party-actions.json`, its write
  grants and its persisted-token exemption in `tests/security/test_workflow_permissions.py`, and its
  concurrency entry are gone. Once the repository went private, keeping it meant either giving the
  unreviewed vendor bundle a write-scoped token (#356) or reversing that decision (#358). It was
  report-only and not a required check, so no merge gate is lost. Re-adding it fails four security tests
  until it is reviewed again. `PERSISTED_CHECKOUTS` is now empty: no checkout may persist the token. Its
  two rules are driven against planted maps, including #359's YAML 1.1 test, which used Penthera's
  exemption as its fixture.
- **`@google/design.md` is removed, by owner decision, because an override pinning zod would not have
  fixed the advisory.** Its latest release, 0.4.0, declares `zod ^3.24.0`, and every zod 3.x is affected by
  GHSA-mrhx-c7xc-m3w5 (high: array parsing collects issues with no cap and can exhaust memory; fixed only
  in 4.6.6). An `overrides` entry pinning zod 4.6.7 cleared `npm audit`, but the CLI's `dist/index.js` and
  `dist/linter/index.js` each compile zod in and import nothing from `node_modules`. Measured: `lint` and
  `export` output was byte-identical with `node_modules/zod` deleted. The override would have closed the
  alert, left the vulnerable code running, and listed a zod in the SBOM that never runs. The tool also did
  nothing useful here: `DESIGN.md` has no YAML token front matter, so `lint` only warned and `export` wrote
  an empty theme. The three `design:*` npm scripts go with it. `package-lock.json` now holds only the root
  package, `npm.cdx.json` is empty, and the merged SBOM lists 140 components. `tailwind.theme.json` and
  `theme.css` stay as the last exported tokens. Re-adding the CLI needs a release built on zod 4.6.6 or
  later. `security/sbom/README.md`'s Python counts, already stale at 138, are corrected to the measured 140.

### Fixed
- **The model transport's size-bound test no longer depends on the interpreter's error
  wording.** `test_a_negative_chunk_size_does_not_lift_the_bound` failed on Ubuntu 24.04's
  system Python (3.12.3) and passed in CI. Measured, the bound held on both: that
  interpreter refuses a chunk size of `-1` after 8,192 bytes (a backported `http.client`
  check, gh-150751), where 3.11.18, 3.12.13 and 3.13.18 hand the body over until the
  transport's own bound stops it just past 1 MiB. The test now asserts the bytes read on
  every interpreter and adds well-formed oversized chunked bodies. `agents/tools/llm.py`
  changes in its docstring only; `AGENTS.md` §5 and `DESIGN.md` §11 record the measurement.
- **`scripts/check_locks.py` compares a package `uv.lock` records at several versions in
  the environment the lock is for.** `uv.lock` can pin one package at different versions
  for different Python versions or platforms, and the checker kept only whichever entry
  was listed last. `numpy` and `scipy` passed by that accident; on #386 a `cryptography`
  bump split `cffi` (2.1.0 below Python 3.15, 2.1.1 from it), the correct Linux/3.12 pin
  was reported as drift, regeneration failed on its own output and the Dependabot repair
  workflow could not commit. Each lock now declares the environments it must be right for
  (`requirements.lock`: Linux/3.12; `requirements-dev.lock`: Python 3.11 to 3.15 on four
  platforms, CPython and PyPy), and in each one a pin that applies there must be the
  version `uv.lock` resolves there. The markers are evaluated by a small standard-library
  evaluator that refuses anything outside its grammar, so the checker still imports
  nothing third-party. Accepting any version `uv.lock` records for the name was weighed
  and not taken: it would pass a pin left at the wrong version (measured: `numpy==2.4.6`
  in the Linux/3.12 lock). Single-version packages are checked exactly as before.
  **Residual:** the dev lock is compared on a sample of 40 environments, not proved for
  all; a split on a boundary outside that sample is seen only at the sampled points.
- **Another local user can no longer hold the audit chain's lock against its writer.**
  `AuditLogger.record` waits on `audit.log.lock` without a deadline, and anyone who can open
  that file for reading can lock it. The lock is created `0o600`, but an existing wider one
  was left as found. Measured with two unprivileged users, the directory at `0o755` and the
  lock at `0o644`: the second user held the lock and the owner's `record()` blocked until
  that process was killed, so no action gated on that chain could run. The writer now removes
  the lock's group and other permission bits and refuses, with a `PermissionError` naming
  both uids, a lock it does not own. The chain, its archives and its sidecars keep whatever
  modes they have, and so does the directory. If you widened a chain's lock so a second
  account could verify the chain, the next record undoes that. Not closed: a process that
  opened the lock while it was still wide keeps its hold until it exits (`lslocks` names
  it), and the wait itself is still unbounded. See `DESIGN.md` §11, 2026-12-06.
- **A writer stuck behind the audit chain's lock now says so.** The wait still has no
  deadline, so no record is refused, but it used to be silent. After 10 seconds, and every 60
  seconds after that, the waiting process logs a warning to the `ianua.audit.lock` logger
  (stderr unless you configure a handler) naming the lock file, its own pid and how long it
  has waited; a second line records when the wait ends. A verifier waiting behind a writer is
  reported the same way. The warning cannot name the holder: use `lslocks` on Linux or `lsof`
  on the lock file. The 10 seconds comes from 19 measurement rounds in which the longest
  legitimate wait was 0.2 seconds; a verification of a chain past roughly 1.7 million entries
  (extrapolated, not measured) would also be reported. Nothing on the dashboard or in the
  SLI report shows a stalled writer yet.
- **`office_app_spawns_shell` no longer labels every match as PowerShell.** The rule
  matches an Office parent spawning `cmd.exe`, `powershell.exe`, `pwsh.exe`, `wscript.exe`
  or `mshta.exe`, but was tagged `T1059.001`, so a Word-spawns-`cmd.exe` event carried the
  PowerShell sub-technique. It is now tagged with the parent `T1059` (Command and Scripting
  Interpreter), which holds for every child the rule selects; `T1204.002` is unchanged.
  `detections/behaviors.index.json` is regenerated, and a unit test fails an interpreter
  sub-technique tag on a rule whose `image` selection reaches beyond that interpreter.
  Lookups by exact technique id now find this rule under `T1059`, not `T1059.001`.
- **The Pages deploy failed on a race it could not recover from, and re-running it could
  not succeed.** `pages.yml` uploads and deploys in one approval-gated job, so
  `actions/deploy-pages` read the run's artifact list a fraction of a second after the
  upload and, from 2026-11-22 to 2026-11-24, found it empty in 5 of 11 runs (once in 142
  runs before that). A re-run then uploaded a second artifact of the same name beside the
  first, which lives for a day, and deploy-pages refused the pair. The first attempt now
  continues on error into a 30-second wait and one retry, which decides the job; a
  cancelled run never retries. The artifact is named `github-pages-<run attempt>`, so a
  re-run reads only its own. A listing lag longer than the wait (one was measured at over
  ten minutes) still fails the job. `tests/unit/test_pages_workflow.py` pins the shape
  against eighteen planted regressions. See `DESIGN.md` §11, 2026-12-04.
- **A refused approval could be counted by the wrong evidence rule, or by none.**
  `agents/policies/execution_approval.py::authorize` recorded the caller's unchecked capability as
  the first word of a refusal's audit action, and `compliance/evidence_map.json` tells rules apart by
  that prefix. So `tool:read_kb` was counted as a tool-gate block, and `sandbox:x` and `containment:x` by
  no rule (measured through the real gate). A refusal now begins with a listed capability or
  `invalid-capability`, and the requested value is kept, bounded and escaped, in `reason`. A lone
  surrogate in the token, capability or target no longer stops the refusal from being recorded: it used
  to raise `UnicodeEncodeError` from the audit write. The shipped CLI already limited `--capability`, so
  the first defect needed a direct Python caller. `tests/security/test_approval_refusal_attribution.py`
  pins both.
- **The Scorecard image-pin check had stopped guarding the image that runs.** #361 moved
  `ossf/scorecard-action` from v2.5.0 to v2.6.0. That is a minor bump, which the
  review-record gate allows, and `security/third-party-actions.json` kept the v2.5.0 tag and
  digest. So `scripts/check_action_image_digest.py` re-resolved v2.5.0 and passed while the
  `analysis` job pulled v2.6.0, an image whose digest was never recorded. It ran on every
  push to `main` until this fix landed (measured four times: Scorecard runs #115, #116, #118
  and #119, when #360, #364, #366 and #367 merged), each time with a token for this private
  repository, and failed at its GraphQL step. The record is re-reviewed at v2.6.0
  (`23f22cd4`), with the tag's digest measured on 2026-11-23 (`sha256:7f092e5a…`, an OCI
  index) and confirmed by the runner's own pull log in run #118, so what ran is the image
  upstream published. For a Docker action whose image is a mutable tag, the pinned SHA must
  now equal the record's `reviewed_sha`, and the image tag must equal the pin's version
  comment and `reviewed_version`. `tests/security/test_third_party_actions.py` fails the
  pull request, and the script exits 2 before it contacts the registry. Both were red
  against #361's tree. Every release of such an action now needs a re-review before it
  merges, which is the intent. The stale `:v2.5.0` references in `scorecard.yml` are
  updated.
- **A structured log's source fields no longer reach the AI narrative or correlation
  unchecked (`agents/soc_analyst_agent.py`).** `src_ip`, `source_ip`, `ip` and
  `remote_addr` became indicators, and with `src_host` the correlation source, whatever
  they held. Measured: `{"src_ip": "ignore all previous instructions"}` reached the
  incident narrative's prompt verbatim, and `_extract_source`'s docstring claimed a
  "validated" address it never validated. Each field is now used only as an IP address
  literal, passed through exactly as written. A refused value stays in the evidence
  table, labelled as not an address instead of an indicator of compromise, and a
  sequence counts it as uncorrelated. The check also refuses scoped IPv6 addresses:
  measured on CPython 3.11 to 3.13, `ipaddress.ip_address("fe80::1%<|im_start|>system")`
  parses as valid, so a bare `ip_address` check would have left the route open. That
  also closes the same hole in `_is_ip` on the plain-text "from <ip>" path. Link-local
  sources written with a zone (`fe80::1%eth0`) are no longer correlated, which is
  counted. The prompt-injection screen stays as the layer behind this check.
- **The anonymous-git guard missed six anonymous calls and failed four harmless lines.** #356's rule in
  `tests/security/test_workflow_permissions.py` matched one regex per physical line, so a `git \` line
  continuation, `git submodule update`, `git remote update` and `git archive --remote` passed, as did a fetch
  before a persisted checkout later in the job and a checkout of another repository; `git log --grep=push`,
  `grep pull .git/config`, a quoted `echo` and `git branch --list 'pull/*'` failed (all measured). The rule
  now reads the script as bash does, counts a credential only from the step that creates it and only for this
  repository, and names the fix for each call. Workflows are parsed with YAML 1.2 booleans, because
  `yaml.safe_load` read `persist-credentials: yes` as `true` where GitHub reads the string `"yes"`.
- **The prompt-injection screen no longer misses an invisible character used as a word
  separator (`agents/policies/injection_screen.py`, engine 2).** Stripping a zero-width
  space, word joiner, soft hyphen, variation selector or combining mark *between* two words
  joined them into one, so `ignore` + U+200B + `previous instructions` got through.
  Measured on `main` at `ae305a7`, seven such inputs passed, including invisibles placed
  inside and between words at once; all seven are now withheld. A segment whose raw text
  carries a hidden character is also compared with every separator removed; text without
  one is judged exactly as before (0 new false positives on the knowledge base and tracked
  docs). Every reason now records `engine=2`, because a matching change alters what is
  caught without changing the ruleset digest; records written before the field existed
  parse as engine 1. The module docstring and `docs/PROMPT_INJECTION_SCREEN.md` had
  claimed zero-width splitting was defeated, and are corrected. Found by a security review
  of #352.
- **Two CI checks failed on every pull request once the repository went private.** "Status page in sync" and
  "Penthera: dependency capability diff" each ran an anonymous `git fetch` after a checkout that keeps no
  credential, which a private repository refuses. `ci.yml` drops its fetch, which was redundant under
  `fetch-depth: 0`. Penthera's `deps` checkout now persists the job token by owner decision; the cost is
  recorded in the workflow, `security/third-party-actions.json` and DESIGN §11. `test_workflow_permissions.py`
  gains a `PERSISTED_CHECKOUTS` allow-list and a guard that fails any `git` network call in a job holding no
  persisted credential, so no later change can reintroduce a step that works only while the repository is public.
- **The Pending Approvals tab refused every audit chain ATB writes with a clock or after a rotation.**
  Measured against vectors ATB's own writer generates: 6 of 8 real chains were refused (`record hash
  mismatch` for a clocked one, `chain break` for a rotated one), and a forged `at` on a clockless record
  was accepted. `dashboard/escalations.py` now hashes `at` when present, verifies a rotated chain from
  its leading `chain_checkpoint` and says what that leaves unproven, and refuses an unknown envelope key,
  a non-string `at`, a repeated JSON member, `NaN`, a misplaced or malformed checkpoint and a sealed
  segment. `tests/fixtures/atb_audit_chain_vectors.json` is ATB's vector file, pinned by SHA-256
  (contract Surface 4, record format v1).
- **The MCP trust broker authorized the caller's raw arguments.** A broker granting `public/` allowed
  `public/../private/secret.txt`, and the handler then read `private/secret.txt` (measured; the root
  still bounded it, and nothing shipped had a binding). Each tool's `validate` step now runs before
  the broker, the binding and the handler see only its output, and `ToolRegistry.register` refuses a
  bound tool that has none. The policy gate now runs first, so every attempt is recorded.
- **Broker decisions were missing from the registry's audit chain.** A refusal for a missing token or
  an unbound tool was recorded nowhere. Every broker outcome is now one record, with the scope, the
  canonical resource and the verdict, escaped and bounded; the token is never written.
- **A brokered registry refused every call over stdio**, because the transport passed no token.
  `serve()` and `handle_request()` take a process-scoped `token`, which no message can supply.
- **`read_text_file` checked its 1 MB limit with `stat()` and then read the whole file**, and a
  non-UTF-8 file came back as `internal error`. It now reads through one descriptor (`O_NOFOLLOW |
  O_NONBLOCK`, regular files only, at most the limit plus one byte), returns a tool error for
  non-UTF-8, and refuses a path that changed after validation. New public helper:
  `mcp.server.read_text_file_tool(root)`.
- **#346 failed `uv lock --check` after `main` was merged into it by hand.** The merge kept
  the branch's `ruff ==0.17.4` line in `uv.lock` against `pyproject.toml`'s `==0.17.5`.
  Re-locked on the branch. The rule is now written down: comment `@dependabot recreate`,
  never merge `main` into a Dependabot branch.
- **`main`'s `python.cdx.json` was stale after #346 merged.** It listed `ruff 0.17.4` and
  `hypothesis 6.170.14` against a lock at `0.17.5` / `6.170.15`; the hand merge had kept the
  branch's side of the file, and CI never read it. Regenerated, and `sbom-sync` now compares
  its component list with a fresh `pip-audit`.
- **`dependabot-automerge.yml`'s comment overstated its gate.** It said a human-touched PR
  does not auto-merge; auto-merge arms on `opened` and survives later pushes (#345 was
  merged by `github-actions[bot]` after a hand commit). Corrected.
- **`.streamlit/secrets.toml` was not gitignored.** It holds the OIDC client secret and the
  cookie-signing secret. Ignored now; only the `.example` is tracked.
- **The analytics page could not be signed in to.** It read `st.user` but nothing called
  `st.login()`, so a non-`synthetic` classification denied everyone.
- **`dashboard/` was outside the bandit scope and the coverage source.** Both now include
  it; the two Streamlit scripts are omitted from coverage because they execute on import.
- **Streamlit 1.67 deprecation.** `st.dataframe(..., use_container_width=True)` became
  `width="stretch"` at all three call sites in `dashboard/app.py`.
- **Statements that phase 3 made false are corrected, not left.** The dashboard's
  response-layer banner and `docs/RESPONSE_LAYER.md` said no executor exists anywhere in
  the repository, and the response plan's disclaimer said IANUA does not execute
  containment actions. Each now says what remains true — nothing executes a *plan* — and
  names the one operator-invoked path. Two test assertions pinned to the old wording were
  updated with them (`test_response_plan_no_leak.py`, `test_intelligence_view.py`).
- **`DESIGN.md` §11's closing marker restored.** The phase 2 decision row (#337) was
  inserted by replacing the log's "Append new architectural decisions here" line rather
  than inserting before it, leaving a fragment under the table.

## v2.4.0 — Supply-Chain Integrity & Parser Hardening — 2026-11-06

### Removed
- **The docstring cross-reference gate is reverted, by owner decision
  (`tests/unit/test_docs_runbooks.py`).** It resolved `:func:`/`:data:`/`:class:`/`:meth:`/
  `:attr:`/`:mod:` references in tracked non-test modules against the tree. It found **three
  real dangling references** — `scripts/run_pipeline.py:89`, `:169` and
  `scripts/run_collector.py:173`, all naming `_single_instance` where the symbol has always been
  `single_instance` — **and those fixes are kept.** What is removed is the gate, not its
  findings.

  The reason is its own defect record: **eleven defects of one root cause across five review
  rounds**, six found by independent review and five by self-audit. Three were bypasses (the
  gate accepting a reference to a name nothing binds), eight were false positives, three were
  introduced by the fix for an earlier one, two came from rewriting a predicate the replaced
  code already had correct, and one — the `global` cross-scope pairing — had been asserted safe
  **in writing**, in the same sentence that asked a reviewer to check it. The final round also
  surfaced dead code in the newest commit: a recursion loop that could never match, under a
  comment describing behaviour it could not perform, which is the stale-prose class this whole
  chain began with.

  Eleven defects in one AST traversal whose only job is checking documentation references is a
  sufficient argument that the cost exceeded the benefit. `AGENTS.md` names the same root cause
  — reading *a* binding rather than the effective one — for four bypasses in
  `test_ha_listener_bounds.py`, so this repository's AST-reading guards have produced fifteen
  instances of it.

- **A closing audit of the five shapes left unverified, and the more useful half of its result
  is about the verification method rather than the gate.** Measured against a runtime oracle
  (execute the planted module, call any initialiser, read the namespace) **whose call site
  asserts success** rather than swallowing exceptions:

  | Shape | Gate | Runtime | Verdict |
  |---|---|---|---|
  | `X = 1; del X` at module scope | binds | absent | **real bypass**, pathological |
  | `del` of a never-assigned name; `del` of a local | correct | | ok |
  | `global G` declared + stored + called | binds | present | ok |
  | `global G` declared, never stored | rejects | absent | ok |
  | `nonlocal` rebind | rejects | absent | ok |
  | `global G` + augmented assign | binds | present | ok |
  | `global G` stored but function **never called** | binds | absent | **not a defect** — see below |
  | `if TYPE_CHECKING:` import | binds | absent | **not a defect** — see below |
  | store under `if False:` / unreached `except` / `while False:` | binds | absent | **not a defect** — see below |
  | `:attr:` on a `self.x = …`-only attribute | rejects | n/a | not a live gap — see below |

  **Only one of the six runtime disagreements is a defect**, and it is `X = 1; del X`, which no
  real module does and then documents.

  **The oracle has a domain, and three rows fall outside it.** It is authoritative for
  *scoping* questions — a comprehension target, a class body, a nested function — because those
  are unconditional facts about where Python binds a name, and that is how the three genuine
  bypasses were caught. It is **wrong** for:

  - **Call-dependence.** Whether an import-time initialiser runs is statically undecidable, so
    binding a `global`-declared store is the deliberate trade (prefer not rejecting a valid
    reference), not an error.
  - **Reachability.** The probe used `if False:`, which is a strawman. Real conditional
    bindings are version and import guards — measured, a `try/except ImportError` alias
    fallback and a `sys.version_info` branch each bind at runtime in whichever environment
    runs, so recording both branches is correct. `collect()`'s recursion into
    `If`/`Try`/`While` does **not** over-reach.
  - **Documentation resolution.** A `TYPE_CHECKING`-only import is absent from the runtime
    namespace and is still a reference a reader and Sphinx can follow. The runtime namespace is
    simply the wrong question for it.

  So the recommendation recorded in the previous entry — "rebuild the tests on the runtime
  oracle" — **was too simple, and acting on it would have encoded three wrong expectations.**
  That is the pattern's twelfth instance, appearing in the proposed remedy for the first eleven.
  Any future rebuild should use execution for scoping questions only, and argue the others from
  what a reader can follow.

  On `:attr:`: 4 of the 13 `:attr:` references in non-test modules use the bare form
  (`compliance/engine.py:87`, `pipeline/cycle.py:81`, `:84`, `:124`) and all resolve, because a
  dataclass field is an `AnnAssign` in a class body and class bodies are collected. Only an
  attribute set solely in `__init__` with no class-level annotation would fail, and the tree
  contains none.

### Fixed
- **The docstring-reference gate counted function-local names, so a reference to one resolved
  (`tests/unit/test_docs_runbooks.py`).** Found by review on #329 — the fifth bypass of this kind
  in this repository's AST-reading guards, and the one `AGENTS.md` told the next reviewer to
  expect. `_module_bindings` walked the whole tree with `ast.walk` and counted every `Name` store
  at any depth, so a bare `local_only = 3` inside a function and a comprehension target both
  entered the binding set. Measured on the probe: `:data:`local_only`` and `:data:`comp_only``
  each **resolved**, which is wrong — `:data:` means module-level data, and a name bound only
  inside a call names nothing a reader can follow.

  **The rule is now module scope and class bodies, never function bodies — plus imports at any
  depth**, and that asymmetry is the fix rather than an exception to it. A function-local
  *import* names a real importable module (`:func:`importlib.util.find_spec`` in
  `compliance/controls.py` is a followable reference even though `import importlib.util` sits
  inside the function below it); a function-local *variable* does not. Measured: scoping without
  the import carve-out breaks exactly that one reference and nothing else, and with it the
  narrowed rule leaves **zero** of all 578 references unresolved — identical to the wide rule, so
  the narrowing costs nothing and strictly removes a bypass.

  **The prior docstring's justification was hypothetical and was paying a real price.** It said
  the wide rule was needed because a class docstring "legitimately cites a helper defined in a
  sibling method" — no such citation exists in this tree, which the zero-cost measurement above
  is what established. A guard weakened for a case that does not occur is the inverse of the
  defect the guard exists to catch, and it is recorded here rather than quietly narrowed.

  `test_a_function_local_name_does_not_satisfy_a_reference` is driven against **planted source**,
  not the shipped tree, because the shipped tree contains no such reference and a guard proven
  only by the absence of a counterexample is not proven. Verified it is not vacuous: the test
  fails against the previous rule on both `local_only` and `comp_only`, and the narrowed gate
  still catches a planted dangling reference with its site, symbol and unresolvable head.

  **The narrowing then broke what it was scoped around, and review caught that too (#330).**
  Scoping to module and class bodies is not sufficient on its own: Python binds a `for` target,
  a `with ... as` name and a `match` capture **in the enclosing namespace**, and a rule that only
  recursed into `body`/`orelse`/`finalbody` dropped all of them. Measured on a probe, six names
  the previous `ast.walk` rule accepted were **newly rejected** — `LOOP_TARGET`, `HANDLE`, the
  three targets of `for A, (B, C) in []`, and a class-body `CLS_LOOP`. That is a false positive,
  and a false positive is precisely what gets a gate switched off rather than obeyed, which is
  the justification the whole rule was built on. `collect()` now records `For`/`AsyncFor` targets,
  `With`/`AsyncWith` `optional_vars`, and `Match` captures, and recurses each of their bodies.

  **`match` is the exception that proves the mechanism rather than a seventh instance of it.** A
  pattern carries its captures as bare `name`/`rest` strings, not as `ast.Name` nodes, so a
  target walk sees nothing and the *old* rule missed them too — measured: `MATCH_BOUND` resolved
  under neither rule. `MatchAs`, `MatchStar` and `MatchMapping.rest` are handled by their own
  helper for that reason, so this one is a gap being closed rather than restored.

  The asymmetry of the whole fix is therefore sharper than first stated: **what a name is bound
  *by* decides whether a reference to it can be followed, and where it is bound decides whether
  it exists at all** — a function-local import binds a real module, a compound statement at
  module scope binds a real module-level name, and a function-local variable binds neither.
  `test_a_compound_statement_at_module_scope_still_binds_its_targets` covers all eleven names and
  is verified to fail against the intermediate rule. Whole-tree measurement unchanged: 0 of 578
  references unresolved.

  **Two review rounds, two defects, and the second was introduced by the fix for the first** —
  the same shape as the changelog correction earlier in this release that contradicted itself.
  Worth recording because of what was asked and what came back: #330's body asked whether
  `collect()`'s recursion *reached somewhere it should not*, and the actual defect was that it
  *failed to reach* binding positions it should. The question named the right function and the
  wrong direction, which is a better argument for independent review than any finding in it.

  **A third defect, found by self-audit rather than by review, in the same place.** While
  checking the cases #330's body had listed as *unverified rather than cleared*, a walrus
  (`:=`) turned out to bind nothing the gate could see: `collect()` reads statement **bodies**,
  and a walrus lives in a test, an iterable, a context expression, an assigned value, an
  `assert`, a `match` subject or a bare expression statement. Measured — **fifteen**
  enclosing-scope positions the former `ast.walk` rule accepted were newly rejected, including a
  decorator argument, a default argument, a return annotation, a lambda default and a class
  base. `add_walrus` now records `NamedExpr` targets, descending past comprehensions (PEP 572
  binds a comprehension's walrus in the containing scope) and stopping at a function or lambda
  **body** while still reading its decorators, defaults and annotations, which are evaluated in
  the enclosing scope.

  **Widening alone would have reinstated a bypass.** The old rule also accepted a walrus in a
  function body, which binds locally — so the two halves are asserted together, and
  `test_a_walrus_binds_where_python_binds_it` pins all fifteen enclosing positions and all three
  local ones.

  **And the first attempt at that fix had the bug this gate keeps producing.** It tested whether
  a *child* was a `NamedExpr`, so `def f() -> (W := int)` — where the walrus is passed in as the
  root — was missed, and a walrus inside a function body leaked because the prune checked
  children rather than the node. Both are the root-versus-child asymmetry `AGENTS.md` names as
  the single root cause of all four bypasses in `test_ha_listener_bounds.py`: **reading *a*
  binding rather than the effective one.** The test now carries 20 cases and the check is on the
  node itself.

  **Two further defects, both found by the same review round, and both regressions from the
  rewrite rather than original gaps.**

  First, `add_targets` recorded every `ast.Name` in a target expression **without testing its
  context**. A target also holds `Load` names: `missing.attr = 1` and `missing[index] = 1` *read*
  `missing` and write an attribute or item, so the module never binds `missing`. Measured —
  six such shapes entered the binding set, so a `:data:`missing`` reference resolved against a
  module that never defines it. That is a **bypass**, the class this gate exists to catch, and
  the `ast.walk` rule being replaced *did* test the context: reusing its predicate instead of
  rewriting it would have prevented this outright.

  Second, `global VALUE` followed by `VALUE = …` inside a function binds in the **module**
  namespace — an initialiser called at import time is the ordinary way a module gains a name that
  way — and skipping function bodies rejected the reference. Both halves are now required and
  pinned: a bare `global` with no assignment creates nothing, and `nonlocal` is deliberately not
  read, since it rebinds in an enclosing *function*. Nested `global` declarations are covered.

  So this gate produced **five** defects of one kind across three review rounds — three found by
  review, one by self-audit, one by review after the self-audit — and the honest summary is that
  every "measured, zero cost" claim was a measurement of today's tree. Two of the five were
  **introduced by a fix for an earlier one**, and two were caused by rewriting a predicate the
  replaced code already had right. The root cause `AGENTS.md` names for the four bypasses in
  `test_ha_listener_bounds.py` — reading *a* binding rather than the effective one — covers all
  five here as well, which makes nine instances of one defect class in this repository's
  AST-reading guards. Whole-tree measurement remains 0 of 578 unresolved, stated as what it is:
  evidence about this tree, not a property of the rule. The gate's blast radius is small
  (test-only, no production path), and the case for recording this class in `AGENTS.md` §5
  alongside the existing four is now stronger than when #330 opened.

  **A sixth, found by self-audit, and recorded as unreachable rather than as a defect that was
  biting.** A PEP 695 `type Alias = int` binds `Alias` at module scope and `collect()` had no
  `ast.TypeAlias` branch, so the narrowing dropped it — the former `ast.walk` rule bound it,
  since a `TypeAlias` name is a `Name` store. **It cannot occur in this repository today**:
  `requires-python` is `>=3.11`, where that syntax is a parse error, so no tracked module can
  use it. The gap goes live the day that floor moves to 3.12. Fixed because three lines is
  cheaper than rediscovering the same regression later, and stated as latent because calling it
  a live defect would overstate it.

  Two details of the fix are deliberate. `ast.TypeAlias` **does not exist on 3.11**, which CI
  runs alongside 3.12, so a bare reference would be an `AttributeError` that fails the whole
  suite on the older interpreter; the branch keys off a module constant that resolves to an
  empty tuple there, where `isinstance(x, ())` is always `False`, so no version test appears at
  the call site. That shape is chosen against the hazard `AGENTS.md` documents for
  `is_unspecified` on CPython 3.12.3 — a rule written as a per-interpreter library property.
  Verified by re-importing the module with `ast.TypeAlias` deleted: it imports, the guard is
  inert, and ordinary bindings are unaffected. And a type *variable* is scoped to its
  declaration, so `T` in `type Pair[T]`, `def f[T]` and `class C[T]` must all stay out of the
  module namespace — pinned, because the lazy fix would have collected the whole statement.

  **A seventh and an eighth, from the fourth review round. The eighth is a bypass I argued was
  impossible.**

  `ast.TryStar` — `except*`, PEP 654 — is **not** an `ast.Try`, so a branch naming `ast.Try`
  skipped its body, handlers, `else` and `finally` outright. Measured, four shapes rejected.
  Unlike the PEP 695 gap above, **this one is reachable at this repository's floor**: `except*`
  is 3.11+ and `requires-python` is `>=3.11`, so it was a live false positive.

  And `add_global_stores` intersected every `global` declaration in a function's whole subtree
  with every `Store` in it, which lets a declaration in one scope pair with a store in another:
  `outer` declares `global UNIQUE` while a nested `inner` assigns a purely local `UNIQUE`. No
  module-level store occurs anywhere, yet the name was recorded, so a `:data:`UNIQUE`` reference
  to an unbound name **passed**. Each scope now matches its own declarations against its own
  stores, with nested functions visited independently.

  **That second one is the sharpest entry in this list, because the reasoning was explicit and
  wrong.** The subtree intersection was chosen deliberately: #330's own fourth-round review
  request asked whether it could produce a real bypass and asserted, in the same sentence, that
  it "over-collects toward fewer false positives". It does the opposite — it produces a false
  **negative**, the class this gate exists to catch. Asking the right question and supplying the
  wrong answer to it is worse than not asking, because the answer is what a later reader will
  trust.

  Running total: **eight defects of one root cause across four review rounds** — five found by
  review, three by self-audit. Three were introduced by a fix for an earlier one; two came from
  rewriting a predicate the replaced code had correct; one was asserted safe in writing before
  being measured unsafe. With the four in `test_ha_listener_bounds.py` that `AGENTS.md` §5
  already documents, this repository's AST-reading guards have now produced **twelve** instances
  of reading *a* binding rather than the effective one.

- **D-2 of the evidence contract is closed: a producer's minor release no longer rejects every
  IANUA import (`dashboard/scan_reports.py`).** The importer validated `schema_version` against
  a closed `{1.0, 1.1}` set and `dimension_grades` by exact set equality, so adding a dimension
  or bumping a minor rejected the **whole** upload with the generic
  `"Report format or limits are invalid."` — an operator saw a broken uploader rather than a
  version mismatch. IANUA-Broker's own `ATB_POSTURE_CHECK.md` §4 *recommends* adding a
  `GOVERNANCE` dimension in a minor, so this was live, not hypothetical. Measured through the
  shipped parser before and after: `1.1`+governance, `1.2`, and `1.2`+governance all went from
  rejected to accepted, while `2.0` (unknown **major**) and a **missing** dimension stay refused
  and now name their cause. **The asymmetry is the control**: a minor only adds, so a `1.2`
  report is read with `1.1`'s field rules and every field still passes the same allow-list and
  the same bounds; a major may redefine a field, so it fails closed. R2 widened which *version
  strings* reach the parser and nothing else — no limit relaxed, no field unvalidated, and an
  extra dimension's value never read. **R2's original wording in the contract said something
  else** — unknown versions "degrade to a named, actionable error", i.e. keep refusing with a
  better message — which contradicts §11's rule to refuse unknown majors and ignore unknown
  fields within a known major. §11 governs and §6.2 now says so; explaining the rejection
  better would not have fixed D-2, since the import would still fail with nothing for the
  operator to do but wait for a new release. Two findings from the fix are recorded in §10:
  the version was never a label (`_finding` gates the `acceptance` block on it, so adding a
  minor to `KNOWN_SCHEMA_VERSIONS` is what enables its new fields), and `str.isdigit` would
  have been a bypass — it answers True for non-ASCII digits and `int` parses them, so
  `"1.\u0661"` and `"\u00b9.2"` would have validated as `1.1` and `1.2`; the accepted
  characters are named literally and both spellings are pinned by test. The boundary paragraph
  in `DESIGN.md` §5 records the posture, and
  `tests/security/test_scan_report_import.py` carries R3's consumer half: the six-row matrix,
  the field-rule consequence, the malformed-version set and non-string versions.
  **Review found the first fix was half of one, and it was confirmed by measurement.**
  Accepting the extra `dimension_grades` key still left `_finding` rejecting any finding
  *tagged* with the new dimension — which is the only reason a producer adds one — so a
  report carrying both the grade and a `governance` finding was still rejected whole. The
  matrix missed it because its sample finding sat in an existing dimension: a fixture that
  exercises the *shape* of a change without its *purpose*, which is §10 D-1's lesson in a
  different costume. Such a finding is now **kept** under a consumer-owned sentinel —
  kept because silently dropping a security finding is worse than mislabelling it, and
  consumer-owned because the display must not become a channel for producer-chosen text.
  A malformed dimension (non-string, empty, oversized) is still fatal. **The same trap
  existed in four more enums and was, at this commit, deliberately left closed:** measured,
  an unknown finding `severity`, `overall_grade`, `servers[].grade` or `servers[].state` each
  rejected the whole report, so a producer adding one in a minor still broke every import.

  **The reason given for leaving them closed is SUPERSEDED, and is recorded here only as the
  reason that was given.** It ran: *those four are read as risk ordering, and an unknown
  severity shown under a sentinel reads as less urgent than `critical`, so a sentinel could
  cause a mis-triage a refusal cannot; a dimension is only a grouping label this consumer
  does not render.* **Both halves are false.** `finding_rows` puts `f.dimension` in a
  `Dimension` cell, so an unknown dimension is as visible as an unknown severity; and this
  consumer has **no severity ordering at all** — `_render_findings` sorts the severity filter
  alphabetically and shows counts in insertion order, so nothing ranks `critical` above
  `low` and a sentinel displaces nothing. The entry below widens all four, and the real
  hazard is **filter exclusion**, not mis-ranking. Nothing in this paragraph should be read
  as a live rationale.

  Also in this commit: §6.1's field table said the `dimension_grades` key set was **exactly**
  the four while §6.2 one section later said extras are accepted — §6.1 is the consumer's
  required-field contract, so an implementer following it would have rejected input the same
  document claimed to support. The row is corrected and two rows added for the per-finding
  fields.
- **Every closed value set the scan-report importer reads is now forward-compatible, on the
  owner's decision — so D-2's class is closed rather than narrowed.** A finding's `severity`,
  `overall_grade`, the `dimension_grades` values, `servers[].grade` and `servers[].state` join
  `dimension`: an unrecognised value is carried under a sentinel the consumer owns rather than
  the producer's string, and a **malformed** value (non-string, empty, oversized) is still
  fatal in every one of them — the *vocabulary* widened, never the accepted *shape*. The
  roster is `WIDENED_FIELDS`, which drives its own tests, so a field cannot join the list
  without being exercised. **The earlier argument for leaving them closed was partly wrong and
  is corrected rather than quietly dropped:** it claimed an unknown severity "reads as less
  urgent than `critical`", and the view has **no severity ranking** — the filter is
  `sorted(severity_counts)`, alphabetical, and the count table is insertion-ordered, so a
  sentinel displaces nothing. The real hazard is narrower and worse: **filter exclusion**, since
  an operator selecting `critical` and `high` does not select the sentinel, and a finding whose
  severity this build has never seen then sits silently outside their selection. So the
  widening ships with a signal, not bare: `ScanReport.unrecognized_fields` carries the sorted
  field paths that held an unknown value, and `dashboard/scan_report_view.py` warns naming
  them, with a **second warning specific to severity** because that is the one field where a
  filter can hide a finding. A widened field nobody is told about is a silent gap, not
  compatibility. **Residual, stated rather than implied:** an operator who does not read the
  warning is back in the position the closed sets protected them from — the cost of the
  decision, against which the signal buys presence of the information, not attention to it.
- **D-1 of the evidence contract is closed, and `docs/EVIDENCE_CONTRACT.md` §10 now says so.**
  `IRsoctierDT/IANUA-Broker#165` merged, routing both the manifest's `expect_tip_hash` and a
  chain record's `record_hash` through one normalizer, so the `sha256:`-prefixed spelling ATB
  actually writes and the bare-hex spelling the manifest documented compare equal. A correct
  ATB deployment grades clean end to end (`findings == []`) instead of High on either branch.
  The widening is of the *spelling* only — `sha512:`, a doubled prefix, a bare prefix and any
  wrong length stay refused, and a genuinely different digest still mismatches in both
  spellings. The merged contract had been left asserting the fix was "not yet merged" and
  that "D-1 is open", which is why this correction is a change to the record and not
  bookkeeping: the document is the authoritative cross-repository reference, so a false
  status line in it is a defect. §13's first two IANUA-Broker items are checked off, the
  second confirming that `broker.json`'s `schema_version` is validated against nothing —
  which is why adding that validation stays a **precondition** for v2 rather than a
  follow-up. **The generalizable lesson is recorded in §10 rather than left implicit:** the
  defect survived a green suite because the repository's own fixture put bare hex into
  `record_hash`, a shape the ATB never emits, so a fixture written from one side's assumption
  about the other agreed with itself and disagreed with production. That is the argument for
  §9's vectors being computed from the shipped implementations, and for §9.5 making an
  irreproducible vector a code defect rather than a stale vector. D-2 remains open with no
  fix proposed (R1 vs R2 is an owner decision), and ratification is still pending.

### Added
- **A drift gate on docstring cross-references: a `:func:`/`:data:`/`:class:` citation must name
  a symbol that exists (`tests/unit/test_docs_runbooks.py`).** The host file already gated the
  other half of what a document cites — a `docs/*.md` path — and nothing read the symbol half.
  Measured on this tree, 578 such references across 81 modules, of which **three dangled**:
  `scripts/run_pipeline.py:89`, `:169` and `scripts/run_collector.py:173` all said
  `:func:`_single_instance`` while the symbol has always been `single_instance`, imported two
  lines above one of them. All three are corrected in the same change, since the gate cannot
  land green over them.

  **The resolution rule is deliberately generous, and what that costs is stated rather than
  implied.** A reference resolves against builtins, any name the citing module binds at any
  depth, any top-level name bound in any tracked non-test module, a tracked module stem, or a
  tracked top-level package; a dotted reference is resolved on its **head** only, because
  following `a.b.c` through would mean importing `a` to check prose. So a typo that happens to
  match a symbol defined anywhere in the repository resolves, and so does a right head with a
  wrong tail. What it buys is **zero false positives on the shipped tree**, which is the
  property that decides whether a gate is obeyed or switched off — the failure mode the charter
  names in those terms, and the reason the scoping recommended *against* the `§`-reference half
  of the same idea (measured: 176 failures on a clean tree).

  Two narrowings were measured rather than assumed. Excluding function parameters and attribute
  stores from the per-module binding set costs **zero** false positives and removes two ways for
  a typo to resolve against something that is not the cited symbol, so the stricter form was
  free. Dropping the repo-wide index, by contrast, costs four (`AuditLogger`, `Ed25519Verifier`,
  `StoreError`, `to_dict` are genuine cross-module citations), so it is kept. The gate is driven
  against a planted dangling reference to show it is not vacuous, and it catches the
  `UNKNOWN_DIMENSION` dangler a rename left behind earlier in this release — the one historical
  defect of seven that the scoping predicted it would have caught, which is recorded as one and
  not three.

- **The cross-repository evidence contract (`docs/EVIDENCE_CONTRACT.md`), drafted against shipped
  code in all three repositories rather than from the backlog record.** IANUA, IANUA-Broker
  (`mcpscan`) and agent-trust-broker (ATB) exchange security evidence as files, and nothing
  described the exchange in one place; the 2026-10-09 research record ranked that drift as a
  medium risk and named this document as the mitigation. Three surfaces are pinned: the scan
  report JSON `mcpscan` writes and `dashboard/scan_reports.py` reads (shipped both sides), the
  `broker.json` posture manifest `mcpscan` reads (reader shipped, **no writer exists in ATB** —
  measured), and the canonical per-tool digest `mcpscan` owns and ATB must adopt. Test vectors
  are computed from the shipped implementations at `agent-trust-broker@85cf4d4` and
  `IANUA-Broker@2bfd3e0` on CPython 3.13.17, and §9.5 makes an irreproducible vector a code
  defect rather than a stale vector. **Two defects were found by measurement while drafting and
  are recorded before any fix.** *D-1:* ATB writes `record_hash` as `sha256:`-prefixed while
  `mcpscan` constrains `expect_tip_hash` to bare 64-hex and then compares it against the
  prefixed chain value, so copying the chain's value voids the evidence block
  (`BROKER-EVIDENCE-MISSING`, High) and stripping the prefix fails the comparison
  (`BROKER-EVIDENCE-MISMATCH`, High) — **no value passes both gates**, so a correct ATB
  deployment grades High either way. *D-2:* IANUA's importer validates `schema_version` against
  a closed `{1.0, 1.1}` set and `dimension_grades` by exact set equality, so a new dimension or
  any bump rejects the whole upload with a generic message — measured on all three variants —
  and IANUA-Broker's own `ATB_POSTURE_CHECK.md` §4 recommends exactly that change. The document
  also corrects the research record's predicted finding ids against the seven actually shipped,
  two of which would have been duplicates and one of which (`BROKER-HMAC-MISMATCH`) has no
  implementation because the reader performs no HMAC verification at all (measured). It carries
  no code: the v2 delta, the domain-separated auth envelope and `tool_map_digest` are labelled
  proposed, §13 is a ratification checklist, and §12.4 refuses in terms any reading of the
  contract as authorization for a network transport — every surface is a local file, and egress
  or a listener remains an `AGENTS.md` §5.1 boundary gate.
  **Automated review found three defects in the first revision and all three were confirmed**,
  which is the argument for writing the contract before building to it. Two were the same
  mistake the charter's own stage-7 amendment records — an absolute stated more broadly than
  the thing it protects. §7.3 promised a v2 file would stay parseable by a v1 reader, which
  contradicts §11's unknown-major rule, and because the shipped reader validates no
  `schema_version` and ignores unknown keys, a `2.0` manifest carrying a forged or absent
  `auth` tag would have been graded sound on its legacy enum fields; resolved fail-closed,
  with reader validation now a ratification **precondition** rather than a follow-up. §12.5
  forbade dereferencing any path in a file, which forbids the one `evidence.chain_path` read
  the tip binding depends on and that the shipped engine already performs — an implementation
  obeying it would have had to skip the chain check and leave the enums self-attested;
  narrowed to display-only labels plus a single licensed, bounded, symlink-refusing read, in
  the shape `collect/` already uses. The third was eight drifted cross-references in a
  document whose whole value is being precisely referenceable; every reference is now checked
  to resolve against a real heading.
- **A CI gate holds the append-only logs to growth against the merge base
  (`scripts/check_append_only_logs.py`).** `DESIGN.md` §11 and `docs/Changelog.md` are the
  logs `AGENTS.md` §2 step 8 exempts from the concurrent-session overlap rule, because
  nearly every branch conflicts with its base in both and the resolution is mechanical --
  which is exactly why nobody reads it. Five merges have resolved one of those conflicts by
  keeping a side and silently dropping the other's entries, and nothing in CI detected any
  of them: `697df79`, `76b3e96`, `0b7f4fb` (caught in review as #306), `0608b79a` (#313
  exists to restore it), and `2b3f6b6c`, found by this gate's own development -- it
  overwrote the §11 row recording the concurrent-session rules with its own row at the same
  date, so the row count held, and that row is absent from `DESIGN.md` and from every
  tracked markdown file to this day. The gate keys each entry by its title -- the Decision
  column of a §11 row, the bold lead-in of a changelog bullet -- so an in-place correction
  passes untouched while a vanished entry does not. A count was measured and rejected
  (#306's swap left both trees at 87 rows; a test pins the equal counts), as was line
  containment (15 of the 38 commits touching these files over 60 commits delete lines, one
  release promotion by 184). It compares against the merge base, not the base tip, so a
  branch merely behind its base is not flagged. A deliberate removal -- a "Known issues"
  entry whose issue is fixed, as #301 and #310 each did correctly -- is declared in
  `docs/log_removals.json` with a reason, which ships empty.
- **Every third-party GitHub Action now carries a committed review record
  (`security/third-party-actions.json`).** #305 accepted `danoszz/penthera` by reading its
  `action.yml` at a pinned SHA and enumerating nine properties — and nothing held that
  result afterwards. Measured on #314: Dependabot moved the pin two majors, 1.9.0 → 2.2.0,
  and the only objection came from the vendor's own `penthera-version` input. That is a
  courtesy, not a control: a vendor who drops it in a later release silently removes it.
  `tests/security/test_third_party_actions.py` now fails a pull request that pins a vendor
  action with no record, or whose pinned **major** has moved past the reviewed one. Patch and
  minor bumps pass deliberately, because actions are bumped daily and a rule firing on every
  patch gets switched off. The first-party owner list lives in the test module rather than the
  JSON, so a vendor cannot be exempted by editing the declaration file. Three of the four
  entries read `accepted_unreviewed` — `setup-uv`, `gitleaks-action` and `scorecard-action`
  predate the file and nobody has read them — because recording them as reviewed would assert
  what was never measured; the gate requires such an entry to claim nothing verified. Five
  plants each redden exactly their targeted test, including #314's own bump replayed.
  Residual: this proves review provenance, not that vendor code is benign — each record names
  the bundled scanner it did not audit.
- **Each review record now declares what actually executes, and the gate derives whether our
  SHA pin fixes it.** A 40-hex pin fixes `action.yml`; for a **Docker** action, `action.yml`
  names an image, so the pin does not fix the code that runs. Measured at the pinned SHAs:
  `danoszz/penthera` is `composite`; `gitleaks/gitleaks-action` and `astral-sh/setup-uv` are
  `node24`, the latter with a `post:` hook (`dist/save-cache/index.cjs`) that runs after the
  job with the same token and that nobody has read — a property the penthera record verifies
  the *absence* of, so it matters here; and `ossf/scorecard-action` is `runs.using: "docker"`
  with `image: "docker://ghcr.io/ossf/scorecard-action:v2.5.0"`, a **mutable tag**. Alone
  among the four, its executing code is not fixed by our pin: whoever can push that tag in
  `ghcr.io/ossf` chooses the container this repository runs, and no SHA pin, Dependabot bump
  or permissions gate can see a tag move. So every record carries an `execution` block, and
  `tests/security/test_third_party_actions.py` **derives** `pinned_by_sha` from the entrypoint
  and compares it with the declaration — a record cannot claim a pin it does not have — while
  a record with a gap must state it in `pin_gap`, and one without must not. Six plants each
  redden exactly their rule. **The same change fixes a bypass of the module's own reach:** it
  globbed `*.yml` only, so a vendor action added in `foo.yaml` was invisible to every test
  here (measured: the old glob does not see a planted `evilcorp/backdoor` in `sneaky.yaml`,
  the both-extension scan does, and the record gate goes red). `test_workflow_permissions.py`
  already read both spellings. Residual: the gap is upstream's image reference to close, not
  ours — this makes it enumerable and un-droppable, not closed; and a Dockerfile built from a
  pinned tree can still carry an unpinned `FROM`, which the derivation reads as sufficient
  because no offline test can read a vendor's Dockerfile.
- **A CI job re-resolves the one mutable image tag this repository depends on and fails
  before the dependent job runs (`scripts/check_action_image_digest.py`).** `ossf/scorecard-action`
  is a Docker action naming `docker://ghcr.io/ossf/scorecard-action:v2.5.0`, so our 40-hex
  `uses:` pin fixes `action.yaml` and not the container — and nothing could see a tag move,
  because the `uses:` SHA does not change and Dependabot never fires. The digest the tag
  resolved to is now committed beside the record
  (`sha256:1e1481c6…`, measured against `ghcr.io` on 2026-11-05 and confirmed to be a
  single-architecture manifest, so the pin is exact) and the `image-pin` job re-resolves it.
  **It is a separate job the `analysis` job `needs:`, not a step**, because a Docker action's
  image is pulled during job *preparation* — measured in `actions/runner`'s
  `ActionManager.PrepareRepositoryActionAsync`, where the image goes into `state.ImagesToPull`
  before any step executes — so an in-job check would report on an image already pulled. A
  **moved tag exits 1 and "could not determine" exits 2**, kept distinct so a registry outage
  cannot read as an attack or vice versa, and both stop the dependent job. Registries are an
  allow-list in the script rather than a value from the record, so a record pointing at a new
  registry is refused rather than contacted. Five plants measured: a wrong digest exits 1; a
  missing one, an undeclared registry and a reference with a port each exit 2; an already
  digest-pinned reference reports nothing to check. 28 unit tests drive it offline with a
  stub resolver, and the networked form was run against the live registry. **This detects, it
  does not prevent** — the record keeps `pinned_by_sha: false` and keeps its `pin_gap`. A fork
  pinning the image by digest would close it outright and was refused: it costs a repository
  to maintain and ends Dependabot coverage for the action, trading a tag-move risk for a
  staleness risk. Residual: a tag that moves and moves back between runs is invisible, and the
  check trusts TLS to `ghcr.io` — a TLS-terminating proxy could lie about the digest, which is
  why it runs in CI where none is configured.
- **The last three third-party actions were read at their pinned SHAs, so all four review
  records now read `reviewed`.** `gitleaks-action`, `setup-uv` and `scorecard-action`
  predated `security/third-party-actions.json` and carried `accepted_unreviewed` — pinned and
  bounded, but unread. **This is provenance, not a safety claim:** every record names what was
  not read, and for all four that includes the bundle or image the action actually executes.
  Three findings came out of it, each recorded rather than fixed because each is an owner
  decision. **(1)** `gitleaks-action` is **proprietary** — its `action.yml` header reads
  `Copyright © 2022 Gitleaks LLC - All Rights Reserved` under a commercial EULA, where
  `gitleaks` the scanner is MIT — and per its own README a licence key is required for
  *organization*-owned repositories and not for user accounts, so moving this repository under
  a GitHub organization breaks the required secret-scanning check until one is obtained. It
  also declares **no `inputs:` at all**, so nothing can reach it through `with:`, and the
  security job grants only `contents: read` and `pull-requests: read`, so the token it is
  handed cannot perform the PR commenting its README describes. **(2)** `setup-uv` is passed
  **no inputs at all**, so all 27 defaults apply: `download-from-astral-mirror` is `"true"`
  and `checksum` is unset, so this repository pins no checksum for the `uv` binary that then
  resolves and installs its whole dependency tree. Its `post:` hook
  (`dist/save-cache/index.cjs`, `post-if: success()`) runs after the job with the same token
  and is unread — a property the penthera record verifies the *absence* of. **(3)**
  `scorecard-action`'s two token inputs both default to `${{ github.token }}`, and a workflow
  token is job-scoped, so the container receives a token carrying the `security-events: write`
  that exists for the *separate* `upload-sarif` step. Narrowing that means splitting the job,
  which is a workflow change with its own boundary test rather than part of a review. Teeth:
  four plants each redden exactly their rule (a reviewed record dropping its limits, its
  reference, or thinning its claims; and a record claiming properties while unreviewed).
  **Promoting the last unreviewed entry made the `accepted_unreviewed` rules vacuous on the
  shipped record**, so that rule is now a callable function driven against planted records —
  a conditional guard with nothing to iterate is proven by absence, which is not proof.
- **`uv` is pinned to an exact version with a checksum sourced from a different origin than
  the download, closing the third #324 finding — which was right about the observation and
  wrong about the conclusion.** #324 recorded that `setup-uv` is passed no inputs and so pins
  no `checksum`, leaving whether anything verified the download unread. Measured since: the
  action **does** validate by default, in a priority order read from
  `src/download/checksum/checksum.ts` — a user checksum, then its own bundled table, then the
  manifest's — and with none of the three it *"returns without validating"*. The bundled table
  (`known-checksums.json`) holds **5630** entries topping out at uv **0.13.6**, while CI's own
  log showed `"Could not determine uv version … Falling back to latest"` and installed
  **0.13.7**. So the gap was never "no verification": **`latest` plus a bundle that necessarily
  lags new uv releases lands outside the bundled set on every release**, leaving an expected
  hash served by `releases.astral.sh` — the same host that served the artifact
  (`"Downloading uv from https://releases.astral.sh/…/0.13.7/…"`) — or, with no manifest hash,
  nothing. Both halves are closed together, and neither input works alone: `version: "0.13.7"`
  fixes what a hash can describe, and `checksum:` carries the sha256 published by **github.com**
  for `uv-x86_64-unknown-linux-gnu.tar.gz`, so CI verifies an Astral-served artifact against a
  GitHub-published hash **on every run** — stronger than a one-off manual comparison, and the
  same cross-origin shape as the scorecard image-digest check. The hash covers the *archive*,
  measured in `src/download/download-version.ts` where `validateChecksum` receives
  `downloadPath` before `tc.extractTar`. `tests/security/test_uv_toolchain_pin.py` fails if
  either input is dropped, if the version stops being exact, or if the checksum is not
  lowercase 64-hex — eleven plants, each caught. **One control was deliberately widened:**
  `ALLOWED_FOREIGN_OWNERS` in `tests/unit/test_github_config_placeholders.py` went from empty
  to `{"astral-sh"}`, because the checksum's provenance URL *is* the audit trail and deleting
  it to satisfy that gate would remove the only thing making the pin checkable; measured, the
  gate still reddens on a wrong slug for this repository. **Residuals:** Dependabot bumps an
  action's ref and never its input values, so this pin is maintained by hand and will go stale
  silently; one checksum is correct only because the job is single-platform (`ubuntu-latest`,
  no matrix); and the review is of `src/`, while the artifact that runs is the `dist/` bundle.
- **The Scorecard SARIF upload moved to its own job, so the scorecard container no longer
  receives a write it never uses.** #324 recorded this and could not fix it in place, because
  **a workflow token is job-scoped, not step-scoped**: while the upload shared a job with the
  analysis, that job's `security-events: write` was handed to the container through two inputs
  that default to `${{ github.token }}` — `repo_token` and `internal_default_token`, read in
  `action.yaml` at the pinned SHA — and because `ossf/scorecard-action` is a **Docker** action
  whose image our 40-hex pin does not fix (see #323), that write reached code this repository
  cannot read. Least privilege was therefore not expressible inside one job, which is why the
  fix is a job boundary and not a permissions edit. `analysis` now holds **no write at all**
  and runs the vendor action; a new `code-scanning` job holds the only write and runs **only**
  `actions/*` and `github/codeql-action/*`; the SARIF crosses between them as a run artifact,
  which makes that artifact's retention a functional bound rather than housekeeping.
  `tests/security/test_scorecard_boundary.py` asserts the split in **both** directions — no
  write in a job that runs a vendor action, and no vendor action in a job that holds a write —
  because the second is the easier mistake to make: adding a step to an existing job looks
  smaller than adding a job. Five plants measured, each reddening its own rule: the write put
  back on `analysis`, a vendor action inserted into the write-holding job, the two jobs
  re-merged, `persist-credentials` flipped on the new checkout, and the new job deleted. The
  write grant also moved in `test_workflow_permissions.py`'s declared allow-list, which is
  what caught the new grant in the first place. **What this buys is narrow and is recorded
  narrowly:** the write-capable token is now only ever handed to first-party code. It does
  **not** make the SARIF trustworthy — that file is still produced by the unreviewed image and
  uploaded verbatim, so the change is who holds the write, not what is written. The
  mutable-tag gap is untouched and still upstream's to close.
- **Penthera offline security review on pull requests (`.github/workflows/penthera.yml`).** A
  third-party composite action (`danoszz/penthera`, MIT) posts a dependency capability diff as one
  PR comment and uploads SARIF to Code scanning. It reads this repository's real lockfile rather
  than nothing: `uv.lock` is a first-class format for it, alongside poetry/pdm/Pipfile/requirements
  (`src/cli/detect.js`, with its own `tests/deps-python.test.js` suite). The vendor's Marketplace
  snippet was not pasted as given — it offered the floating tag `@v1.9.0`, and it is not even valid
  YAML, since `name: Penthera: Cyber Security Agent` carries an unquoted `": "` in a plain scalar
  (measured: `yaml.safe_load` raises `ScannerError: mapping values are not allowed here`). Pasting
  it is the shape of #232 exactly. The pin is the commit that tag names,
  `3707f0f71571488268f9f1995389c134f2025cc4`, resolved with `git ls-remote --tags`; both it and
  `actions/setup-node@v7.1.0` are lightweight tags, so the SHA beside the tag *is* the commit and
  there is no `^{}` row to mistake for it. `action.yml` at that commit is byte-identical to the
  `main` copy that was reviewed (`git diff v1.9.0 HEAD -- action.yml`), so the review applies to
  the ref that actually runs, and `penthera-version: "1.9.0"` makes the action fail closed if the
  ref is ever re-pointed at another version. Node is pinned via `setup-node` rather than inherited
  from the runner image, because the action refuses to run below Node 22. Report-only
  (`fail-on: none`) and deliberately **not** one of §8's required checks, so a false positive in
  the tool's first weeks here cannot wedge the pipeline; `fail-on: high` is the documented
  escalation.
- **Why a third-party action was acceptable here at all.** Read at the pinned SHA, not assumed: it
  is a composite action with no Docker image, no JavaScript entrypoint and no `pre:`/`post:` hook;
  inputs reach the shell only through `env:`, never `${{ }}` interpolation; `base-ref` is validated
  against a character allow-list refusing a leading `-` and `..`, with `--end-of-options` on every
  git call; Penthera always runs from the action's own checkout and never installs itself from npm;
  its nested `github/codeql-action/upload-sarif` is itself SHA-pinned; and
  `scripts/action/comment.mjs` drives `gh api` against `repos/$GITHUB_REPOSITORY/issues/...` and no
  external endpoint. 55 stars and 717 commits at review time — a small project, so the SHA pin, the
  version assertion, the two write permissions and the security tests are what make it acceptable,
  not its popularity.
- **`mode: scan` is structurally excluded, and `mode: agents` is gated pending a §5.1 decision.**
  The action's third mode takes a `url` and sends requests to it; §5 forbids accessing third-party
  systems without documented authorization and IANUA declares no such target, so no job sets it and
  a security test refuses both the mode and a stray `url` input. `mode: agents` would audit exactly
  the surface §5 cares about most here (`CLAUDE.md`, `AGENTS.md`, `mcp/`, `agents/`), but `yaml` is
  the action's one runtime dependency and upstream does not vendor `node_modules`, so the step runs
  `npm ci --omit=dev --ignore-scripts --no-audit --no-fund` against **https://registry.npmjs.org**.
  That is a §5.1 external-network action requiring human approval with the URL shown in full, so
  the job is written, reviewed and pinned but runs only on an explicit manual dispatch. The fetch
  is bounded and integrity-checked (the action's committed `package-lock.json`, 145 integrity
  hashes over 146 packages, install scripts disabled) and comparable in kind to the hash-pinned
  PyPI installs CI already performs — but it is a second package registry on CI's egress surface,
  and that is the owner's call, not a default.
- **`tests/security/test_penthera_boundary.py` pins the boundary, not the prose.** Seven assertions:
  no `scan` mode and no `url` input; the agent-config audit unreachable without a manual dispatch;
  every action pinned to a full 40-character SHA; the pin's `# v…` comment and `penthera-version`
  in step; a read-only default permission block with no job write beyond `pull-requests` and
  `security-events` and no `id-token`; no checkout persisting credentials; and `fail-on` explicitly
  `none`. Placed under `tests/security/` deliberately, per the correction review already made on
  `test_scorecard_boundary.py` — §6 scopes the independent Security pass there, so boundary
  assertions living only under `tests/unit/` are invisible to the one pass meant to read them.
  Each assertion was proven to discriminate by planting the violation it forbids: `mode: scan`
  plus a `url`, a floating tag, an ungated npm egress, `contents: write`, `id-token: write`, a
  dropped `persist-credentials`, and a version/pin drift each turn the suite red, and the workflow
  is byte-identical to its backup afterward. One of those plants initially "passed" because the
  `sed` that was meant to inject it used the wrong indentation and never landed — recorded because
  a planted violation that does not land looks exactly like a check that works.
- **A first-visit welcome on the Pages site (`docs/index.html`).** A visitor arriving for the
  first time gets a card naming what IANUA is and four ways in (capabilities, quickstart, live
  status, source); a returning one gets a slim, self-dismissing note instead. New-versus-returning
  is decided by one versioned `localStorage` key in the visitor's own browser, which is the whole
  of the "visitor database": Pages is static hosting, so there is no server side to hold one, and
  storing an identifier anywhere else would be personal data needing a notice and a lawful basis.
  The card says so on screen — no cookies, no analytics, no request — and
  `tests/unit/test_welcome_banner.py` enforces that sentence, failing on a planted `fetch(`
  (measured). Both elements ship `hidden`, so with JavaScript off the page is unchanged. The
  dialog is a real one: `role="dialog"`, `aria-modal`, labelled, focus moved in and trapped,
  Escape and backdrop close, focus restored, `prefers-reduced-motion` respected. The stored record
  is untrusted input — every Pages site under one github.io account shares an origin — so it is
  parsed defensively, the count is clamped to an integer, the date is matched against a literal
  pattern, and both render through `textContent`. Blocked site data and an exhausted quota throw
  on write rather than returning null, so the storage probe is a write and falls back
  `localStorage` → `sessionStorage` → greet once per page load. No dependency, no external script.
  Measured by driving the real page in Chromium: 20 checks covering first visit, return visit, a
  second visitor, a malformed record, a hostile stored value, and storage blocked outright.
- **Coverage-guided fuzzing with Atheris (`tests/fuzz/`, `.github/workflows/fuzz.yml`).** There
  are four targets, one for each surface that parses untrusted bytes: `ingest.normalize` on the
  bytes `collect/` feeds it, `ingest.keyvalue.decode`, the egress address and port checks, and
  `NormalizedEvent.from_dict`, the only reader of a stored projection. Each asserts what its
  module already documents, such as bounded output, determinism, the store's read-back round
  trip and the egress refusals. Each fails through an explicit `AssertionError`, so `-O` cannot
  disable it. CI fuzzes each target for one minute on a pull request or push that touches what it
  imports, and for ten minutes weekly. The job installs Atheris alone, hash-pinned from
  `requirements.lock`, and holds no write permission or secret.
  `tests/fuzz/test_fuzz_corpus.py` replays every seed through the same targets on every platform.
  It plants one violation per target to show the checks can fail, and pins four things: the
  runner's instrumentation, the CI matrix, the path filters against the targets' real import
  graph, and the platform marker. Measured with the workflow's own scripts over 60 seconds per
  target: 1.8M, 1.2M, 135k and 7.2M inputs, and no finding. A planted check fell inside the
  minute, exited 77, and left a reproducer that the documented command replays. OpenSSF
  Scorecard's Fuzzing check detects Python fuzzing by `import atheris`, which the runner has.
- **Atheris 3.1.0 is a new dependency, in a `[fuzz]` extra.** It is Apache-2.0 and maintained
  by Google. It ships manylinux x86_64 wheels for CPython 3.12 to 3.14 only and no sdist, so the
  extra carries a marker that keeps it off macOS, Windows and Python 3.11, where installing it
  would fail. It is not in `[dev]`, because the wheel is about 37 MB. `uv.lock`, the derived locks
  and the SBOM are regenerated: 136 Python components, and `pip-audit` reports none vulnerable.
  Dependabot groups it with the dev toolchain.

### Changed
- **`AGENTS.md` §8's branch-protection list is now a requirement rather than a
  recommendation, with the settings measured as unset tabulated in it.** That word is why the
  list and the repository's actual settings were never reconciled — a recommendation cannot
  drift, so nobody checked. The OpenSSF Scorecard `Branch-Protection` check scores 3 at High
  severity. `main` is protected, so this is an incomplete configuration, and the rows are not
  equal: bypass-for-administrators being off makes every other row advisory; Code Owners
  review being off means `.github/CODEOWNERS` only *requests* a reviewer, so §8's own
  requirement of a human review on `agents/`, `mcp/`, `infra/` and §5 boundaries was
  unenforced while the charter asserted it; and up-to-date branches being off was measured
  the same day by #315 and #318 going stale and #310 merging behind `main`. Two of
  Scorecard's four warnings are recorded as its own blind spots — the codeowners one is a
  data-access limit and the file is present, and the pull-request one Scorecard itself
  qualifies with "or we don't have data" — because an agent told to fix a blind spot would
  edit this tree to satisfy a scanner. A ruleset is specified rather than classic protection,
  since rulesets are publicly readable and that closes the fourth blind spot; the up-to-date
  requirement is pointed at a merge queue rather than the raw checkbox, because daily action
  bumps against an eight-minute pipeline would otherwise invalidate every open pull request on
  every merge. Residual: nothing in CI verifies these settings, so the table is a dated
  measurement and not a gate — closing that needs a PAT with `admin:read`, which is the
  owner's §5.1 call. No agent can set any of it, and the section now says so.
  **Three of its rows cannot be satisfied by one maintainer, and the first version of this
  section mandated two of them.** It specified "one approval; require review from Code
  Owners", which deadlocks the repository on its first pull request: **GitHub never permits
  an author to approve their own pull request**, so an owner with full admin cannot satisfy
  it. Measured on this very change — with the ruleset configured as written, the owner's
  review on #319 came back `state: COMMENTED`, the Approve control disabled with "Can not
  approve your own pull request", and the pull request sat at `mergeable_state: blocked`
  with no action available on it. Require review from Code Owners fails identically
  (`CODEOWNERS` names the owner for `*`), as does require approval of the most recent
  reviewable push. So required approvals is specified as `0` while there is one maintainer,
  and the correction is explicitly **not** a bypass actor, a second owner-held account or an
  auto-approving app — each raises the Scorecard tier while removing the control it scores,
  and the first reintroduces the bypass warning this table calls the one to fix first.
  Approvals at `0` is what makes keeping that row on affordable. Residual: Scorecard's upper
  Branch-Protection tiers require an approving review, so a solo repository cannot reach the
  top band however it is configured; the condition that changes this is a second human with
  write access, which is recorded as the trigger to revisit rather than left implicit.
- **`danoszz/penthera` moves to 2.2.0, accepted by the owner after a review at the pinned
  commit.** Both pins and both `penthera-version` inputs go to 2.2.0
  (`a9bbcab41d7c016d6cd333c7e50b2cf76f0b7a09`), and `security/third-party-actions.json` records
  the review rather than leaving it in a commit message. A two-major jump on an action that runs
  over this repository with a token, so it is a §5 decision and is recorded as one. Verified at
  that commit, not at upstream's `main`: the tag resolves there; still composite with no Docker
  image, JS entrypoint or `pre:`/`post:` hook; inputs still reach the shell only via `env:`;
  `base-ref` still allow-listed and now also refusing `..` ranges; `--end-of-options` on both git
  calls; the nested `upload-sarif` SHA-pinned; the comment script's API calls all scoped to this
  repository's issues; `mode: deps` still fetching from no package registry; and still exactly one
  runtime dependency. The behaviour change is fail-closed — the action now exits 2 when it wrote no
  report instead of passing silently — which with `fail-on: none` on a non-required job makes it
  noisier rather than more powerful. Not reviewed, and said so: the bundled scanner, which #305 did
  not audit either. `tests/security/test_third_party_actions.py` was red on this change before the
  record was updated and green after, which is #318's gate catching exactly the case it was built
  for. #314 proposed this bundled with a setup-uv patch and was closed unmerged; #316 has since put
  majors on their own pull request.
- **Major GitHub Actions bumps leave the `actions-all` Dependabot group, so each arrives as
  its own pull request.** Measured on #314: one group pull request carried
  `astral-sh/setup-uv` 10.3.2 → 10.3.3 (patch) together with `danoszz/penthera` 1.9.0 →
  2.2.0 (major). The auto-merge gate held — `fetch-metadata` reported the group's
  `update-type` as `version-update:semver-major`, so the enable step skipped and auto-merge
  was never armed — but it could not unbundle the PR, leaving a routine first-party patch
  blocked behind a third-party major that needs a §5 boundary review, in a pull request that
  cannot be split without Dependabot abandoning it. `update-types: [minor, patch]` on the
  group makes `dependabot.yml`'s own header promise ("majors still wait for a human")
  structural instead of a property of the workflow downstream; the workflow's major check
  stays as the second layer. `tests/unit/test_dependabot_grouping.py` pins that the group
  admits exactly minor and patch, driven against two plants. The cost is a few more pull
  requests in a busy week, which is the trade for not bundling a vendor major with a patch.
- **An event's excerpt keeps non-ASCII text as written, so every indicator it yields is a
  substring of it. This changes `event_id` for any record with non-ASCII text in a modelled
  field.** `ingest/normalize.py` rendered `raw_excerpt` with `json.dumps`, whose default is
  `ensure_ascii=True`. An unclaimed record's indicator `https://café.example/x` was
  extracted as written and retained as `https://caf\u00e9.example/x`, so it was not in the
  evidence it came from. Each escaped character also spent six of the excerpt's 4,096
  characters, or twelve outside the BMP. Measured: a modelled field of 2,048 `é` kept 681
  of them and now keeps all 2,048. The excerpt and the leaf fragments it is searched for share
  one encoder, because with only the excerpt changed the search stopped at the first
  non-ASCII value and extracted no indicator in it or after it (measured). The store's
  `canonical_json` already kept Unicode as written, so the stored projection no longer holds
  the excerpt's escape escaped a second time. Format characters such as U+202E are written
  as themselves, as they already were in the typed fields, and are escaped where they are
  printed (`scripts/_terminal.printable`). The fuzz target's escaped-form allowance is gone.
  `tests/security/test_ingest_unicode.py` pins the rendering, the budget and the encoder
  pairing. **Action for operators:** the owner accepted the one-time id change instead of a
  `SCHEMA_VERSION` bump, which would make every existing store and backup refuse to open.
  Rows stored before this release stay readable and still verify. A restore
  (`docs/RESTORE.md` step 5) or a re-collection (`docs/RETENTION.md`) that re-reads a log
  line an earlier build stored stores it again if a modelled field holds non-ASCII text.
  Measured across the two builds: two lines re-read, the ASCII one deduplicated, the other
  stored a second time. ASCII-only events still deduplicate, a second re-read by this build
  stores nothing, and a line that has rotated out of its source cannot be re-read. The
  committed fixtures are all ASCII, so no committed id or digest changes (0 of 15 on either
  path). An unclaimed record's projection stays under the store's 64 KiB ceiling: about
  50 KiB at most by its per-field bounds, and 46,668 bytes on a record built to fill them.

### Fixed
- **The MCP stdio transport answers a malformed line with a JSON-RPC error and keeps reading,
  as its docstring said it did.** Measured on `2090519`, five lines ended `serve()`: a
  `tools/call` whose `params` was `1` or `"x"` and a top-level `[]` raised `AttributeError`, an
  id of 5,000 digits raised `ValueError` (the int-digit limit), and 100,000 open brackets raised
  `RecursionError`. A message that is not an object is now `-32600`, a `params` that is not an
  object is `-32602`, and a `ValueError` or `RecursionError` from `json.loads` is `-32700`, each
  with `id: null` where no id can be read. Three more cases of the same defect go with them.
  Under a strict stdin decoder (`PYTHONIOENCODING=utf-8:strict`, which is what an `en_US.UTF-8`
  locale gives), one invalid byte raised `UnicodeDecodeError` out of the loop at exit 1, and the
  valid request read before it in the same chunk was never answered. `main()` now reads bytes and
  decodes each line with `surrogateescape`, so only that line is refused, as `-32700`. An id that
  is not a string, number or null (`true`, `{}`, `1e400`) was echoed back, and `1e400` came back
  as `Infinity`, which is not JSON. Such an id is now `-32600` with `id: null`. `NaN`, `Infinity`
  and `-Infinity`, which `json.loads` accepts and JSON does not, are now `-32700`. A `params` of
  `null` or `[]` was already `-32602` and keeps that code, with the message `'params' must be an
  object`. `tests/security/test_mcp_transport_hardening.py` covers the five measured lines, a
  valid request after each, the entrypoint under strict decoding, and a Hypothesis property over
  generated messages. `tests/fuzz/targets.py` gains a `transport` target: one line through
  `serve()`, nothing may raise, a request is answered exactly once with one strict-JSON line, and
  the id is the request's own or null. `fuzz.yml` runs it, and its path filters now cover `mcp/`
  and `agents/tools/`. Measured with the workflow's own command, 60 seconds: 311,202 inputs and
  no finding. Its seeds carry the crash shapes, so reverting the `params` check fails the replay
  at once, while 60 seconds of mutation from the well-formed seeds alone did not find it again.
  Recorded, not fixed: a line is read whole, whatever its length. A
  notification to `initialize`, `tools/list` or `tools/call` is still answered, though JSON-RPC
  says a notification gets no reply, and a `tools/call` sent as one still runs the tool. A tool
  whose output `json.dumps` cannot encode would still end the loop; the default registry's one
  tool cannot return such output.
- **Three loaders now raise only the error type their docstrings promise, so a caller that
  handles that type refuses cleanly instead of crashing.** Measured on 3.11, 3.12 and 3.13
  before the fix. `EgressAllowlist.load` let four inputs past `EgressAllowlistError`: invalid
  UTF-8 (`UnicodeDecodeError`), 100,000 nested brackets (`RecursionError`), a 5000-digit
  integer (a bare `ValueError`), and a path with an embedded NUL (`ValueError` from `open()`).
  `collect.declare` let a path the filesystem would not examine past `SourceError`. That was
  ENAMETOOLONG for a 5000-byte path or a 300-byte component, and EACCES for a log under a
  directory the collector's user may not search. `collect.load_offsets` let a depth-bombed
  offsets file past `OffsetError` as `RecursionError`, which neither caller catches, so
  `scripts/run_collector.py` and the SLO monitor's `collection-pending` measurement both died
  with a traceback. All three already failed closed, so nothing was bypassed. Each refusal
  names the file and quotes none of its content; for invalid UTF-8 that means the reason and
  byte offset, not the decoder's text, which quotes the byte. The collector's exit codes are
  unchanged: 2 for an undeclarable source, 1 for unusable offsets.
  `tests/security/test_loader_error_contracts.py` pins each input, every filesystem probe in
  `declare`, both callers, a sweep across the parser's depth limit, and a Hypothesis property
  over arbitrary bytes. Another fuzz target, `allowlist`, loads each input as a whole allow-list
  file and fails on anything but `EgressAllowlistError`, with the three escaping shapes among its
  seeds, so `tests/fuzz/targets.py` no longer lists that contract as one it cannot assert. It is a
  target of its own because the file round trip took the egress target from 24.6k inputs a second
  to 3.0k (measured), which would have cost the address checks most of their fuzzing budget.
  **Residual:** on 3.14, pathlib's predicates swallow every `OSError`, so there an unsearchable
  source is refused as "does not exist" rather than "cannot be examined". It is still a
  `SourceError`.
- **A broken offsets path is refused instead of read as "never collected", so the collector no
  longer restarts every source from byte zero without saying so.** `collect.load_offsets` asked
  `path.exists()` before reading, and `exists()` answers False for *any* error it meets, not only
  for ENOENT — so a path that could not be examined was indistinguishable from one that had never
  been written. #300 recorded this as a 3.14 residual. **It was not 3.14-only:** measured on
  CPython 3.13.17, an offsets path whose parent is a regular file (ENOTDIR, errno 20), one that is
  a symlink loop (ELOOP, errno 40), and one holding an embedded NUL each returned `{}` on the
  current interpreter. On 3.14, where pathlib's predicates swallow every `OSError`, an offsets
  file the process may not read joins them; through 3.13 that one case raised a bare
  `PermissionError` instead. The read now happens first and only `FileNotFoundError` answers `{}`;
  every other failure raises `OffsetError`, cause-chained. Both callers already handled that type,
  so `scripts/run_collector.py` exits 1 and leaves the file for inspection, and the SLO monitor's
  `collection-pending` measurement grades UNKNOWN — which is what `sli/indicators.py` already
  documented for a file whose position is lost rather than absent. **The cost, stated because it
  is a behaviour change:** a mistyped `--root` whose `data/collect` is a regular file now exits 1
  rather than starting clean. A genuine first run is unaffected, both when the file is missing
  from an existing directory and when the whole tree has yet to be made.
- **An offsets file that is not valid UTF-8 no longer carries one of its bytes in the refusal.**
  The type was already right — `UnicodeDecodeError` is a `ValueError`, which the old clause
  caught — but the message interpolated the decoder's text, which quotes the offending byte
  (measured: `can't decode byte 0xff in position 28`). It now names the reason and the offset and
  nothing else, the same treatment `EgressAllowlist.load` gives invalid UTF-8.
  `tests/security/test_loader_error_contracts.py` gains five tests: one per broken-path regime,
  the invalid-UTF-8 refusal, an EACCES case that skips where DAC is bypassed, and a control
  asserting a genuine first run still reads as `{}`. On the unfixed loader four of them fail and
  the control passes.
- **`collect.declare` refuses a symlink loop at `resolve()` instead of raising `RuntimeError`.**
  `Path.resolve()` reports a loop with a `RuntimeError` carrying no errno, so `declare`'s
  `except OSError` never saw it and the function could return neither a `Source` nor a
  `SourceError`. Measured across the whole of `requires-python`: `RuntimeError` on CPython
  3.11.15 and 3.12.13, while on 3.13.17 a non-strict resolve tolerates a loop and returns the
  path unchanged, so the clause is inert there. Only the `resolve()` call is wrapped, and
  `RecursionError` and `NotImplementedError` — both `RuntimeError` subclasses, neither meaning
  "symlink loop" — are re-raised ahead of it, which is the objection that left this unfixed in
  #300. Reachable in production only by a race, since a loop present at declare time is refused
  earlier: measured on all three interpreters, a loop at the final component is caught by the
  symlink refusal and a loop in an ancestor by "does not exist".
- **Neither loader reads an unbounded file any more.** `collect.load_offsets` and
  `EgressAllowlist.load` both called `read_text` with no ceiling, so a sufficiently large file
  was a `MemoryError` — not the empty mapping, and not the error type either loader documents.
  Each now reads one byte past its ceiling from an open handle and refuses if it got that far,
  which needs no `stat()` and so cannot be raced by a writer, and each decodes the bytes itself
  afterwards: because the read asked for one byte more than it accepts, a file that passes is
  whole and cannot be cut mid-character. The ceilings are measured, not guessed —
  `MAX_OFFSETS_BYTES` is 4 MiB against 184 bytes per source, room for roughly 22,700 declared
  sources where every source is typed on a command line by a human; `MAX_ALLOWLIST_BYTES` is
  1 MiB against about 150 bytes per host, where the shipped file is 34 bytes and 64 hosts is
  under 10 KB. Both bounds are inclusive, and the refusals state the ceiling and nothing
  measured from the file. Five planted regressions each turned exactly the targeted tests red,
  including a bare `except RuntimeError` with no re-raise, which reddens both of the tests that
  hold `RecursionError` and `NotImplementedError` propagating.
  **Still open, unchanged:** `declare`'s "does not exist" wording for an unsearchable or
  over-long source on 3.14, where pathlib's predicates swallow every `OSError`. Precise wording
  needs an explicit `lstat()` before the predicates, which would also change the ENOTDIR and
  ELOOP messages on every version.

### Security
- **One ingested record can no longer stop a collector source.** The store refuses a
  projection past 64 KiB, `append_many` refuses the whole batch over one such event, and the
  collector advances a source only once its batch is stored. `ingest` bounded each field but not
  their sum, so one record could hold a source's offset for good, and no later line of that log
  was ever stored. Anyone who could get one such record logged, a phishing mail with many long
  URLs for example, could blind that source. Measured on `2c92e3f`: a 61,670-byte Defender line
  with thirty 2,000-character URLs, under `collect/`'s 64 KiB line cap, projected to 66,729
  bytes, and three passes over a three-line log each stored 0 of 3 at exit 1. A 65,168-byte line
  with 32 long recipients did the same. The owner chose two layers:
  - **`ingest` fits every event under the ceiling** (`ingest.schema.fit_projection`, applied by
    `normalize` on every path and by `NormalizedEvent.bounded()`). It finds the largest cap `L`
    for which cutting every string longer than `L` characters to `L` fits. Short values such as
    addresses, hashes and host names are never touched, every list entry is kept (shortened), and
    observables longer than `L` are dropped whole, because a cut indicator is a false join key.
    Padding the other URLs therefore cannot push a malicious one out. A note names the cap and
    every field cut, and `parse_status` drops to `partial`. An event already within the ceiling
    is returned unchanged, so no stored `event_id` changes. Measured: the 30-URL line fits at
    `L` = 1996 with all 30 URLs kept, and the worst case, every field at its bound in four-byte
    characters (2.35 MB), at 73 in about 12 ms. `MAX_PROJECTION_BYTES` and `canonical_json` now
    have one definition, in `ingest/schema.py`, and `store.schema` re-exports both.
  - **The collector stores a placeholder for an event the store still refuses**, through a new
    opt-in `stand_in` on `EventStore.append_many`, so a refusal nobody has listed yet cannot stall
    a source either. The placeholder carries `source_type`, a known `vendor`, the refusal's
    exception type and a sha256 of the refused projection, and nothing the record supplied. It is
    counted as `events_refused` in the JSON report and in the audit record, and warned about on
    stderr. The pass exits 0, as it does for a truncated line. The record stays in the source log.
    The lone-surrogate refusal that motivated this second layer is itself fixed upstream (#301,
    merged as `2141dfd`), which replaces every surrogate in `ingest._coerce.text`; the placeholder
    remains for any refusal not yet listed.

  `tests/security/test_projection_ceiling.py` covers the measured lines end to end through the
  collector, a property over every parser family and one over arbitrary events, the
  unchanged-event guarantee, the evasion case and the placeholder. Four planted regressions each
  turn targeted tests red. `tests/fuzz/targets.py` asserts the ceiling in
  `one_input_normalize`.
- **The stage 7 peer-health listener gains connection-level bounds, before any listener code
  exists (`AGENTS.md` §5, `DESIGN.md` §5 boundary 15 and §11).** The amendment's audit-write
  bound covers request *floods*, which is the path that carries a key. The opposite attack
  needs no key, no valid MAC and no nonce — the connection never reaches verification, so it
  writes no audit entry and is invisible to exactly the logging that bound added to make
  probing detectable. It is the fourth defect the amendment told the next reviewer to expect,
  and it is that pattern one step out: a bound placed where the key is. Measured on CPython
  3.13.17 and identically on 3.11.17 and 3.12.3, so no per-patch re-measurement is owed:
  `HTTPServer` is not threading, `BaseHTTPRequestHandler.timeout` is `None` and
  `TCPServer.request_queue_size` is `5`. **One socket that connects and sends nothing denied a
  legitimate `GET /health`** on all three — one, not the six the backlog suggests, which only
  decides when connecting starts to fail. Service returned the instant the socket closed. Each
  half of the fix fails differently alone: a finite `timeout` on the serial server left a
  queue (six held connections delayed a request 5.71 s, twelve delayed it 6.59 s, bounded by
  `timeout × (request_queue_size + 1)`), and `ThreadingHTTPServer` alone leaked one thread per
  connection with no ceiling (50, 200 and 500 connections parked 50, 200 and 500 threads and
  1,280, 3,836 and 7,928 KiB of RSS). So: threading with a declared worker cap that refuses
  over the cap, an explicit `request_queue_size`, an explicit finite handler `timeout`,
  `protocol_version` held at `HTTP/1.0`, and a declared request-size ceiling — the stdlib's own
  is 65,536 + 99 × 65,536 = 6,553,600 bytes of unauthenticated read per connection, against a
  health request of a few hundred bytes. The residual is named: `timeout` is a per-read
  deadline, so 23 one-byte writes at 0.8 s intervals against `timeout = 1.0` held a worker
  18.4 s and were answered `200 OK`; a cap bounds how many workers are held, not the hold.
  `tests/security/test_ha_listener_bounds.py` pins the defaults, shows the default form denied
  and the bounded form served against the identical probe, and guards the fourteen shipped
  packages against a bare `HTTPServer`, an inherited queue size and a `None` timeout — each
  rule driven against planted hostile source, since a guard over zero listener files is
  vacuous. The worker cap is deliberately not claimed there: no AST walk can read a runtime
  quantity. Review then found four bypasses in that guard, all one root cause — it matched
  names and read *a* binding rather than the effective one — and all four are measured as
  having been accepted by it: `class L(HTTPServer, ThreadingMixIn)` resolves
  `process_request` to `BaseServer`, so the listener is serial while an unordered
  membership test passes it (0.80 s, 7.81 s and 16.82 s of delay at one, eight and
  seventeen held connections, against 0.00 s with the mixin first); an aliased import hid a
  whole serial listener; a class attribute rebound later in the body read as bounded; and a
  module constant shadowed by a parameter resolved to the module's value, since `ast.arg`
  is not a `Name` store. The guard now reads base order, resolves import aliases, requires
  every binding on every path to be sound, and treats any binding of a name anywhere as
  disqualifying it as a constant.
- **`DESIGN.md`'s 2026-10-16 listener row said six security test files assert
  `dependencies = []`; there are five.** `test_collect_hardening`,
  `test_correlation_hardening`, `test_ingest_hardening`, `test_pipeline_hardening` and
  `test_store_hardening`, two of which also check the installed metadata — which is what the
  sixth was. The active/passive row of the same date and `AGENTS.md` §5 had both already been
  corrected; this row was the straggler.
- **Every `pip install` in CI is hash-pinned (OpenSSF Scorecard Pinned-Dependencies).** Eight
  installs in `ci.yml`, `release.yml` and `runner-canary.yml` fetched packages by name and took
  whatever PyPI served at that moment: `-e ".[dev]"` in five jobs, `build` in two, and
  `"pyyaml>=6.0"` in one. Each now installs from `requirements-dev.lock` under
  `--require-hashes`, followed by `pip install --no-deps -e .` where a job needs the project. The
  Navigator drift gate copies only PyYAML's block out of that lock. `build` joins `[dev]` (1.6.1,
  with `pyproject-hooks` 1.3.3), so that it has a pin. It stays out of Dependabot's auto-merge
  group, because it produces the artifacts CI attests and the release publishes. As a side
  effect, CI now tests the exact versions `uv.lock` records, rather than the newest each floor
  allows. **The release job validates a tag with that tag's own lock**, and builds with a builder
  installed in its own venv from the workflow's commit. Tags cut before this change (v2.3.1 and
  earlier) have no pin for `build`, and a dispatch for an existing tag runs against one. Measured
  on v2.3.0: its own lock installs on Python 3.11; ruff, the format check, mypy and pytest pass;
  and the builder produces its wheel and sdist. The `[build-system]` backend is still unpinned:
  an editable install or `python -m build` fetches it into an isolated environment.
- **`filelock` 4.2.4 and `setuptools` 84.2.1 close two advisories that turned `main` red.**
  CVE-2026-112940 (`filelock` 3.29.4, fixed in 4.2.1) and GHSA-xmj3-9gf7-h52w (`setuptools`
  83.0.0, fixed in 84.1.0) were published on 2026-10-23, after #292's checks passed and before
  its merge commit's CI ran. CI's `pip-audit` gate failed on that commit and on every pull
  request after it. Neither package is a direct dependency: `filelock` comes in through
  `cachecontrol`, `huggingface-hub`, `python-discovery`, `torch` and `virtualenv`, and
  `setuptools` through `torch`. `uv lock --upgrade-package` moved these two of 141 packages and
  nothing else. Both cross a major version, and no dependent caps either. The derived locks and
  the SBOM are regenerated. The build-system floor rises from `setuptools>=84.0.0` to
  `>=84.1.0`, because the old floor still admitted the vulnerable 84.0.0.
- **A log line carrying a JSON-escaped lone surrogate no longer stalls its collector source.**
  `json.loads` turns an escape such as `\ud800` into a lone surrogate, and `ingest`'s `text()`
  kept it. The store encodes each projection as UTF-8 before writing it, which refused it with a
  bare `UnicodeEncodeError`, and `scripts/run_collector.py` holds a source's offsets until its
  batch is durable. Measured on `2090519` under CPython 3.12.13 and 3.13.17: a three-line,
  all-ASCII log whose middle line carried a Defender `Subject` of `x \ud800 y` stored 0 of 3
  events on every pass, `offsets held`, exit 1, so no later line of that source was ever stored.
  An unclaimed record whose key name held the escape was refused the same way, because the
  withheld-field note names the key. `text()` now replaces every surrogate with U+FFFD, as the
  bytes path's `errors="replace"` already did, so the event is stored with the replacement
  visible and the source advances. Every typed field, key name, excerpt value and carried text
  passes through `text()`: a security test plants a surrogate at every string site of every
  committed fixture, on both paths and through both entry types, and none reaches the
  projection. The fuzz target now hashes the projection as the store does. It could not see this
  before, because `canonical_json` alone never encodes.

### Known issues
- **`--help` still raises `UnicodeEncodeError` on an ASCII-only stdout in the `scripts/` CLIs,
  as in v2.3.0 and v2.3.1.** Re-measured for this release with `PYTHONIOENCODING=ascii`: four of
  a five-CLI sample (`run_retention.py`, `run_pipeline.py`, `run_collector.py`,
  `secret_gate.py`) exit non-zero on a non-ASCII character in their help text. A UTF-8 locale
  or `PYTHONIOENCODING=utf-8` still works around it (measured on `scripts/run_retention.py`:
  exit 0). Carried forward rather than dropped, because a reader of this section would
  otherwise take the omission for a fix.

## v2.3.1 — Immutable Releases & Gate Hardening — 2026-10-23

### Documentation
- **`docs/PROJECT_STATUS.md`'s Completed Milestones now run through v2.3.0.** They had stopped
  at v1.8.0, five releases back. Each new entry is drawn from that release's own section of
  this changelog. (#289)
- **Two `DESIGN.md` decision-log rows miscounted, and only one of them had the number wrong.**
  The 2026-10-16 SQL-injection row said "eleven rejected routes" and then named twelve. The
  test's `_REJECTED` table holds eleven, and `+=` lives in the separate multi-statement table,
  so the list was wrong. The active/passive HA row said six security test files assert
  `dependencies = []`. There are five, two of which also check the installed metadata, so the
  number was wrong. Both are corrected in place with a note. (#288)

### Fixed
- **Four places still said a restored pipeline cursor ahead of the store is safe, and it is
  not after a backward clock step.** `next_stamp` compares the clock against the store's
  high-water mark and never against the cursor, so once the clock is below a restored cursor,
  new events are stamped under it and the detection cycle never reads them. Measured: a store
  at mark T, a cursor at T+3600 and a clock at T+60 stamp the next event T+60, and
  `run_cycle` reads 0 of the 2 stored events, or both with no cursor. #210's review corrected
  `docs/RESTORE.md`'s table but not `scripts/run_backup.py`'s docstring ("ahead of it merely
  idles"), the sentence above the table ("exactly one is unrecoverable"), the 2026-10-15
  `DESIGN.md` row, or `tests/integration/test_restore_drill.py`'s "the one unrecoverable skew"
  docstring. All four now say two of the four directions are unrecoverable. A new drill test
  pins the measurement, so the four have to change together if `next_stamp` ever does.
  Backups already left out the cursor, and `docs/RESTORE.md` step 3 already deletes it, so
  behaviour is unchanged. (#284)
- **The pre-commit hooks for ruff, mypy, bandit and detect-secrets now run the locked toolchain
  rather than pins of their own.** As hosted hook repos, three of them had drifted from
  `uv.lock`: ruff v0.6.9 against 0.17.1, mypy v1.11.2 against 2.4.0, and bandit 1.7.10 against
  1.9.4. All four ran in pre-commit's isolated environments, which never saw the project's
  dependencies. They are now `repo: local`, `language: system` hooks run as `python -m <tool>`
  from the environment `pip install -e ".[dev]"` sets up, so a commit needs that environment
  active. Every hook passed over the whole tree, and one planted violation per tool failed its
  hook. `tests/unit/test_gate_scope_parity.py` pins the shape, so there is no second version to
  keep in step. This closes `docs/PATH_RECONCILIATION_AUDIT.md` stage 1.2 (G2), differently from
  the bump it prescribed. (#285)

### Security
- **Releases are immutable from 2026-10-23, and `release.yml` no longer uploads to one that
  is.** The owner enabled GitHub's release immutability, so a release published from that date
  locks its tag and assets when it is published. v2.3.0 and earlier stay mutable. The normal
  flow is unaffected, because `gh release create` attaches every asset to a draft before it
  publishes. The repair step used to run `gh release upload --clobber` against any published
  release. It now reads `isImmutable` first: on `false` it repairs as before, on `true` it only
  checks that every asset is attached and names any that is missing, and on anything else it
  fails. A release published from the web page locks with no assets; the job now fails and
  names each missing asset, and the remedy is the next patch version. `docs/RELEASING.md` now
  says never to publish from the web page and documents `gh release verify`.
  `tests/security/test_release_immutability.py` runs the step's own script against a stand-in
  `gh`. (#283)
- **CFG-02 now passes IP literals only: a dashboard bound to `localhost` fails it.** The
  control's allow-list was `("127.0.0.1", "::1", "localhost")`, and its comment called
  that "the two loopback forms". `localhost` is a name, so it binds whatever the host's
  resolver maps it to. The check reads the config and never resolves, so it cannot vouch for
  one. Measured on one container, `localhost` resolved to `127.0.0.1` alone. The owner chose
  to refuse it, which applies AGENTS.md §5's IP-literals-only rule for declared egress hosts
  to the dashboard's bind. A name now fails with its own message, "a name rather than an
  address". The committed config binds `127.0.0.1` and still passes. **Action for operators:**
  a deployment whose `.streamlit/config.toml` sets `address = "localhost"` now fails CFG-02,
  so set `127.0.0.1` or `::1`. (#286, #287)
- **A file named like an option no longer turns the pre-commit secret scan into a pass.**
  pre-commit appends the staged filenames after a hook's `args`, and the detect-secrets hook's
  `args` did not end with `--`. Measured in a throwaway repository: a file named `--help`
  staged beside a private key made the hook print its usage, and pre-commit reported **Passed**
  at exit 0. That is AGENTS.md §7.1's dash-led-filename hazard, on the pre-commit path rather
  than the `xargs` one. The ruff, ruff-format, mypy and detect-secrets hooks now end their
  `args` with `--`. Before the change ruff and mypy already failed, but with an argument error
  and without checking the code. A new security test in `tests/security/test_secret_gate.py`
  rebuilds pre-commit's own argv from the committed config and requires the key to be found.
  A parity test requires the terminator on every local hook that receives filenames. (#290)

### Known issues
- **`--help` still raises `UnicodeEncodeError` on an ASCII-only stdout in fourteen CLIs under
  `scripts/`, as in v2.3.0.** Re-measured for this release with `PYTHONIOENCODING=ascii`:
  fourteen exit 1 on a non-ASCII character in their help text (U+2014, or U+00A7 in
  `secret_gate.py`). A UTF-8 locale or `PYTHONIOENCODING=utf-8` works around it (measured on
  `scripts/run_retention.py`: exit 0). Two more CLIs fail `--help` for a different reason: an
  optional dependency that is not installed (`weasyprint`, `qdrant_client`).

## v2.3.0 — Production SOC Foundations — 2026-10-23

### Added
- **`store/` is a durable, append-only event store, stage 1 of the production-SOC program.** It
  uses stdlib `sqlite3` under gitignored `data/events/`, so `dependencies = []` stands. SQLite
  triggers raise on `UPDATE`, and each row is keyed by the SHA-256 of its canonical projection,
  so a re-read event is stored once and a row edited outside the platform raises
  `StoreIntegrityError` on read. `EventStore.query` takes a fixed set of `Query` pivots (time,
  source, vendor, user, host, IP, observable) and returns at most 10,000 rows.
  `docs/PRODUCTION_SOC_PLAN.md` records all nine stages. (#198)
- **`correlation/` resolves entities across telemetry domains and assembles incidents, stage
  2.** References merge only on declared exact rules, never fuzzy ones: co-occurrence within one
  event's actor or device, exact normalized equality, and a user principal whose local part
  matches a bare username. The two ends of a connection never merge, nor does an address with a
  host, and built-in principals such as uid `0` and display names never join. An entity in more
  events than `Thresholds.max_entity_fanout` (default 50) is reported as context rather than
  used to join. Every score contribution is recorded in `incident.reasons`. (#199)
- **Audit records can name who asked: `agents.policies.Principal` is a caller identity carried
  in the hashed `actor` field, stage 3.** It renders as `component` or `component/caller`, and a
  component-only principal is byte-identical to the string `actor` held before, so the schema is
  unchanged. Nothing authenticates it. The hash preimage joined fields with an unescaped `|`, so
  a value containing `|` could make a deny record hash like an allow record.
  `AuditLogger.record` now refuses `|` in `actor`, `action`, `action_class`, `decision` and
  `reason`, and containment percent-encodes the target and detail it records. (#201)
- **`scripts/run_pipeline.py` runs one detection cycle per invocation, for cron or a systemd
  timer (stage 4).** A cycle reads the events after a stored `(ingested_at, event_id)` cursor
  and correlates them with a trailing `--lookback` (default 900 s) of already-read history, so
  an attack spread over several cycles within it is still assembled. The cursor advances only
  after the cycle and its audit record succeed, so a crash re-reads a window rather than
  skipping it. Cycles are gated `read_only` by the policy bundle, hold an exclusive lock, and
  record a caller only from `--caller`. (#202)
- **`scripts/run_collector.py` reads this node's own log files into the event store, stage 5 and
  the first `AGENTS.md` §5 boundary crossing.** Each `--source` is an absolute path the operator
  names: there is no glob or directory walk, and a symlinked log, a non-regular file or a path
  on the credential deny-list is refused. Sources are opened read-only, a first run reads from
  the beginning, and rotation and truncation in place are detected on resume. The new
  `ingest/keyvalue.py` decodes auditd `key=value` lines into a mapping the existing auditd
  signature claims. Collection is its own `collection` policy class, `allow` by default. (#204)
- **`scripts/run_retention.py` gives `EventStore.prune` a caller: it reports by default and
  deletes only on a grant.** A dry run is gated `read_only` and deletes nothing. `--apply` is
  gated `destructive`, which the shipped bundle sets to `require_approval`, so it exits `3`
  until an operator adds `retain_events:apply` to the bundle's `allow` list; a grant of the bare
  `retain_events` does not match. The window is `--keep-days` (default 90), keyed on
  `ingested_at`. A pruned event is not re-collected on a later pass, because the collector's
  offsets are never rewound. (#208)
- **`scripts/run_backup.py` takes a verifiable copy of the lab-data state, and `docs/RESTORE.md`
  is the restore procedure.** The store is copied through SQLite's online backup API: a copy of
  the main file alone, taken while a writer held the store, opened cleanly and reported 353 of
  400 events. The new `EventStore.attest()` digests every `event_id` with the row count, and
  `--verify` checks a backup against the manifest that carries it. Collector offsets and the
  pipeline cursor are never backed up, and the runbook deletes both before the store is
  restored. `store.append` now also refuses an event `query` could not read back. (#210)
- **`sli/` and `scripts/report_sli.py` measure the platform's own service level, fail-closed.**
  Eight objectives, from `collection-pending` to `backup-present`, grade `met`, `breached`, or
  `unknown` when a signal cannot be read, and the report exits `1` if any is breached or
  unknown. It opens nothing outside the lab-data root and creates nothing. Retention now stops
  at the pipeline cursor, and deleting unprocessed events takes `--include-unprocessed` under a
  separate `retain_events:apply-unprocessed` grant. A log line holding a 5000-digit integer
  stalled its collector source on every run; it is now stored as `unrecognized`. (#217)
- **GitHub Releases now publish the curated changelog section as their body.** `release.yml`
  used `--generate-notes`, which lists merged pull requests, so a release's own section of
  `docs/Changelog.md` was never published. The new `scripts/release_notes.py` composes the body
  from that section verbatim plus a compare link to the previous release, and a missing,
  duplicated or empty section fails the job rather than publishing blank notes.
  `scripts/prepare_release.py` now prints an `ACTION NEEDED` notice on stderr for the
  `docs/PROJECT_STATUS.md` prose a version bump leaves describing the previous release. (#193)
- **Every tracked `.py` file carries an SPDX licence notice, and generated artifacts state their
  origin.** The licence stays Apache-2.0; 249 tracked `.py` files gain `SPDX-FileCopyrightText`
  and `SPDX-License-Identifier` lines, placed after any shebang. Incident reports gain a
  provenance footer (version from `agents.__version__`, repository URL, licence, `NOTICE`
  pointer), and `docs/status.html` and `docs/trust.html` gain attribution from their builders.
  `tests/unit/test_attribution.py` fails the build on a new `.py` file without a notice.
  `docs/IP_AND_LICENSING.md` §3.1.1 records why. (#200)
- **`docs/RETENTION.md` is the retention runbook that four files already cited and none could
  resolve.** It records that a prune returns no disk: a 20,889,600-byte store reported
  `events_removed: 10200` of 12000 and was 20,889,600 bytes afterwards, because a `DELETE` frees
  pages for reuse without shrinking the file. It documents the manual `VACUUM` that does return
  bytes, that a dry run does not predict the `--apply` after it, and that `report_sli.py` cannot
  see a prune. `tests/unit/test_docs_runbooks.py` checks that every `docs/*.md` reference in the
  five citing files exists. (#220)
- **`DESIGN.md` §11 records the approved active/passive HA decision before any replication code
  exists.** `dependencies = []` stands: the consistency point is `sqlite3.Connection.backup`,
  and transport is left to the operator. It crosses two charter boundaries instead: egress to a
  declared peer, and an inbound listener. The platform has no fence: `flock` keys on an inode,
  so two roots each acquire the single-instance lock, which
  `tests/security/test_ha_fence_is_local.py` pins. The one fence today's charter allows is
  procedural, the operator stopping the former active node's timers. (#229)
- **`scripts/secret_gate.py` runs §7.1's secret gate end to end, including the re-scan
  after staging.** The documented procedure for a baseline refresh ended at "verify, then
  stage"; verifying proves the rewrite was a refresh and says nothing about whether the
  gate then passes (the owner's point). The script invokes the hook without `xargs` —
  through it a finding's exit 1 and a refresh's exit 3 both surface as 123 — refuses up
  front what the hook misreports or runs over silently (a root that is not the repository
  top level; a baseline that is missing, a symlink, untracked, unparseable, or carrying
  unstaged edits — a staged edit is the ACCEPT procedure's own state and is gated), verifies
  that a rewrite is a refresh, stages only that file, requires the post-staging re-scan to
  exit 0, and on every other path restores the pre-run bytes and index entry. **One charter
  claim fell while building it:** §7.1 said the hook's exit-3 rewrite "only ever moves a
  line number". Measured, deleting an accepted literal exits 3 with the same message and
  *retires* the entry, so a refresh is "move or retire" and the first version of the script
  refused a retirement as an acceptance. A retirement cannot hide a relocation — a literal
  moved to another tracked file is a new finding there, exit 1, and the refresh is
  suppressed (measured). An independent four-lens review of the first commit then found the
  symlink, untracked, unparseable, sub-directory and staged-then-failed cases, and Codex's
  review of #242 found three more — a credential staged and then removed by an unstaged
  edit scanned clean while the index still held it (the gate now refuses any tracked file
  with unstaged changes: the hook scans the work tree, a commit records the index), a
  hard-linked baseline the hook would rewrite through the shared inode, and a nonexistent
  `--root` that exited with a traceback — each reproduced before it was fixed. `tests/security/test_secret_gate.py` pins every branch
  in throwaway repositories with the real hook, drives the outcomes it cannot produce on
  demand with a stand-in named as such, and its last test requires this repository's
  committed baseline to pass the hook at exit 0 on every run (the hook's full run over the
  tree, 41 s here; a gate that is not run is a claim).
- **"Lab host" is now defined, and the definition is a committed, empty allow-list.**
  `AGENTS.md` §5 forbade "sending network requests to non-lab hosts" and §5.1 gated
  "requests to any non-lab host" — and nothing said what a lab host *was*, so the term
  the whole egress permission rests on was enforced by whoever was reading it.
  `agents/policies/egress.py` answers it declaratively, because **no property of an
  address can**: RFC1918 is not a proxy for "lab", a routable address is not a
  disqualifier, and reverse DNS is whatever the other side says. A lab host is one named
  in `agents/policies/egress.json` with its authorization basis recorded beside it, and
  the file ships **empty**, so every destination is denied today. This is `collect/`'s
  control with one word changed: declared, never discovered.
  **No network code ships.** The module answers one question — is this destination
  declared? — and a `tests/security` case AST-asserts it imports no `socket`, `ssl`,
  `http`, `urllib` or `subprocess`, because the definition of a boundary must not also
  be a way across it. First of the three pieces the stage 7 amendment ordered
  (allow-list, then listener, then puller).
  **IP literals only**, which is the SSRF decision rather than a formatting rule: a
  hostname resolves at connect time, so the file would name a name while the socket goes
  wherever resolution answers. Refused on the **parsed** value — unspecified in any of
  its six spellings, multicast, limited-broadcast, link-local
  (`169.254.169.254` is the cloud metadata address), IPv4-mapped and scoped IPv6 forms
  (they alias: `::ffff:127.0.0.1 != 127.0.0.1`), duplicates after normalization, and an
  entry with no authorization basis. Also refused: a non-string address, because
  `ip_address` accepts integers and `bool` is an `int` subclass — `{"address":
  3232235777}` would have loaded as `192.168.1.1`, a destination no reviewer can see in
  a diff. **Loopback and routable addresses are declarable deliberately**; a control
  that cannot be exercised is one an operator switches off.
  Declaring a peer turns a `tests/security` test red on purpose: an edit to the egress
  allow-list should not pass review unnoticed.
- **`run_backup --verify-restore BACKUP`, the promotion gate.** `--verify` checked
  a backup against its own manifest *before* a restore; `docs/RESTORE.md` step 4
  then copied it into place with `cp -a` and nothing looked at the result. A
  store missing most of its pages opens cleanly and reports a plausible count
  (353 of 400, measured), so a half-finished copy left a working SOC quietly
  short of evidence. The new mode re-attests the **live** root and requires the
  manifest's digest and event count, reports `LOSS`/`SUBSTITUTED`/`ADDED`/
  `TRUNCATED`/`REWRITTEN`/`POSITION PRESENT` so the direction is never
  ambiguous, and states on success that it verifies the *copy* and says nothing
  about whether exactly one node is active. Run it between steps 4 and 5.
- **OpenSSF Scorecard runs as a workflow, with its egress off and every action
  SHA-pinned** (`.github/workflows/scorecard.yml`) — which is where Scorecard's
  own installation instructions put it. It grades the posture this repository
  already claims in §3 and §8 — actions pinned by SHA, least-privilege workflow
  tokens, dangerous-pattern detection, automated dependency updates, a SAST tool
  — by a third party instead of by us, reporting into this repo's Code scanning
  tab and as a run artifact.
  **`publish_results: false`, deliberately.** True would POST results to the
  OpenSSF REST API at `https://api.scorecard.dev` and enable a public badge —
  outbound egress of repository metadata, which §5.1 classes as an
  external-network action needing human approval with the URL shown in full. The
  owner was shown it and chose `false`. `id-token: write` is absent for the same
  reason — it exists only to sign *published* results — and the job holds exactly
  one write, `security-events`, to upload the SARIF.
  `tests/security/test_scorecard_boundary.py` asserts all of it, so turning
  publishing on is a deliberate edit that fails a test until that §5.1 decision
  is revisited.
  **What that choice does not buy, since the first draft of this entry claimed
  more than it should.** IANUA is a **public** repository, and the pinned
  action's own README states that the Scorecard team scans public repositories
  weekly and publishes those results regardless, with `publish_results: true`
  merely *replacing* them with our own run's. So `false` means **this run is not
  submitted to OpenSSF** — not "results are private", and not "no entry in the
  public OpenSSF dataset", both of which this entry said and neither of which is
  true. What is given up is the badge and having the public entry come from our
  run rather than theirs. The same README notes the SARIF run artifact is
  "available to anybody for five days after the run", so the `retention-days: 5`
  upload is not a private channel either; it is the owner's choice (Code scanning
  *and* the Actions tab) and it stays, now recorded accurately.
  The endpoint was wrong too, in all four places it appeared: this entry, the
  workflow header and twice in the security test. `api.securityscorecards.dev`
  was written from memory; `https://api.scorecard.dev` is the pinned action's own
  `internal_publish_base_url` default, read out of `action.yaml` at the exact SHA
  this workflow pins. §5.1 requires the URL **shown in full**, so an approval
  record naming the wrong host documents approval for something nobody proposed.

### Changed
- **`AGENTS.md` keeps concurrent sessions apart.** On 2026-10-23 several sessions worked
  `store/events.py` at once, and two defects were each fixed twice in different designs
  (#275 and #276, #277 and #278), with one fix of each pair thrown away. §2 gains a step 8
  that every session runs, however it was started: list the open pull requests and running
  sessions touching the files you plan to change, and stop and ask on any overlap. The two
  append-only logs (`DESIGN.md` §11 and this file) are exempt. A new §6.4 sets one owner per
  item (an agent that queues a task card does not then do that work itself), one open job
  per file set, and a coordinator that, when one is used, is the only dispatcher. §8 forbids
  building on a branch whose pull request is still open, since `main` squash-merges. These
  rules are advisory and say so: GitHub has no cross-session lock.
- **Backup manifest format is `ianua.backup.v2`, and the attestation commits to observable
  *contents*.** `EventStore.attest()` gains `observables_digest` — a sha256 over every sorted
  `(event_id, value)` row, each field length-prefixed — beside the unchanged event digest.
  Review of the promotion gate showed why: replacing observable rows one-for-one left the
  count, the event count, the event digest and `quick_check` all satisfied, exit 0, while
  every indicator pivot joined on values the backup never held. Every attestation field is
  now mandatory in both `--verify` and `--verify-restore` (read from the dataclass, so the
  list cannot lag it), a `SUBSTITUTED` finding names the observables case, and **a v1
  manifest is refused outright** — exit 1, on stderr, stating that this is not a verdict
  on the copy and that the revision which wrote it can still verify it. Route (a) over (b),
  the owner's call; `docs/RESTORE.md` carries the recourse. Two fail-opens were caught by
  the new tests while building it: `_verify_backup` compared only the attestation keys it
  found, and the first fix still indexed a missing field after reporting it, turning the
  finding into a bare `KeyError` on stderr. The covering-index property of `attest()`'s
  statements moved from prose ("both") into a test that imports the SQL the method runs.
  **An independent four-lens review before push then found eleven more**, all confirmed by
  reproduction, among them: a **regression** this change introduced — `--verify` on a backup
  whose store file is missing, or whose manifest `store.path` escapes, raised an
  `UnboundLocalError` traceback where the base branch named the finding (the return dict
  read a variable only one branch bound); `events` was *coerced* with `int()` in
  `--verify-restore`, so a manifest saying `"40"` or `40.9` verified green and `null`
  raised a `TypeError` traceback — every attestation field is now type-checked in one
  place for both verifiers; the digest framed `str()` of each field, which is not injective
  across SQLite storage classes (a `BLOB` `b"x"` and the text `b'x'` digested identically)
  — it now frames storage class, length and raw bytes and never decodes; `--verify-restore`
  never compared `high_water` or `schema_version`; the `ADDED` findings asserted "NOT
  evidence loss", which a count plus whole-set digest cannot establish when rows were also
  substituted; a manifest that is `null`, or lacks `store`/`files`/`chains`, surfaced as a
  traceback; and the "both statements" prose survived in two more docstrings. The
  review's 16 confirmations included the same regression four times, once per lens.
- **Audit of `AGENTS.md`'s measured claims — six were wrong, every one re-measured
  on current code.** The charter is what other agents are told is binding, so a
  claim in it that the code does not hold is a defect. Corrected: (1) §5 said
  indicators come from modelled content "on every path" — measured, all four
  regimes that never decode to a mapping extract the charter's own worked example
  in full, five personal names into the append-only observables table, and the
  security test was named `..._on_every_path` while exercising only the two
  mapping paths; renamed, and
  the residual is now labelled: every verbatim regime carries
  `parse_status="text"` (three of four read `"partial"` before), and
  `tests/security/test_correlation_hardening.py` guards that `correlation/` never reads
  `observables` — measured, it never did, so "false correlation join keys" was an
  unmeasured claim and is retracted. (2) §5 said "credential-shaped paths are refused" —
  `credentials.json`, `secrets.yaml` and `api_token.txt` are accepted; the bullet
  now points at `_DENIED` and says what it does not cover. (3) §5's stage 7
  amendment said six security test files assert `dependencies = []` — it is five,
  now named. (4) §5 said `grep -rni vacuum .` is zero matches — it returns five
  files; scoped to code. (5) §5 said the store "is opened at `auto_vacuum=0`" —
  that is SQLite's default and no pragma sets it, so nothing pins it. (6) §7.1
  gave two wrong exit codes: the unstaged-baseline refusal exits 1 (not 3, and
  the same code as a real finding, so the message is the only signal), the
  line-number rewrite exits 3, and through `xargs` a finding surfaces as 123;
  §7.1 also claimed the filter set is unchanged across a line-number rewrite,
  which is false on the first one. Claims that were re-measured and **hold**:
  the three verbatim-retention residuals, the 58 space-bearing tracked paths and
  the `--` terminator hazard, `scan --baseline`'s silent absorption, the
  read-only collector assertions, `MAX_FIELD_LEN = 2048`, and ~15 GB/month at
  `DEFAULT_BATCH = 1_000` on a `*/5` schedule.
- **`AGENTS.md` §5 gains a stage 7 amendment licensing the active/passive peer
  channel**, and `DESIGN.md` §5 boundary 4 and new boundary 15 record the
  crossing. **Documentation only — no network code ships in this change.** The
  owner approved an inbound listener and egress to a declared peer; §5.1 wants a
  written authorization basis before a boundary is crossed, so the basis lands
  first. The licensed surface is deliberately smaller than either thing it
  permits: a read-only health/state listener on the **active** node, HMAC
  authenticated **in both directions** (the response MAC bound to a fresh request
  nonce, because the response is what informs a promotion decision), bound to an
  address that is refused if it **parses** as unspecified in either family — a
  literal `0.0.0.0` rule caught one spelling of six — and egress only from the
  **passive** node to one host in a committed allow-list that is empty by default.
  What may cross is a **versioned, committed allow-list of named fields**, not a
  category: the distinction is entropy, not aggregation. A request may reach the
  audit chain and nothing else, and must, since a failed authentication is a
  security-relevant action §3 requires recording. It does not fence and cannot
  promote. `dependencies = []` is untouched.
  Review found **six** defects across two rounds and all six were confirmed, none
  refuted — the argument for amending before building rather than after, and the
  second round is the more useful half: a reviewed draft is not a correct one. The
  later two were the `attest()` digest being a **presence oracle at low cardinality**
  (measured: at `count == 1` an `event_id` derived offline from a raw log line
  reproduces the served digest, since the id carries no store-injected entropy and
  `DIGEST_PREFIX` is public — so the digest now crosses as a *comparison* withheld
  below 1000 events, not as a value), and the audit-write bound covering **rejections
  only** (a replayed valid request takes the *accepted* path and needs no key, so one
  captured request could flood the hash chain — both outcomes are bounded now, and
  request freshness is server-enforced rather than echoed into the response).
- **The four scheduled CLIs now exit `4` for retryable SQLite contention**, where
  they returned `1`. `1` had meant both "the evidence store is damaged, page
  someone" and "another writer held the lock for five seconds, retry", which an
  operator must treat oppositely — `docs/RETENTION.md` carried a paragraph
  warning about the conflation rather than the code resolving it. Discrimination
  is on SQLite's *primary* result code (`scripts/_exit_codes.py`), so it covers
  all seven extended `SQLITE_BUSY`/`SQLITE_LOCKED` names without enumerating
  them. Damage still returns `1`, so a wrapper testing `rc != 0` is unaffected
  and one paging on `rc == 1` stops paging for contention. `run_collector`
  reports `4` only when *every* failure in the pass was contention: one damaged
  source alongside a busy one still returns `1`.
- **A `flock` that fails for any reason other than contention is now a refusal,
  not a benign skip.** `single_instance` caught bare `OSError` and yielded
  "another pass holds the lock" for all of it, so on a lab-data root whose
  filesystem cannot `flock` — or whose kernel lock table is exhausted — every
  scheduled pass of all four CLIs printed its skip line and exited `0`, forever,
  with no contention anywhere and no work ever done. The catch is now an
  allow-list of one, `BlockingIOError`; everything else raises
  `LockUnavailableError` and exits `2`.
- **Exit `2` now documents the condition it can be returned for.** A broken lock
  reaches `2`, and all nine statements of the exit-code contract said "bad
  arguments" — the four CLI docstrings, `scripts/_exit_codes.py`,
  `docs/RETENTION.md`, `docs/RESTORE.md` and `docs/PRODUCTION_SOC_PLAN.md`
  twice — so an operator who got a `2` from a failing `flock` was told to check
  their argv. Every operator-facing site now carries the literal message the
  code emits, asserted against it rather than paraphrased. `ENOLCK` was weighed
  for `4` and refused: the one errno covers both a transient kernel shortage and
  a filesystem that cannot lock at all, and retrying the second forever while
  nothing pages is the defect above with a non-zero code.
- **`run_backup.py --verify-restore` now requires `--audit-anchor`, and both verifiers refuse
  hard-link restores.** The manifest's sha256 must match a take record in the preserved source
  `data/events/audit.log` (`docs/RESTORE.md` step 4a). A `cp -al` restore let the gate write
  into the backup's chain; such files are now `LINKED`. Reads are bounded by the manifest's
  sizes, `--verify` takes `verify.lock`, and a skipped verify exits `4` with "Nothing was
  verified." (#266)
- **Streamlit bumped 1.65.0 → 1.66.0, and the `dashboard` floor raised to `streamlit>=1.66.0`.**
  Streamlit 1.66.0 drops its `httptools` and `toml` dependencies, so httptools 0.8.0 and toml
  0.10.2 leave `uv.lock`, `requirements.lock` and the SBOM (now 227 components). The Security
  entry below moves Streamlit on to 1.66.1. (#265)
- **Dev toolchain bumped: ruff 0.17.0 → 0.17.1, hypothesis 6.168.5 → 6.170.0, pre-commit 4.6.2 →
  4.7.0.** The `dev` extra in `pyproject.toml` now pins `ruff==0.17.1`. `uv.lock`, both pip
  locks and the SBOM were regenerated. (#264)
- **`github/codeql-action/upload-sarif` bumped 4.38.3 → 4.39.0 in the Scorecard workflow.** It
  is still pinned by commit SHA in `.github/workflows/scorecard.yml`. (#263)
- **`ContainmentExecutor`'s action method is renamed from `execute` to `perform`.**
  `ContainmentToolkit` now calls `perform`, so a lab executor must define it. The old name was
  the one non-SQL finding once `tests/security/test_sql_provenance.py`, which requires every
  sqlite3 statement to trace to a string literal, began sweeping every shipped package. (#226)
- **`ingest/` retains only what a parser modelled: `raw_excerpt` is rebuilt from declared
  payload paths, never copied.** Each `Signature` declares the paths it reads in `fields`;
  before, a Defender for O365 record's `Body` reached `raw_excerpt`. A record no signature
  claims is projected through the union of every parser's declared paths, with a note naming the
  withheld keys. Separately, an over-long `message` was stored and then made every later `query`
  raise, stopping detection; `NormalizedEvent.bounded()` now applies every read-time bound to
  each parsed event. `AGENTS.md` §5 gains a "What is retained" amendment. (#209)
- **The dashboard binds `127.0.0.1`, pinned in `.streamlit/config.toml` and asserted by a new
  control.** The address was unset, so the bind was whatever the installed Streamlit defaulted
  to, and `dashboard/` authenticates no one. HIGH-severity control `CFG-02` fails on a missing
  config, an unset address, or an address outside its loopback allow-list. Two tests now tie
  `docs/trust.data.json` to `registry()`, so adding a control can no longer leave the trust page
  claiming 16 controls where there are 17. (#207)

### Fixed
Many of these fix components first added in this release, which no tagged version shipped.
They are listed so the record of what changed stays complete.

- **`scripts/report_sli.py` crashed on any stdout whose encoding is ASCII, with no planted data,
  and a healthy platform exited 1.** Every indicator line carries a `—`, so on an ASCII stdout (a
  forwarded locale the host never generated is enough) the report printed its headline and then a
  `UnicodeEncodeError` traceback. Measured on `52d3235`: on a healthy root that was `ok: all 8
  objective(s) met`, then the traceback, at exit 1, the code for a breach. `--help` crashed too.
  `report_sli.py` and `run_backup.py` now call one shared `scripts/_terminal.escape_unencodable`
  first in `main`, which sets stdout and stderr to `backslashreplace`. The line reads `\u2014`,
  nothing raises, and the exit code is the grade again. It is `run_backup.py`'s loop from #255,
  moved rather than copied, and a test refuses another copy under `scripts/`. A UTF-8 stdout
  writes the same bytes as before, and `--json` is unchanged. This closes the residual #280
  recorded. Recorded, not fixed: `--help` on an ASCII stdout still crashes fourteen other CLIs
  under `scripts/`.
- **`scripts/report_sli.py` printed indicator details raw in text mode, and a backup directory's
  name was a live route to the operator's terminal.** `backup-present` names the newest
  directory under `data/backups` and never reads its manifest, so no store bound sees that
  text. Measured on `d1f3369`: a name holding `ESC[2J ESC[H` and a CR cleared the terminal and
  wrote a forged "ok" line above a report that exited 1. A RIGHT-TO-LEFT OVERRIDE displayed the
  name reversed. A name that is not UTF-8 made the report die with a traceback partway through
  on a stdout with strict errors, the `en_US.UTF-8` default. Every line `report_sli.py` prints,
  stdout and stderr, now goes through `scripts/_terminal.printable`, which shows each
  non-printable character as its escape (`\x1b`) rather than dropping it. That function is
  `run_backup.py`'s `_printable`, moved rather than copied, and `run_backup.py` imports it under
  its old name. A test refuses a second `isprintable` escaper under `scripts/`. `--json` is
  unchanged: `json.dumps` already escapes, and it keeps the exact value. This closes the
  "`report_sli.py` escapes nothing in text mode" residual #275 recorded. Recorded, not fixed:
  on an ASCII stdout every text report crashes on the em dash `Indicator.summary` emits, with
  no planted data.
- **A forged `event_id` was echoed whole into the store's hash-mismatch refusal, and from there
  into `store-readable` and the operator's terminal.** `_rebuild` named the stored id in the
  `StoreIntegrityError` it raises when a projection does not hash to it. On that branch the id
  is whatever a row written outside the API holds. Measured: a forged ASCII id of 50,008
  characters made a 50,105-character `query()` refusal, which `sli.measure_store_readable`
  copied into a 50,152-character detail. An id of `"\x1b[2J"` put a raw ESC into that detail,
  and `scripts/report_sli.py` wrote it to the terminal. The id is now named only when it fully
  matches `[0-9a-f]{64}`, the shape every write gives it, and is otherwise described by type and
  length. That is an allow-list rather than #275's bounded `repr`, because no build writes any
  other id, so there is nothing a quote could tell an operator. After: 218 characters, 265 in the detail, and no
  control character in either or on stdout. A hex id is named exactly as before, and the three
  refusals that run after the hash matched still name it. Recorded, not fixed: `attest` digests a
  BLOB `event_id` as `str()` of its bytes, so a BLOB and its TEXT twin attest alike. This is left
  to the owner, because the digest already collides on forged TEXT ids and refusing would stop a
  backup take of a tampered store.
- **`EventStore.attest` let a non-ASCII `event_id` escape as a bare `UnicodeEncodeError`, and
  `Query.limit` took a `bool`.** These are two of three residuals #270 found that #272 did not
  close, each measured on `6696c43`. The third, the schema-version echo, was closed by #275 (the
  entry below). A valid-UTF-8 id written outside the API (`"é" * 64`) passes the connection's
  decoder and failed `attest`'s ASCII encode with an error no `except StoreError` catches. The
  backup take, `--verify` and `--verify-restore` printed the codec's sentence at exit 1 only
  because that class subclasses `ValueError`. It is now a `StoreIntegrityError` that gives the
  id's length, with the codec error suppressed because its `object` is the id. `sli`'s
  `store-intact` reads `1.0` for that row before and after, which is correct: it checks pages and
  never calls `attest`. `Query(limit=True)` read one row and `limit=False` none, since `bool` has
  `__index__`. Both are now `TypeError: limit must be an integer, not bool`.
- **A forged schema version was echoed whole into `SchemaVersionError`, and from there into
  both store objectives and the operator's terminal.** `EventStore.open`'s version-mismatch
  refusal interpolated the stored `meta` value as `str(value)`. Measured: a 50,000-character
  version made a 50,154-character error, which `sli` carried into `store-intact` (50,236
  characters) and `store-readable` (50,225), the detail `AUD-03` tells an operator to record. A
  BLOB was echoed as `str(bytes)`. And a version holding `ESC[2J` reached
  `scripts/report_sli.py`'s stdout raw, clearing the terminal above a forged "ok" line. The
  version is now quoted through `repr` and cut at 32 stored characters (or bytes), with the
  cut and the full length named, the shape `_rebuild_reason` already has. A real version from
  another build is still named whole, now quoted: `version 2` reads `version '2'`. Which stores
  open is unchanged. The bound left `run_backup.py`'s `_printable` on the pass's `error:` line
  pinned by nothing (measured: green with it removed), so a stand-in test now pins that line.
  Six plants, six red. Recorded, not fixed: `report_sli.py` escapes nothing in text mode.
- **`scripts/ask_cyber_kb_ollama.py` and `ask_cyber_kb_chunked_ollama.py` assumed every retrieved
  point carried a dict payload with string text.** `qdrant-client` types the payload as
  `dict | None`, which `mypy` reported five times with the `dashboard` extra installed (CI installs
  only `dev`, so it never saw them). At runtime a `None` or list payload raised `AttributeError`
  before anything was generated, and a non-string `text` was formatted into the model's prompt as
  its `repr`. Both scripts now follow the rule `search_cyber_kb.py` and `ask_cyber_kb.py` already
  did: a payload that is not a dict, or text that is not a string, contributes an empty passage.
- **Two writers could interleave the ordering check, a finite forged mark below the rows was
  obeyed, non-UTF-8 text escaped as a raw driver error quoting its bytes, and `Query.limit`
  was not validated.** These are the three residuals #269 recorded. The connection's default
  transaction handling read the high-water mark outside the transaction its insert then opened.
  Measured with two connections, a second writer committing at 200 between the first writer's
  check and insert at 150 left a row behind a stored row and regressed the mark below the rows.
  `append` and `append_many` now take the write lock (`BEGIN IMMEDIATE`) first, so the second
  writer gets `SQLITE_BUSY`, and `append_many` counts its new rows inside that lock. With no
  write path able to leave one, a stored mark below `MAX(ingested_at)` is now a
  `StoreIntegrityError`. Before, `'1.0'` over rows at 1000 to 1002 let an append at 5.0 through.
  The connection now decodes TEXT itself and raises `StoreIntegrityError` for bytes that are
  not UTF-8. `sqlite3`'s own `OperationalError` escaped `open`, `query`, `attest` and
  `high_water_mark` and quoted the planted bytes. `Query.limit` now goes through the index
  protocol: NaN and `2.5` raised a raw `sqlite3.IntegrityError` and `inf` was taken silently as
  the ceiling, and each is now a `TypeError`. No first-party caller reached any of these. The
  collector is the only writer and holds a single-instance lock, and every limit passed is an `int`.
  `sli` no longer reads that refusal as damage. A tampered schema-version row made `open` raise
  `StoreIntegrityError`, which `_open_store` put on the damage side, so `store-intact` said "the
  store's database is damaged", pointing an operator at a restore. Only `StoreCorruptionError` is
  damage now, so a tampered row reads `unknown` with its reason, as a removed version row already did.
- **A corrupt high-water mark escaped as a bare `ValueError` or was obeyed silently, and a
  NaN query bound read as a quiet period.** `EventStore.high_water_mark` converted the stored
  `meta` mark, and in its no-`meta` fallback `MAX(ingested_at)`, with `float()`. Garbage text
  raised a bare `ValueError` from `high_water_mark`, `next_stamp`, `append` and `attest`, so
  `sli` graded `ingest-freshness`, `detection-lag` and `detection-backlog` "the probe raised".
  A BLOB `b'1.5'` and `±inf` were accepted, and a stored `nan` was worse: every comparison
  against it is false, so an append behind every stored row succeeded and rewrote the mark
  lower, and `scripts/run_retention.py --apply` skipped its clock-fault guard and deleted 5 of
  10 events at exit 0, where the same store with an intact mark is refused at exit 2. Both
  branches now raise `StoreIntegrityError` for anything that is not a finite number, without
  echoing the stored text, and `sli` names the mark rather than saying the store "could not be
  opened". Separately, `Query`'s `since`, `until`, `ingested_from` and both keyset bounds now
  go through `_finite`, as `prune` and `count_before` already did: a NaN bound returned no
  rows with no error and now raises `ValueError` (`TypeError` for text, which `float()` used
  to parse). `run_cycle` refuses a non-finite `lookback` as the CLI already did; called
  directly, `nan` correlated 10 events against the default's 50.
- **A corrupt `ingested_at` read as "could not measure", and NaN or infinite timestamps
  were accepted on both sides.** `ingested_at` is the one column the read path converts that
  the content hash does not cover. A stored row whose value was text or a BLOB escaped `query`
  as a bare `ValueError` (graded `unknown … the probe raised ValueError`), while a numeric
  BLOB (`b'1.5'`) and `±inf` read back silently as stamps. `_rebuild` now converts it
  through `store.events._finite` and raises `StoreIntegrityError` for all of them, so
  `store-readable` reads `breached` with the column named and the stored value never echoed.
  Separately, a hand-built event with a NaN, `+inf` or `-inf` timestamp was stored without
  error and read back unchanged: NaN dropped out of every time window, `+inf` sat in every
  `since=` window and `-inf` in every `until=` one. The reader now refuses them, which covers
  both sides, since `append` runs the reader before it writes. `bounded()` maps them to
  `None`. No parser produces one, so no store written through `ingest/` is affected.
- **`store-readable` graded its own headline failure as unmeasurable.** A stored row that
  hashes to its `event_id` and has a field past its bound (the over-long `message` the
  objective's rationale cites) made `query` raise the reader's `MalformedProjectionError`,
  an `IngestError` rather than a `StoreError`, so the probe read `unknown … the probe
  raised MalformedProjectionError` and `detection-backlog` the same. `_rebuild` now raises
  it as `StoreIntegrityError` chained from the reader's error, so `store-readable` reads
  `breached` with the field named, the query-failure branch #258 kept at `0.0`. Two sibling
  escapes are closed with it (an integer timestamp past float range, and JSON nested past
  the decoder), and the reader's sentence is bounded at 200 characters because two of its
  shapes quote the row.
- **Every chain writer signs with Ed25519 when that is the configured scheme.** All five
  writers (`run_backup`, `run_retention`, `run_pipeline`, `run_collector`,
  `compliance.evidence`) resolved the HMAC-only `signing_key_from_env`, so an Ed25519
  deployment wrote every chain head unsigned and its public-key verifiers reported every
  chain broken, despite `.env.example` telling operators to "sign with the private key".
  The new `agents.policies.audit.signer_from_env` has `verifier_from_env`'s precedence (HMAC,
  then `AUDIT_ED25519_PRIVATE_KEY`). `verifier_from_env` now also verifies with the private
  key on a node that holds only that. A pair that is not one pair is refused on both sides,
  and every unusable key raises the `ValueError` the writers already turn into "refusing to
  run". `--verify-restore` on a node holding only the public key now refuses before writing,
  instead of leaving the restored chain's head unsigned. `compliance.evidence.record_run`
  resolves the signer before appending any evidence line, so a refused run leaves no
  unchained record for `score_history` to count, and the dashboard reports a refused key on
  both the run and the evidence trail instead of a traceback (both found by review). Measured
  red before on `main`: 19 of the 22 new cases in `tests/security/test_audit_writer_signer.py`,
  including every writer end to end and every writer's refusal.
- **A symlink-loop corpus root reads "cannot be resolved" on Python 3.13 as on 3.11 and
  3.12.** On 3.13, `Path.resolve()` no longer raises on a loop and `is_dir()` swallows the
  `ELOOP`, so the root read "not a directory". The root now asks `stat()` for `ELOOP`
  directly.
- **The egress allow-list's mapped-address refusals no longer depend on the CPython patch
  release.** `tests/security/test_egress_allowlist.py` was red on CPython 3.12.3, Ubuntu
  24.04's system Python and inside `requires-python`, so a contributor running §7 locally
  got a failing suite while CI, on the latest 3.12 patch, stayed green. Measured:
  `is_unspecified` for `::ffff:0.0.0.0`, `is_link_local` for `::ffff:169.254.169.254` and
  `is_multicast` for `::ffff:224.0.0.1` are True on 3.11.17 and 3.13.16 and **False on
  3.12.3**, which does not delegate them to the mapped IPv4 address. Every mapped address
  was still refused, by the IPv4-mapped rule, so the product was safe. On that interpreter,
  though, the metadata address written as `::ffff:169.254.169.254` rested on that one rule,
  and `parse_address`'s docstring claimed it was caught as link-local "(measured)".
  `parse_address` now reads the address a mapped form denotes before its unspecified,
  multicast, broadcast and link-local refusals, so each has one reason everywhere and the
  IPv4-mapped rule is a second layer on every interpreter. The set of refused addresses is
  unchanged. The test's premise now reads the denoted address too, the shape test pins its
  reasons instead of ignoring them, and a new case reproduces 3.12.3's non-delegating
  properties with stand-ins (checked against the real 3.12.3: no disagreements over 15
  addresses). That case is red against the old code on 3.11, 3.12.3 and 3.13, so CI now
  guards an interpreter it does not run. AGENTS.md §5 (both the stage 7 listener bullet
  and the lab-host bullet) and DESIGN.md boundary 15 carried the same measured claim and
  now say where it holds. The listener's future bind refusal is told it owes the same
  unwrap.
- **The SLI reporter called a store that would not open "damaged".** `store-intact`
  graded every `StoreError` as `0.0` with "the store's database is damaged", so since #257
  a FIFO `-journal` read "the store's database is damaged: … has a -journal beside it that
  is not a regular file (a FIFO)". The detail named the real cause, but the label pointed
  at the restore branch, and a restore replaces the SOC's memory with an older copy of a
  database nothing had touched. The same mislabel already applied to a symlinked `data/`
  (`StorePathError`), a schema version this build does not speak, and a store whose
  version row was removed (`SchemaVersionError`). Measured on `9ff3604`, all four read
  `breached` on `store-intact` and `store-readable` alike. They now read `unknown` with
  "the store could not be opened" and the store's own reason. Damage SQLite reports
  itself (`StoreIntegrityError`, so `StoreCorruptionError` included) is still `0.0`
  whether `open`, a query or the quick check meets it. `UNKNOWN` is not a pass, so
  `scripts/report_sli.py` still exits `1` in every case. The damage verdict is now an
  allow-list of one class: a `StoreError` added later reads `unknown` until someone
  decides it means damage. `tests/security/test_sli_hardening.py` pins the four refusals
  in-process, the FIFO through the CLI in a subprocess, and damage at each of its three
  stages. Six planted regressions each turn at least one of those tests red.
- **`--verify-restore` failed every correct restore whenever `AUDIT_HMAC_KEY` was set.**
  `_is_append_only` granted growth to every file whose name starts with a declared stream's,
  so the head signature `audit.log.sig` was prefix-compared. But every signed `record()`
  replaces that file whole, and the gate's own decision re-signs `data/events/audit.log`
  before the comparison runs: `REWRITTEN: data/events/audit.log.sig`, exit 1, on a restore
  nothing had touched. No test set a key, so the suite stayed green. Now only the five
  declared streams may grow. Every head signature must be present. Only the one this
  command re-signs, `data/events/audit.log.sig`, may skip the byte comparison, and only
  where its chain verified it under the key (or the chain is already a finding). Every other
  signature is compared exactly, key or not: nothing writes those chains in this window, and
  the key check reads three fields of a signature and no others. The chain verdict is the
  last read the pass makes, after every stream, report and signature comparison, so an
  unquiesced writer's append cannot slip in behind it. Three review rounds found gaps in
  earlier versions of this fix: a signature beside a fully pruned chain that nothing
  checked, chain verdicts taken before later reads, and edits to signature fields the key
  check never reads. The same rule had granted growth to rotated
  archives and checkpoints, which never grow: blank lines appended to an archive, or
  whitespace to a checkpoint, verified green. Both are exact now. On the backup side the rule
  copied `audit.log.lock` into every backup, despite `docs/RESTORE.md` saying `*.lock` never
  lands there; it no longer does, and older backups that carry one still verify. All of it
  measured red before and green after in `tests/security/test_promotion_verify.py`.
- **The required pre-commit gate had been dead on `main` since #232, and the
  Scorecard action it carried could never have run.** #232 appended three lines
  to `.pre-commit-config.yaml`: a `- name:` / `uses:` pair, which is GitHub
  Actions syntax rather than a pre-commit repository mapping (those need `repo`,
  `rev` and `hooks`), misindented so the file was not valid YAML. Measured on the
  merge commit `c043b1c`: `yaml.safe_load` raised a `ParserError` at line 134,
  `pre-commit validate-config` exited 1, and `pre-commit run --all-files` died
  with `InvalidConfigError` **before any hook ran** — so ruff, ruff-format, mypy,
  bandit, `detect-secrets`, `detect-private-key`, `check-yaml` and the drift gates
  were all silently skipped for every developer. A grep for `detect-secrets`
  passed throughout the outage, which is why "declared" is not the property that
  matters: the file has to **load**.
  `.github/workflows/ci.yml` now runs `pre-commit validate-config`, which is the
  gate that would have caught it. Two test layers back it up and are not
  redundant: `validate-config` proves the file loads, while
  `tests/unit/test_scorecard_workflow.py` proves nothing Actions-shaped has been
  pasted back and `tests/security/test_scorecard_boundary.py` asserts the two
  secret scanners are reachable *through a file that parses*.
- **`--verify-restore` exited `0` on three restores it should have refused, and in
  every case the manifest already carried the datum the check never read.** Found
  by review on the merged gate; all three measured through the shipped CLI before
  anything was changed, and fixed together because they share that shape and two of
  them turn on one classifier. An earlier version of this entry said they "live in
  one ~60-line loop", and that was never measured. Measured: `_verify_restore` is
  258 lines; only the report comparison is inside the manifest loop, the reverse
  walk is a separate loop after it, and the observables check is a separate block
  before it. The observables fix could have shipped alone.
  **Observables were never compared.** The completeness digest is a sha256 over
  the `event_id` set only, so observables are not in the preimage. Measured: 20
  observable rows destroyed of 20, events untouched — `quick_check` ok, event
  count equal, digest equal, **exit 0**. An indicator pivot (`query(observable=…)`) returns
  nothing on such a store — the pivot and the attestation are what lose; `correlation/`
  never reads `observables`, and an earlier version of this entry said it did. The number was
  sitting in `manifest["store"]["attestation"]` the whole time. `LOSS` now covers
  it, with `ADDED` for the legitimate re-collection direction.
  **Report entries were compared by prefix.** `_digest_prefix` hashes only the
  first *n* bytes, which is right for an append-only stream and wrong for a
  report. Measured: a 40-byte declared report, 94 bytes live with the prefix
  intact — **exit 0**; and the same with 512 NUL bytes appended — also **exit 0**.
  Reports are now compared by exact size *and* digest (`ALTERED`), while the hash
  chains and the evidence stream keep prefix semantics. The allow-list is on the
  **growing** side, so a tree added to `COPIED_TREES` later gets the strict
  comparison without anyone remembering to ask: granting growth to something that
  cannot grow hides a rewrite, while demanding equality of something that does
  grow produces a loud finding an operator can read.
  **The manifest was walked in one direction only.** `docs/RESTORE.md` step 4 is a
  bare `cp -a`, which **merges** into a nonempty destination rather than replacing
  it, so a file written after the backup survives the restore — and the loop
  iterated `manifest["files"]`, so it could not see one. Measured: a backup at 20
  events with one declared report, a live root grown to 35 events and a second
  report describing them, store deleted and `cp -a` applied — **exit 0**, with
  that report still claiming "Correlated 35 events" over a store holding 20, in
  the tree `dashboard/app.py` reads. The live inventory of the copied trees is now
  compared against the manifest (`UNDECLARED`), scoped to `COPIED_TREES` because
  the rotation siblings beside the chains legitimately appear after a backup and a
  blanket reverse walk would false-alarm.
  Eight `tests/security` cases, each paired with a control direction, and the
  append-only/strict classifier is pinned from **both** sides: forcing everything
  strict reds `test_a_correct_restore_verifies` — this command's own gate decision
  appends to `data/events/audit.log` before the check reads it — and forcing
  everything prefix reds the two report cases.
  **Review then found two fail-opens in the fix itself**, which is the part worth
  recording. *A symlinked `data/reports` was skipped rather than reported*: the
  reverse walk's `continue` was lifted from the backup side, where refusing to
  descend a link is correct, and on the verify side the same line is how the link
  survives — measured, a backup declaring no reports restored over a root whose
  `data/reports` points outside it exited `0`, with a planted file readable as this
  node's report. Two guards exist for exactly that and each declined it for a
  different reason. *And the new observables comparison was guarded by
  `isinstance(...) and isinstance(...)`*, so a manifest that omitted the field, or
  carried `"20"`, silently skipped the check — measured, deleting the field **and**
  every live observable row gave exit `0`. The manifest is untrusted input here, so
  both now fail closed.
- **`EventStore.open` refuses a FIFO, linked or non-regular database or sidecar before SQLite
  opens it.** A FIFO `-journal` hung every CLI that opens the live store, and a hard-linked
  `-shm`, `-wal` or database had its other name written, some at exit 0. The database and its
  `-journal`, `-wal` and `-shm` must each be absent or a regular file with one link; anything
  else raises `StoreFileError` or `StoreSidecarError`, and every CLI exits 1. (#257, #259)
- **`run_backup.py` checks every SQLite sidecar, fails the take closed, and escapes its
  output.** A backup's `-shm` hard-linked to the live store let a plain `--verify` destroy it at
  exit 0, and a FIFO `-journal` hung the take while it held the lock; each sidecar must now be a
  regular file with one link. A `files[]` path carrying terminal escapes could forge report
  lines; every printed line is escaped. A symlinked `data/events` is refused before the gate
  record. (#255)
- **The embedded Qdrant store is anchored at the source tree, and the KB scripts read the corpus
  safely.** `QDRANT_PATH=` put the store in the working directory; unset or empty now means
  `data/qdrant` under the tree, and a relative value outside `data/` raises `QdrantPathError`.
  Corpus files are read through one bounded `O_NOFOLLOW` descriptor. `ingest_cyber_kb.py` ids
  were directory positions and are now `uuid5` of the source path; old integer points are not
  removed. (#254)
- **The rename gate stays inside the repository, and the ATT&CK and YAML gates refuse hostile
  input.** `rename_to_ianua.py --apply` rewrote files outside the checkout through links, and
  reports under `data/`; it now uses `O_NOFOLLOW` descriptors, skips `data/` and fails `--check`
  on a file that is not NUL-free UTF-8. `update_attack.py --build` validates the staged index
  before any write. `build_attack_navigator.py` and `build_behavior_index.py` exit 2 on YAML
  aliases, rules over 256 KiB and nesting past 32. (#253)
- **The backup verifiers check a manifest's shape and do not open a store that opening would
  write.** `--verify` created a store inside a backup whose `store.path` named another file, and
  grew a 0-byte backup store to 61440 bytes; both are now findings. `run_pipeline.py --lookback
  nan` ran as `--lookback 0`, and `run_retention.py --keep-days 1e305` failed at exit 1 after
  the gate record; both now exit 2 first. `prepare_release.py` refuses a `--date` not spelled
  `YYYY-MM-DD`. (#252)
- **The pipeline refuses a non-finite cursor, and compliance and SLI checks no longer follow
  links or misreport.** A `NaN` cursor made every cycle read zero events while
  `detection-backlog` graded `met`; it is now a `CursorError`. The corpus check ran an `attack/`
  package planted under the root it graded, a symlink at `evidence.jsonl` carried evidence
  outside the root, and `backup-present` counted a symlinked backup; each is refused. A run with
  no automated controls is chained as `attention`. (#251)
- **Ingest claims BOM-prefixed records and recognizes auditd only on its own fields.** A JSON
  record behind a UTF-8 BOM was carried verbatim, mail `Body` included; the mark and whitespace
  are now stripped at both edges before detection. A known auditd `type` plus any `msg` was
  claimed as auditd; `msg` now corroborates only when it starts with the
  `audit(<epoch>.<ms>:<serial>)` stamp. On bytes, `MAX_RAW_BYTES` applies before decoding, and
  ISO timestamps share the numeric plausibility window. (#250)
- **The incident report escapes the AI narrative, and mapping, response and risk inputs are
  validated.** Model output was written verbatim, so a heading, an image beacon or a NUL byte
  reached the report and the PDF; it is now escaped like log fields. The mapping ruleset raises
  `MappingStoreError` for every anomaly, refuses duplicate keys and applies `MAX_STORE_BYTES`
  across all files. Technique ids must be ASCII `T1234` or `T1234.001`, and risk scores finite
  and within 0..100. (#249)
- **The Pages deploy runs only for a CI push to `main` in this repository, and write scopes sit
  on the job.** A fork's pull request from a branch named `main` could enqueue a deploy under
  the approval gate and cancel one already waiting. The gate now also checks the event, head
  branch and head repository, the `pages` concurrency group is on the `deploy` job, and
  `pages.yml` and `dependabot-automerge.yml` grant writes per job. A manual CI dispatch on
  `main` no longer refreshes Pages; dispatch `pages.yml`. (#248)
- **Correlation no longer joins hosts on placeholder or mis-shaped values, and `attest()` reads
  one snapshot.** `10.0.0.5` and `10.0.0.7` in a hostname field both became host `10`, and
  loopback spellings such as `0:0:0:0:0:0:0:1` were join keys; addresses are judged on the
  parsed value and only a wholly DNS-shaped name is short-formed. `attest()` raised "attestation
  is inconsistent" when a commit landed mid-read; it now reads in one transaction. `prune`
  refuses a non-finite threshold, and the schema and its version row commit together. (#247)
- **Containment refuses links, and the LLM adapter checks egress per request and fails closed.**
  A quarantine path swapped for a symlink or hard link changed the mode of a file outside the
  root; each act now uses one `O_NOFOLLOW` descriptor with one link. `agents/tools/llm.py`
  checked `host` only at construction and followed redirects and `http_proxy`; it now checks
  each request, refuses every 3xx, uses no proxy and raises `ValidationError` on a malformed
  reply. A Sigma list under a bare field is any-of. (#246)
- **The policy bundle loader is strict, and a planted file can no longer hang or half-write the
  audit chain.** A repeated `allow` key enforced a grant the first key showed empty; duplicate
  and unknown keys, a `version` other than the integer 1 and a non-`deny` `boundary_crossing`
  are now refused. A FIFO at `audit.log.lock`, `audit.log` or `audit.log.sig` hung `record()` or
  `verify_report()`; every chain open now refuses a symlink or non-regular file. The head
  signature is staged before the append, so a failing signer leaves no unsigned entry. (#245)
- **The intel single-source cap counts only feeds asserting `malicious`, and the intel and
  ATT&CK loaders fail closed.** Feed A `benign` plus feed B `malicious` returned `malicious`
  uncapped, as did an IP declared `md5`; only `EXEMPT_SHAPES` values escape the cap now, and an
  upstream must be a lowercase hostname, not an IPv4 literal. Suppression missed
  `::ffff:10.0.0.1`, and `never_flag.json` loaded `2886729729` as `172.16.0.1/32`; entries must
  be canonical strings. Malformed JSON raises each loader's own error. (#244)
- **The dashboard escapes log-derived text before Markdown and fails closed on a hostile audit
  chain.** A `src_ip` holding a Markdown image reached `st.markdown` verbatim, so the analyst's
  browser would fetch an attacker-chosen URL; such values now pass through
  `dashboard/markdown_safety.py` and reports render with `st.code`. `load_chain_view` raised
  tracebacks or hung on non-UTF-8, nested, FIFO or oversized chains; the approvals tab now shows
  each as an error. `ensure_ollama_running()` tries `ollama serve` once per process. (#243)
- **A lock path that is not a regular file makes the four scheduled CLIs exit 2 instead of
  hanging or following it.** A FIFO with no reader hung every pass, one with a reader let the
  pass run at exit 0, and a symlink had its target chmodded or, if dangling, created outside the
  lab-data root. The lock is one `os.open` with `O_NOFOLLOW` and `O_NONBLOCK`, checked with
  `S_ISREG` on the descriptor. A symlinked lock file, such as one moved onto tmpfs, is now
  refused. (#228)
- **The four scheduled CLIs now set their lock directory to `0o700` on every run.** `mkdir` does
  not change an existing directory's mode, and only `run_backup` followed it with a `chmod`, so
  `data/collect/` and `data/pipeline/` kept whatever mode they were created with. The four
  copies of the lock code are now one module, `scripts/_locking.py`. (#225)
- **`AUD-03` no longer tells its attester to sign on `scripts/report_sli.py`'s exit code.** The
  report read exit 0 and `met=8` before and after a prune removed 24 of 24 events, and the hint
  becomes the evidence `detail` verbatim. It now asks for `store-readable`'s row counts and says
  not to attest while they are zero or below the last attestation until a retention pass and a
  backup manifest account for the drop. The description states that nothing enforces this.
  (#223)
- **Retention no longer charges already-read events to a stalled cycle, and `--before` bounds an
  `--apply` to its dry run.** The unprocessed figure was derived by subtraction and counted the
  read part of the cursor's own commit; it is now counted through the keyset with
  `EventStore.count_before(after=...)`. The threshold was re-derived from the clock, so a dry run
  reported `events_matching` 7 and the apply removed 12. `--before <epoch>` caps the window at
  `min(--before, now - --keep-days)`. (#222)
- **The §7.1 secret gate can run, and CI now runs it.** `$(git ls-files)` word-split the 58
  tracked paths with spaces and exited 2 having scanned nothing. The command is now
  NUL-delimited and ends with `--`, since a tracked file whose name begins with a dash was read
  as a flag and exited 0 unscanned. CI ran only gitleaks, which stayed green while this gate was
  red on two findings unbaselined since #217; `.github/workflows/ci.yml` now runs both. (#221)
- **A raised `--batch` or a retention pass no longer silently shrinks an incident.** Context
  shared one row ceiling with the batch, so `--batch 10000` reported zero incidents where
  `--batch 1000` found a score-52 one; half the ceiling is now reserved for context when
  `--lookback` is non-zero. Retention could delete rows the lookback re-reads (score 52 fell to
  30); `scripts/run_retention.py` now keeps `--lookback-margin` seconds behind the cursor,
  defaulting to `pipeline.DEFAULT_LOOKBACK`. (#219)
- **Concurrent writers and log rotation can no longer fork an audit chain.**
  `AuditLogger.record` read the last entry and appended with no lock, so two writers produced
  seqs `[0, 0]`, and `run_retention.py` and `run_backup.py` write `data/events/audit.log` under
  different pass locks. `record` and `apply_retention` now hold a blocking `LOCK_EX` on a
  `<chain>.lock` sidecar. The head signature is replaced atomically and `verify_report` takes a
  shared lock, so an intact chain no longer reads broken mid-write. (#218)
- **Indicators come only from what an event retains, so withheld prose no longer becomes
  observables.** An unclaimed record's raw text was scanned while its un-modelled values were
  withheld, storing fragments such as `Mr.Jones` and `44.Smith` as observables. The first fix
  scanned one serialized string, so a long modelled field pushed a later URL past
  `MAX_FIELD_LEN` (#215); the second scanned leaves `MAX_RAW_EXCERPT` had cut (#216). An
  indicator only in an un-modelled field is no longer extracted. (#214, #215, #216)
- **Scheduled CLIs refuse a relative or filesystem-root `--root`, and audit maintenance fails
  closed.** An unset `$IANUA_ROOT` passed every check and built a shadow `data/` tree in the
  working directory; `store.paths.validated_root` now requires an existing absolute directory
  other than `/`. `scripts/audit_maintenance.py` exits 2 when `--log` holds no log, and no
  longer renames a directory named by `--log`. Every chain reader resolves `verifier_from_env`,
  so an Ed25519 head signature is checked rather than reported `unsigned`. (#213)
- **The private security-advisory link in the issue chooser names the real repository.**
  `.github/ISSUE_TEMPLATE/config.yml` shipped the `OWNER/REPO` placeholder, which 404s, and with
  `blank_issues_enabled: false` it was the only route offered to a reporter. It now names
  `IRsoctierDT/IANUA`. Issues are disabled, so the defect was latent.
  `tests/unit/test_github_config_placeholders.py` sweeps `.github/` for placeholders and foreign
  slugs. (#211)
- **An unrecognized line of 2049-4096 characters no longer breaks every later cycle, the event
  database is owner-only, and incident reports leave the git tree.** `message` was bounded at
  `MAX_RAW_EXCERPT` but validated at `MAX_FIELD_LEN`, so every `query` after the write raised
  `MalformedProjectionError`. `EventStore.open` narrows the database and its sidecars to 0o600
  in a 0o700 directory, an existing store included. Reports default to `data/reports/`, and a
  destination inside the repository but outside `data/` is refused. (#206)
- **The collector no longer strands events behind the cursor, skips the rest of an over-long
  line, or swallows auditd's nested fields.** One `ingested_at` per pass let a cycle save a
  cursor inside the tie group, leaving 30 of 60 events permanently unread; each source is now
  stamped before its own commit. An over-long line advanced past bytes it never emitted (4505 of
  5410 bytes lost) and now advances by what it emitted. auditd's nested `msg=` payload pairs
  are merged, first occurrence winning, and `?` and `(none)` join `NEVER_JOIN`. (#205)
- **The detection cycle's lookback no longer hides incidents, and a failed report no longer
  loses them.** A newest-first limit applied before filtering left a backlogged store with 200
  events read and 0 correlated; the read is now bounded by `Query.ingested_before`. A wider
  window could push a join key past `max_entity_fanout`, so incidents only the narrow window
  finds are now kept. `scripts/run_pipeline.py` reports before saving the cursor, renames the
  JSON key `cursor_advanced` to `cursor_advancing`, and gains `--include-seen`. (#203)
- **Two false compliance attestations are withdrawn, and MAN-01 now claims only what `main`'s
  rulesets enforce.** MAN-01 and MAN-02 read ATTESTED on claims the GitHub API disproved. Both
  now read MANUAL, and trust-page coverage falls from 16/16 to 14/16 on all three frameworks.
  MAN-01 no longer claims pull-request-only merges or review. (#195, #196, #197)
- **`release.yml` can republish a tag cut before `scripts/release_notes.py` existed.**
  `release-on-merge.yml` dispatches with `--ref main`, so main's recipe runs against the tag's
  tree, and the notes step #193 added would have failed on the missing script for every tag that
  predates it, v2.2.0 included. The step now warns and falls back to `--generate-notes` when the
  script is absent. New releases still get the curated notes through `--notes-file`. (#194)

### Security
- **Pillow 12.3.0 → 13.0.0, unblocked by Streamlit 1.66.0 → 1.66.1; certifi and virtualenv
  bumped with it.** `pip-audit` began failing every pipeline, `main` included, on 27 newly
  published advisories in the pinned closure: 24 in Pillow 12.3.0, all fixed in 13.0.0, two in
  virtualenv 21.14.5 and one in certifi 2026.6.17. Pillow could not move on its own, because
  Streamlit 1.66.0 declares `pillow<13,>=9.2.0`. Streamlit 1.66.1 declares `pillow<14,>=9.2.0`,
  and reportlab 5.0.1 (the other dependent) declares `pillow>=9.0.0`, both read from the published
  metadata. The `dashboard` floor is raised to `streamlit>=1.66.1` so a resolution cannot fall back.
  `uv lock --upgrade-package` changed exactly those four packages and the project floor, with none
  added or removed. Both pip locks were regenerated by `scripts/refresh_locks.py` and the SBOM by
  the `security/sbom/README.md` procedure, still 227 components. `pip-audit` on the new lock:
  "No known vulnerabilities found". This supersedes #267, which bumped certifi and virtualenv
  but could not move Pillow.

### Known issues
- **`--help` raises `UnicodeEncodeError` on an ASCII-only stdout in fourteen CLIs under
  `scripts/`.** A stdout that cannot encode a character in the help text is enough, such as
  a forwarded locale the host never generated. Measured on `scripts/run_retention.py`:
  `PYTHONIOENCODING=ascii` exits 1 with the traceback, and `PYTHONIOENCODING=utf-8` exits 0.
  So a UTF-8 locale, or that variable, works around it. `scripts/report_sli.py` and
  `scripts/run_backup.py` already escape what such a stdout cannot encode (#281).

## v2.2.0 — Release Automation & Control Integrity — 2026-10-13

### Added
- Session-only review of redacted IANUA-Broker JSON scan reports with finding
  filters and remediation guidance in the Streamlit dashboard.
- Baseline/current comparison with new, changed, unchanged, resolved, and
  incomplete-inspection-aware not-observed findings.
- Release automation: `scripts/prepare_release.py` bumps every version
  surface atomically (fail-closed, full rollback), and
  `release-on-merge.yml` tags the CI-verified commit and dispatches the
  signed release once a human approves the `release` environment
  (runbook: `docs/RELEASING.md`).
- **30-day attestation warning window** — `scripts/build_trust_page.py` warns
  on a separate advisory channel 30 days before a manual-control attestation
  lapses, emitted as a `::warning::` workflow command so it lands on the
  Checks tab. Lapsed attestations are reported only by the failing gate, never
  through both channels.

### Documentation
- Research record: 2026 security scanner landscape and ranked IANUA feature
  backlog (`research/2026-10-09-security-scanner-landscape.md`).
- **Path and assertion reconciliation audit**
  (`docs/PATH_RECONCILIATION_AUDIT.md`) — a repo-wide audit of drift between
  what this repository asserts about itself and what is true, with a per-stage
  remediation tracker. Its structural finding: derived artifacts are gated by
  eleven `--check` scripts, the repository's self-description by none.

### Removed
- **`.github/SECURITY.md`** — GitHub resolves a security policy from `.github/`
  before the repository root, so the 18-line stub was the policy the Security
  tab served while the detailed 83-line root `SECURITY.md` sat shadowed. The
  stub described itself as "a pointer so the two can never diverge" and was in
  fact a partial copy of five substantive items, which is how it diverged.
  Deleting it makes the root policy the served one. Nothing unique was lost;
  no generator emits the path; nothing linked into it; and both gates that
  read `SECURITY.md` resolve the repository root, so neither is affected.

### Fixed
- Add an explicit release-assets dispatch that builds and validates before
  creating a release, supports repair of existing releases without moving tags,
  and retains assets with SHA-256 checksums for publication recovery.
- **Attestation-expiry gate was inert** — it compared expiry against the frozen
  committed snapshot date, which only moves on `--snapshot`, so the comparison
  stayed false past the expiry date and no lapse could turn CI red. It now
  evaluates `Attestation.valid_on` against the current UTC date, sharing one
  definition of "current" with the compliance engine, and checks the window's
  lower bound so a post-dated attestation no longer passes.
- **Dependabot tool bumps routed to the wrong group** — `dependency-type:
  "development"` matched nothing, because everything in
  `[project.optional-dependencies]` classifies as production, so every ruff,
  mypy and pytest bump fell through to the human-review-only `runtime` group.
  Tools are now matched by name, with the groups disjoint by construction so
  no reordering can reroute a bump.

### Security
- **Dependabot auto-merge gated on the pushing actor, not just the author** —
  the job checked `pull_request.user.login`, which stays `dependabot[bot]`
  whoever pushes, so a human push to a `dependabot/*` branch was never
  excluded as the control's own comment claimed, and `fetch-metadata`'s commit
  verification did not supply the exclusion either. Auto-merge now requires the
  author, `github.actor` and `github.triggering_actor` to all be Dependabot,
  failing closed so a human-touched bump is merged by a human.

## v2.1.0 — Detection Intelligence & XDR Foundation — 2026-10-05

### Added
- **Multi-source telemetry ingest (`ingest/`)** — the XDR front door. Ten
  parsers across five domains (Sysmon and auditd; Zeek and Suricata EVE; AWS
  CloudTrail and Azure Activity; Entra ID sign-ins and Okta System Log;
  Defender for Office 365 and Google Workspace) normalize into one
  `NormalizedEvent`, so classification, ATT&CK mapping, behavioral matching,
  and response planning stop caring which product emitted a record. A
  normalized event bridges to the existing detection content through
  `to_match_view()`, which the Sigma evaluator consumes directly.

  Three rules govern the layer, each backed by tests rather than by prose:
  **recognition is never a guess** — a record is parsed only when one parser
  signature claims it on distinctive keys, and a record two signatures claim
  is attributed to neither, because mis-attributing a cloud record to an
  endpoint parser produces a confident wrong analysis; **nothing is dropped**
  — oversized, over-nested, undecodable, and type-confused records still
  yield an event with `parse_status` demoted and a note saying what happened;
  and **nothing is ambient** — no clock (a substituted "now" would fabricate
  the ordering correlation depends on), no filesystem, network, subprocess,
  or dynamic exec, asserted over the package's AST. Email is held tighter
  still: `EmailContext` has no body field, and a security test proves no
  parser in any domain reads one.
- **OCSF classification for structured events** — `normalize_source_event()`
  keys off `(source_type, activity)` rather than re-deriving a class from
  prose, and reports `mapped: False` when it fell back to a domain default or
  Base Event, so "classified" is never confused with "defaulted".
- **Detection-intelligence layer** (tracked plan:
  `docs/DETECTION_INTELLIGENCE_PLAN.md`) across three merged slices:
  `attack/` — a version-pinned, hash-verified local MITRE ATT&CK corpus
  (Enterprise 19.2) with tombstoned revocations and merge-blocking reference
  gates; `agents/mapping/` — the MITRE mapper's if/elif ladder replaced by a
  committed, digest-gated ruleset with multi-technique attribution;
  `intel/` — a first-party behavioral threat-intelligence library
  (ATT&CK-anchored, review-aged) plus a synthetic atomic seed with per-type
  confidence decay, never-flag policy suppression, and two-source
  corroboration. The Sigma condition evaluator gained real operator
  precedence and parentheses (previously `a and not (f1 or f2)` evaluated
  wrong), and incident-report rendering now sanitizes untrusted text in all
  three Markdown positions it reaches. Runtime dependencies remain empty.
- **Apache-2.0 licensing** — the repository carried no license, which legally
  means *all rights reserved*: the public could read the code but not use,
  fork, or build on it. Now licensed under Apache-2.0 (canonical text fetched
  from apache.org, not reproduced from memory), chosen over MIT for two
  properties this project needs: an express **patent grant**, and §6's
  explicit **non-grant of trademark rights**, which keeps the IANUA marks
  reserved while the code itself is open.
  - `LICENSE` — full Apache-2.0 text, copyright attributed to the author
    declared in `pyproject.toml`.
  - `NOTICE` — attributions and reservations: IANUA trademark reservation
    (fork freely, brand it your own), descriptive third-party marks
    (MITRE ATT&CK®, NIST, OWASP®, CIS®, CompTIA®, Sigma, SOC 2®, ISO 27001),
    and content provenance stating that knowledge-base entries are original
    summaries citing primary sources, detection rules are original work,
    compliance mappings are this project's interpretation rather than
    certification or advice, and sample logs are synthetic.
  - Machine-readable metadata: `pyproject.toml` uses the PEP 639 SPDX
    expression with `license-files`, `package.json` declares the SPDX id, and
    the CycloneDX SBOM's **root component** now carries its own license so
    consumers see the terms of the artifact, not only of its dependencies.
    Verified in a real build: the wheel emits `License-Expression: Apache-2.0`
    and bundles both LICENSE and NOTICE.
  - Human-facing: README license section and governance-table rows, a
    `CONTRIBUTING.md` inbound=outbound clause (Apache-2.0 §5, no CLA), and a
    copyright line plus License link in the Pages footer.
  - `docs/IP_AND_LICENSING.md` records the reasoning so it does not have to be
    reconstructed later: why Apache-2.0 over MIT (§3 patent grant, §6
    trademark non-grant), why the copyright holder is the individual author
    rather than the GitHub handle (pseudonymous-term and enforcement friction;
    assignable to an entity later), why no LLC yet and what would trigger one,
    the trademark sequencing constraint (an application must name the owner,
    so the entity decision comes first), and the patent position — public
    disclosure already forecloses absolute-novelty jurisdictions, and
    Apache-2.0 §3 licenses your patents to users anyway, so anything genuinely
    patent-worthy must be held back and filed before publication. Facts are
    separated from judgment, primary sources are cited, and the items needing
    an attorney or CPA are named explicitly.

### Added
- **Adversary-in-the-Middle (T1557) detection coverage, end to end** — the
  agent vocabulary had no concept of on-path attacks; ARP poisoning logs fell
  through to `unknown security event` (severity `unknown`) or were absorbed by
  the generic `ids alert` rule. Now wired through every layer:
  - **Detection content**: `arp_cache_poisoning.yml` (base rule — IP-to-MAC
    rebinding anomalies, with a DHCP-lease filter so legitimate churn is not
    alerted) and `arp_cache_poisoning_burst.yml` (correlation — ≥3 anomalies
    from one MAC in 5 minutes, `critical`).
  - **SOC Analyst Agent**: new `arp spoofing` event type classified *before*
    the generic IDS rule (an IDS alert about ARP spoofing is still AiTM
    activity, and the specific class carries the T1557 mapping), triaged
    `high` on a single indicator — AiTM setup precedes credential and session
    interception.
  - **Sequence correlation**: `arp_spoof_burst` pattern (≥3 anomalies per
    validated source, `critical`), keyed per source so unrelated hosts never
    merge into a false burst, with containment-first recommended actions
    (isolate the MAC at the switch port, capture before disturbing, rotate
    credentials used on the segment, enable dynamic ARP inspection).
  - **MITRE Mapper**: T1557 mapping whose recommended investigation prompts
    the analyst to rule out DHCP churn and VIP failover before treating the
    rebinding as hostile.
  - **Detection Matcher**: `arp_spoof_burst` → T1557/T1557.002, so a burst
    finding cross-references the correlation rule (and only it — the base rule
    shares the tags but is single-event).
  - Bundled `sample-logs/arp_spoofing.log` scenario in the dashboard batch tab
    for one-click testing. Ten new tests across the four layers.

### Added
- **Business Proposal + Legal/Compliance agents advanced to active status** —
  the two "business cell" agents the landing page still carried as idle/review
  are now active-grade:
  - *Legal/Compliance*: **multi-topic classification** fixes a real
    correctness gap — first-match-wins silently dropped checklists when an
    inquiry crossed areas (the agent's own canonical example, a subpoena for
    customer data, lost the litigation checklist with its preservation and
    response-deadline items; it now gets both regimes' checklists, merged and
    deduplicated). Adds fail-soft **local knowledge-base grounding**
    (framework notes as supporting context, never authority) and a
    **counsel-ready intake memo** renderer that separates facts, assumptions,
    and unknowns per the governance rules, leads with the mandatory
    disclaimer, and collapses untrusted text so it cannot inject Markdown
    structure. `topic_area` stays as the primary area for backward
    compatibility.
  - *Business Proposal*: **charter-structured SOW renderer** following the
    AGENTS.md §9 deliverable format (Executive Summary · Objectives ·
    Architecture/Process · Implementation Steps · Risks · Cost Considerations
    · Future Enhancements) with cost cells as explicit human-estimation
    placeholders — the agent still never invents pricing, timelines, or
    commitments — and the same injection-resistant line collapsing.
  - Landing-page agent grid flips both to `active` with updated capability
    descriptions. Ten new tests pin the multi-topic merge, memo/SOW structure
    and ordering, placeholder-only costs, and injection resistance.
- **Sequence findings now cross-reference Sigma correlation rules end-to-end**
  — `DetectionMatcherAgent.match_for_finding` / `match_for_sequence` map a
  correlated finding's pattern (`brute_force`, `auth_failure_then_success`) to
  the ATT&CK techniques describing it and return only Sigma **correlation**
  rules covering those techniques — a base single-event rule that merely
  shares the tag is never presented as covering a multi-event pattern.
  Matches carry the pattern they cover, deduplicate across findings, and rank
  most-severe first. The orchestrator's `process_sequence` attaches them
  (`sequence_detections`), the incident report gains a "Matching Detections"
  subsection under Sequence Correlation, and the dashboard batch tab renders
  them — closing the loop between sequence triage and detection engineering,
  the way single events already close it via `match_for_event`. Deterministic,
  read-only, fail-soft (unknown patterns and malformed findings yield no
  matches); pinned by five new tests against the real corpus.

### Changed
- **Generated docs 00-09 refreshed to v2 reality** — the numbered root docs
  (architecture, roadmap, agent blueprints, environment setup, governance
  rules, portfolio tracker, first-build sprint, Codex review workflow,
  master blueprint) plus the adjacent generated docs (dashboard concept,
  12-month roadmap, operator workflows) had been untouched since the initial
  Master v1 scaffold. Their templates in `generate_docs_from_design.py` now
  describe the shipped v2.0.0 platform: all eight blueprints built (with the
  supporting agents), sequence correlation, verified citations,
  embedded-by-default Qdrant, policy/audit enforcement, Codespaces setup
  path, and the enhancement-not-new-surface build stance. Roadmaps mark
  completed cycles honestly instead of presenting finished work as plans.
- **Doc generator no longer overwrites the curated README** — `README.md`
  removed from the generator's outputs; regenerating docs can no longer
  destroy the hand-maintained project README (this bit once — the exclusion
  is the permanent fix, documented in the generator's docstring).

### Security
- **PDF report pipeline hardened against injection and SSRF** — incident
  reports interpolate untrusted log content, and the Markdown → HTML →
  WeasyPrint path passed raw HTML through and fetched external resources
  during rendering. `scripts/convert_report_to_pdf.py` now (1) escapes
  `&`/`<` *before* Markdown rendering, so embedded markup (`<script>`,
  `<img src=…>`) becomes inert visible text while every report construct
  (headings, tables, fences, inline code) renders unchanged, and (2) renders
  with a **deny-all URL fetcher** (`base_url=None`), so report content can
  never trigger network requests (blocks metadata-endpoint SSRF, exfil
  beacons, `file://` reads). Renderer imports are lazy; the controls are
  pinned by `tests/security/test_report_pdf_hardening.py`.
- **Audit artifacts created owner-only** — the tamper-evident audit log's
  active file, rotated segments, `.checkpoint` sidecar, and head signature
  are now created `0o600` (directory `0o700`) regardless of the process
  umask; permissions of pre-existing files are deliberately never rewritten
  (operator-chosen schemes are respected). Pinned by
  `tests/security/test_audit_file_permissions.py`.
- **Dashboard input bounds** — server-level upload cap
  (`.streamlit/config.toml`: `maxUploadSize = 10` MB, down from Streamlit's
  200 MB default) plus a 2,000-line batch cap with a visible truncation
  notice — defense in depth against oversized or malicious batch uploads.

### Security
- **CI supply-chain hardening** — every GitHub Action across all five
  workflows (31 references, 12 distinct actions) is now pinned to a full
  commit SHA with a human-readable version comment (immune to tag-rewrite
  attacks; Dependabot keeps updating the pins). Every `actions/checkout` sets
  `persist-credentials: false` — no job in this repo pushes with checkout
  credentials, so none keeps a write-capable token on disk. Pre-commit now
  mirrors CI more faithfully: bandit gains the `mcp` scope, mypy covers the
  full CI scope, and the stdlib-fast drift gates (rename guard, status-page
  sync) run locally before commits reach CI.
- **Repo hygiene: generated third-party content untracked** —
  `node_modules/` (45 MB, 6,750 files) and `qdrant_storage/` (Qdrant server
  state) removed from git and gitignored; the dependency set remains fully
  captured by `package-lock.json` + the attested npm SBOM, and vector
  collections regenerate from `knowledge-base/` via the ingest scripts.
- **Qdrant embedded-by-default** — new `rag/qdrant.py::make_client()`
  consolidates ten hardcoded `localhost:6333` client sites; with
  `QDRANT_URL` unset the client runs **in-process** (vectors under
  `QDRANT_PATH`, default `./data/qdrant`) with **zero listening ports** —
  no service, container, or daemon. Setting `QDRANT_URL` opts in to a
  server (compose lab stack). Semantic KB search now works in Codespaces
  and minimal installs; keys documented in `.env.example`.
- **Secret-scanning baseline committed** — `.secrets.baseline`
  (detect-secrets 1.5.0) makes the pre-commit hook enforce; the two
  baselined findings were human-reviewed and are false positives (the
  policy engine's `secret_handling` action-class labels, not credentials).
  A repo-root `.gitleaks.toml` (default rules extended) allowlists the
  baseline file by path: its SHA-1 digests of the reviewed strings trip
  gitleaks' generic-api-key rule, so without it the two secret scanners
  fight — one's allowlist is the other's "leak". Digests of non-secrets
  are unrecoverable; real secrets anywhere else are still caught.

## v2.0.0 — Master v2 STICHES Edition: the IANUA identity era

**Milestone: the platform is IANUA everywhere (repo, docs, Pages, dashboard,
SBOM), the SOC pipeline correlates sequences end-to-end from agents through
reports to the dashboard, retrieval is rarity-weighted with verified passage
citations, audit verification produces located forensics, and the whole
platform is testable from a browser in one click. Edition identity advances
to Master v2 STICHES; every agent reports v2.0.0 automatically via the
pyproject-derived version.**

### Changed — foundations refreshed for v2
- **Charter (`AGENTS.md`) brought current** — the §4 layout tree now maps the
  real repository (dashboard, knowledge-base, security/sbom, devcontainer,
  portfolio, sample-logs…); §7 gate commands match CI's exact scopes
  (`mypy agents scripts tests dashboard mcp rag`,
  `bandit -c pyproject.toml -r agents scripts mcp`, plus the drift-gate
  checks); §8 documents the pipeline as it exists (CodeQL, dual-Python tests,
  sandbox enforcement, read-only drift gates, and the **human-gated Pages
  deploy, kept by design**). `CLAUDE.md` follows via symlink.
- **Security policy consolidated and updated for v2** — root `SECURITY.md` is
  the canonical policy (supported versions 2.0.x; components-in-scope table
  covering the policy/audit layer, sandbox, dashboard, detections, and
  verification CLIs; the full current control set: SAST+CodeQL, SCA+SBOM
  drift gates, secret scanning, tamper-evident audit with signing, sandboxed
  tool execution, least-privilege CI, human-gated deploys).
  `.github/SECURITY.md` is now a pointer with the private-reporting
  essentials, so the two copies can never diverge again.
- **`DESIGN.md` module map completed** — dashboard, knowledge-base, and
  security/sbom rows added with their invariants.

### Security
- **gitpython bumped 3.1.50 → 3.1.54** (transitive, via streamlit) — clears
  GHSA-2f96-g7mh-g2hx, GHSA-v396-v7q4-x2qj and GHSA-956x-8gvw-wg5v (all fixed
  in 3.1.51), which were failing the CI `pip-audit` SCA gate. `uv.lock` is the
  source of truth; derived pip locks, `python.cdx.json` and the merged SBOM
  were regenerated (`pip-audit` now reports no known vulnerabilities; lock and
  SBOM drift gates verified in sync).

### Added
- **One-click interactive test environment (GitHub Codespaces)** — new
  `.devcontainer/devcontainer.json`: from the repository page (Code →
  Codespaces → Create) the container installs `.[dev,dashboard]`, auto-starts
  the Streamlit dashboard, and forwards port 8501 (private to the owner), so
  every feature is testable in the browser with zero local setup. GitHub Pages
  is static and cannot run the app; this is the supported "test it from
  github.com" path (documented in the README Quickstart).
- **Bundled sample scenarios in the Batch tab** — a fixed allow-list of
  deterministic fixtures from `sample-logs/` (SSH brute force,
  failures-then-success) loadable without preparing an upload, so sequence
  correlation, verified citations, and the incident report are one click away.
- **Knowledge-base search fails soft** — `search_kb_resilient()` tries the
  Qdrant semantic backend and degrades to the offline lexical
  `KnowledgeBaseAgent` corpus when Qdrant/embeddings are unavailable, with the
  serving backend labelled in the UI (degraded results are never passed off as
  the primary path). Heavy imports are now lazy, so the dashboard starts on a
  minimal install. Covered by `tests/unit/test_kb_search.py`.

### Changed
- **Dashboard batch flow upgraded to the correlated sequence pipeline** — the
  Streamlit "Batch Processing" tab now runs `OrchestratorAgent.process_sequence`
  once over the uploaded log (one deterministic pipeline run) instead of N
  independent per-line `process_log` calls that could not see multi-event
  patterns. The tab surfaces the sequence verdict (severity, score, event
  count, summary), the **Correlated Findings** (pattern, source, severity,
  contributing event numbers), a per-event breakdown table (now including the
  extracted source), sequence-wide threat intelligence, the **verified cited
  passages** with char offsets, and the generated sequence incident report.
  Empty uploads get a friendly warning instead of the pipeline's fail-closed
  exception surfacing as a traceback.

### Fixed
- **`sigma_eval` now supports `endswith`** — the modifier nearly all published
  endpoint Sigma content is written against (`Image|endswith: '\\cmd.exe'`).
  Its absence made such a rule raise rather than match: loud, but unusable.
- **OCSF class 1008 is Event Log Activity**, not File System Activity (that is
  1001). The uid on the `log tampering` mapping was always right; only the
  label was wrong.
- **IANUA rename completed; rename tooling repaired** — `scripts/rename_to_ianua.py`
  no longer rewrites or scans its own source (its `REPLACEMENTS` table contains
  the legacy identifiers by design, so `--apply` used to collapse the table to
  identity mappings and `--check` then flagged every occurrence of the *new*
  name — the workflow could never pass). The script now excludes itself and
  local cache directories (`.mypy_cache`, `.pytest_cache`, `.ruff_cache`,
  `__pycache__`, `htmlcov`), and is `ruff format`-clean (the unformatted file
  was failing CI static analysis for every PR). The remaining legacy
  pre-IANUA project identifiers across docs, detection content, dashboard, scripts, the status
  page, and SBOM metadata were migrated with the fixed script (deterministic,
  idempotent; `--check` is clean and drift gates — status page, SBOM, locks —
  stay green).
- **Canonical repository identity across the Pages site and dashboard** —
  the GitHub Pages landing (`docs/index.html`) now links to the renamed
  repository with its canonical casing (`github.com/IRsoctierDT/IANUA`,
  including the clone/`cd` quick-start snippet); two identity strings that the
  line-based migration missed because they were **wrapped across lines**
  (`detections/README.md`, the AGENTS.md closing charter) are fixed by hand;
  the status page tagline and the Streamlit dashboard caption now describe the
  IANUA platform (SENTINEL remains the landing page's design wordmark only).
  Status page regenerated in sync.
- **Rename workflow converted to a least-privilege guard** — the
  `Complete IANUA rename` workflow no longer checks out a fixed side branch
  with `contents: write` and auto-pushes; it now runs a read-only
  `rename_to_ianua.py --check` against the ref under test on every PR (same
  check name, so branch protection is unaffected), failing only if a legacy
  identifier is reintroduced.

### Added
- **Deepened audit-verification tooling** — `AuditLogger.verify_report()`
  returns a structured diagnosis instead of a bare bool: entry/segment counts,
  chain head, checkpoint anchor, granular head-signature status
  (`valid`/`invalid`/`stale`/`missing`/`malformed`/`unsigned`/`empty`), and —
  on failure — the first broken segment, line, and kind of break. Malformed or
  corrupted entries are now a located fail-closed *verdict* (previously the
  verifier raised on garbage lines). `verify()` is unchanged in behaviour (thin
  wrapper). New standalone `scripts/audit_verify.py` CLI: read-only chain +
  signature verification for cron/CI/auditors, auto-detecting `AUDIT_HMAC_KEY`
  or the Ed25519 **public-key-only** `AUDIT_ED25519_PUBLIC_KEY` scheme, with
  `--require-signature` to refuse chain-only verification (exit codes 0/2/3).
- **Report enrichment: sequence findings + verified passage citations** —
  incident reports gain a "Sequence Correlation" section (multi-event findings
  from `SocAnalystAgent.analyze_sequence`: pattern, source, severity,
  contributing events) and a "Cited Passages" section quoting the exact
  grounding passages with char-offset locators — labelled "(verified)" only
  when the caller attests that `verify_citations` passed
  (`citations_verified=True`; the report agent never mislabels unchecked
  citations). The orchestrator now
  attaches passage-level citations to `process_log` **only after they pass the
  anti-hallucination check** (`verify_citations`; unverifiable citations are
  dropped, fail-closed), and gains `process_sequence(events)` — the full
  pipeline over an ordered batch: sequence correlation, standard sections
  anchored on the most severe event, threat intel over the sequence-wide
  indicator union. PDF export inherits both sections automatically.

### Changed
- **RAG retrieval precision: rarity-weighted (IDF) lexical scoring** — the
  Knowledge Base Agent's lexical mode and the citation engine's passage
  selection now weight query terms by corpus/document rarity
  (`log1p(N/(1+df))`) instead of counting every term equally. Discriminative
  terms ("kerberoasting") outrank ubiquitous ones ("security") rather than
  tying and falling back to alphabetical/document order. Deterministic,
  dependency-free, same [0, 1] semantics (all-terms match still scores 1.0;
  uniform rarity reduces exactly to the previous fraction). Applies to
  `retrieve()`, `cite()`, and `best_passage()`.

### Added
- **Detection content: five new Sigma rules** (`detections/sigma/`) covering
  gaps in the agent vocabulary — `firewall_block` (base) +
  `firewall_block_burst` (≥20 blocks/source/5m — port-scan correlation, the
  SOC agent's `firewall block` event type finally has content),
  `linux_account_added_to_privileged_group` (T1098) +
  `account_created_then_privileged` (create-then-privilege chain correlation,
  critical), and `linux_command_history_cleared` (T1070.003 defense evasion).
  The existing account-creation rule gained a `name:` so chains can reference
  it. All structurally validated by `tests/test_detections.py`; the Detection
  Matcher Agent picks them up automatically via ATT&CK tags.
- **SOC Analyst Agent: multi-event sequence correlation**
  (`SocAnalystAgent.analyze_sequence`) — correlates an ordered batch of log
  events into findings a single-line analysis cannot see: **brute force**
  (≥3 authentication failures from one source; `critical` when a privileged
  account is targeted) and **possible credential compromise** (failure
  followed by a successful login from the same source; always `critical`).
  Deterministic, fail-closed input validation, no network activity —
  an enhancement of the existing agent, no new surface. Duplicated
  privileged-account logic consolidated into one helper.

### Changed
- **Agent versions now track the platform automatically** — `agents.__version__`
  resolves from `pyproject.toml` (the release source of truth; falls back to
  installed package metadata, then a conspicuous `0.0.0` sentinel), and every
  named agent derives its display name via `agents.versioned_agent_name()`.
  The SOC Analyst Agent — stuck announcing `v0.2` since the platform hit
  `v1.9.0` — and all six other named agents now report
  `"<Agent> v<platform version>"` and update on every release without manual
  edits. A drift-gate test (`tests/unit/test_agent_versioning.py`) fails the
  build if any agent hard-codes a version again.

### Fixed
- **GitHub Pages deploy failing with "No artifacts named github-pages were
  found"** — the split build/deploy design uploaded the site artifact in the
  build job, then the deploy job waited on the `github-pages` required-reviewer
  gate. When approval came later than the Pages artifact's ~1-day retention, the
  artifact had expired and the deploy failed. Combined build + deploy into a
  single environment-gated job so approval holds the whole job and, once
  approved, the artifact is built, uploaded, and deployed fresh in one shot. The
  human approval gate is unchanged; only the structure that made an approved
  deploy fail was fixed.

## v1.9.0 — Hardening #2: tamper-evident audit, sandboxed tools, verifiable RAG

**Milestone: the policy/audit layer is enforced at the tool surface, tool
execution is containerized, the supply chain is attested end-to-end, and RAG
answers carry verifiable citations.**

### Added — policy & audit
- **Policy engine + tamper-evident audit log** — default-deny action
  classification (AGENTS.md §5.1 approval gates codified), enforced at the MCP
  tool surface via a shared policy-guard primitive; declarative policy bundle
  loader with a staged report mode; the AGENTS.md §6 operating roles codified.
- **Audit-log hardening series**: tamper-evident rotation & retention;
  HMAC head-hash signing; asymmetric **Ed25519 signing** via a pluggable
  `Signer`; on-demand retention plus a scheduled maintenance CLI.

### Added — sandboxed tool execution
- **Rootless seccomp/AppArmor container sandbox** for MCP tool execution, with
  digest-pinned image guard and per-tool profiles.
- **Real-container CI enforcement job** (`Sandbox enforcement (Linux
  container)`) with non-vacuous tests.

### Added — RAG & reporting
- **Verifiable passage-level source-citation engine** — every retrieved claim
  cites the passage it came from.
- **Persistent SQLite vector store** (`rag/` now in the mypy gate).
- **Local-LLM narrative generation** (opt-in → on-by-default): Ollama and
  llama.cpp backends, **GBNF grammar-constrained** structured output.
- **PDF export** for incident reports (reportlab, pure-Python).
- Sigma **detection rules, correlations, and structural validation** wired into
  the SOC pipeline (detection coverage in reports).

### Added — supply chain & CI
- **CycloneDX SBOM** (Python + npm, merged, purl-complete) with vulnerability
  triage; **Sigstore-signed SBOM** and **SLSA build-provenance attestations**
  on every main build.
- **`uv.lock` as dependency source of truth**; hash-pinned dev toolchain
  installed under `--require-hashes` in CI; lock/SBOM **drift gate**
  (`sbom-sync`) fails closed.
- **Deterministic lock regeneration** (`scripts/refresh_locks.py`) — constrains
  resolution to `uv.lock`'s exact pins with PEP 508 marker evaluation.
- **Daily scheduled SCA scan** of the committed lock on main
  (`security-scan.yml`) so advisory decay is detected within a day.
- **Dependabot**: daily GitHub Actions cadence; grouped uv/npm updates;
  **auto-merge for low-risk groups only** (dev-toolchain, actions — patch/minor,
  gated on required status checks). Branch ruleset requires the 7 core CI
  checks before merge.
- **Property-based fuzzing** of tool input validators (`tests/security`).

### Added — site & docs
- **Command Center status page** (`scripts/build_status_page.py`) — a
  deterministic, offline generator that renders `docs/status.html` and
  `docs/status.json` from one committed source of truth (`docs/status.data.json`).
  Input is schema-validated and fails closed on unknown status tokens; every
  dynamic field is HTML-escaped as defense in depth (covered by
  `tests/security/test_status_page_escaping.py`). Linked from the site nav.
- **CI drift gate** (`status-page-sync`) — fails the build if the committed
  status page drifts from its source data, mirroring the SBOM/lock sync gates.
- **GitHub Pages landing site** with automated (human-approved) deploy;
  dashboard **Command Center UI** (Mission Control, Agent Roster, Activity
  Timeline); **nine component case studies** + hardening roadmap; local lab
  `docker-compose` stack.

### Fixed
- **GitHub Pages deploy deadlock** — the Pages deploy is split into isolated
  build/deploy jobs and now uses `cancel-in-progress: true`, so a run left
  `waiting` on the `github-pages` environment approval can no longer hold the
  concurrency slot and jam every later deploy. The required-reviewer approval
  gate is kept intentionally (human-in-the-loop for deploys, AGENTS.md §5.1);
  only the concurrency defect was fixed. Manual `workflow_dispatch` publishes
  are restricted to `refs/heads/main` so a run can't publish `docs/` from an
  untested branch.
- **Advisory clean-up**: pillow 12.3.0 (PYSEC-2026-2254/-2256/-2257),
  setuptools 83.0.0 (PYSEC-2026-3447), torch 2.13.0 (PYSEC-2025-194) — the
  committed closure audits to **0 known vulnerabilities** at release time.
- SBOM made attestable (CycloneDX `serialNumber`); CI restored on main after an
  invalid workflow file + `uv.lock` drift.

### Quality
- Test suite expanded to **390 passing** (4 environment-gated skips); ruff +
  mypy + bandit green across `agents`, `scripts`, `tests`, `dashboard`, `mcp`,
  and `rag`; coverage gate ≥85% enforced in CI.

## v1.8.0 — Agent suite complete

**Milestone: all eight agent blueprints from `03_Agent_Blueprints.md` are built.**

### Added
- **Knowledge Base Agent** — grounds incident reports in the curated cybersecurity
  corpus; deterministic term-overlap retrieval, wired into the orchestrator and the
  incident report ("Knowledge Base References" section).
- **Opt-in semantic retrieval** for the Knowledge Base Agent (`mode="semantic"`):
  local-embedding cosine ranking via the loopback-only, fail-closed `OllamaEmbedder`,
  with automatic fallback to lexical when Ollama is unreachable.
- **Vulnerability Assessment Agent** — ranks authorized scan findings into a
  remediation priority order (no scanning; unrated findings stay "unknown").
- **Legal/Compliance Research Agent** — triages a legal inquiry into a
  verify-don't-assert authority checklist (no advice, no fabricated citations).
- **Business Proposal Agent** — structures client needs into a reviewable
  proposal / SOW draft (drafts only, no invented pricing).
- **Knowledge Curator Agent** — organizes raw notes into retrieval-ready KB entries.
- **Portfolio Documentation Agent** — drafts READMEs/case studies in the AGENTS.md
  §9 structure.
- **Executive Assistant Agent** — prioritizes tasks/notes into a reviewable plan
  with blockers and a decision-log template.
- **SOC Analyst Agent v0.2 case study** (`docs/case-studies/`).
- Expanded, **source-cited** cybersecurity knowledge base (OWASP Top 10:2025,
  MITRE ATT&CK, NIST CSF 2.0, CIS Controls v8.1, Security+ SY0-701, SOC).

### Changed
- Dashboard SOC tab shows a severity metric and surfaces KB references; dashboard
  dependencies declared (`pip install -e ".[dashboard]"`) and added to the mypy gate.
- `OrchestratorAgent.process_log` takes an explicit `report_path` (test isolation).
- CI hardened: gitleaks `pull-requests: read`, CodeQL v4 + `actions: read`, all
  GitHub Actions bumped to Node 24-native versions; `SECURITY.md` refreshed.

### Quality
- Test suite expanded to **135 passing**, **~93% coverage**; ruff + mypy + bandit
  green across `agents`, `scripts`, `tests`, and `dashboard`.

## v1.7.0
- Fix dashboard health panel integration

## v1.6.0
- Add dashboard knowledge base search

## v1.5.0
- Add category-filtered knowledge base search

## v1.4.0
- Expand chunked ingestion across the full knowledge base

## v1.3.0
- Expand cybersecurity knowledge base sources

## v1.1.0
- Add dashboard documentation and screenshot checklist

## v1.0.0
- Add v1 usage guide and release notes

## v0.9.0
- Add batch log processing CLI

## v0.8.0
- Add CLI runner for incident workflow

## v0.7.0
- Add orchestrator agent

## v0.6.0
- Add PDF incident report generation

## v0.5.0
- Added Threat Intelligence Agent
- Added indicator classification
- Added threat intelligence test suite

## v0.4.0
- Added MITRE Mapper Agent
- Integrated MITRE ATT&CK mapping into incident reports

## v0.3.0
- Added Incident Report Agent

## v0.2.0
- Added chunked RAG pipeline

## v0.1.0
- Initial local AI stack
