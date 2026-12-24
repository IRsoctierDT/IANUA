# TELEMETRY_EVIDENCE.md — Translating Enforcement Telemetry into Audit Evidence

> | | |
> |---|---|
> | **Document** | Design note and auditor guide for `compliance/telemetry.py` |
> | **Status** | Phases 1 and 2 shipped: engine, committed map (v2), CLI, and the `PEP-PROMPT-INJECTION` rule over the screen's records. Phase 3 below is a proposal. |
> | **Owner** | Repository maintainer (human) |
> | **Companion docs** | [`DESIGN.md`](../DESIGN.md) §4 and §11 · [`POLICY_AND_AUDIT.md`](./POLICY_AND_AUDIT.md) · [`PROMPT_INJECTION_SCREEN.md`](./PROMPT_INJECTION_SCREEN.md) · [`IP_AND_LICENSING.md`](./IP_AND_LICENSING.md) |
> | **Purpose** | Turn hash-chained enforcement decisions into one sentence an assessor can test |
> | **Risk level** | Low — read-only, offline, writes nothing; the risk is *overclaiming*, which the design refuses |
> | **Skill level required** | Operator: run one CLI. Map author: framework literacy and the shipped writers' record shapes |
> | **Deployment complexity** | Low — stdlib only; needs the audit verifier key an auditor would already hold |

**Not legal or audit advice.** Framework mappings here are this project's own indicative
interpretation, not endorsed by NIST, the AICPA or ISO. An assessor decides what evidence
is sufficient.

---

## 1. Executive Summary

An auditor does not want to parse ten thousand audit lines. They want one sentence that
names the control, the period, the population, the outcome, the integrity of the source,
and the framework expectation it speaks to. `scripts/build_evidence_statements.py` writes
that sentence from the audit chain the platform's enforcement points already maintain, using
a committed, versioned mapping (`compliance/evidence_map.json`).

The design target was the sentence proposed for this feature:

> "IANUA Policy Enforcement Point #4 satisfied NIST AI RMF Measure-3.2 by blocking 450
> prompt injection attempts."

That sentence would not survive an assessor, and the reasons are the specification:

| Problem in the sentence | Why it fails | What a statement says instead |
|---|---|---|
| **"Measure-3.2"** | MEASURE 3.2 is "risk tracking approaches are considered for settings where AI risks are difficult to assess using currently available measurement techniques or where metrics are not yet available." A block count *is* a metric, so it is the wrong subcategory. | **MEASURE 2.7** (security and resilience evaluated and documented) and **MEASURE 2.4** (behaviour monitored in production). |
| **"satisfied"** | AI RMF is a voluntary framework of outcome statements; nothing in it is pass/fail. SOC 2 criteria are judged by the auditor. | "Supports (indicative)". The map loader **refuses** "satisf\*", "certif\*", "compliant" and "guarantee\*". |
| **"blocking 450"** with no denominator | A count with no population cannot be tested. 450 of 500 and 450 of 5,000,000 are different controls. | The enforced population, then each outcome the control can produce (blocked, withheld, held, allowed), and report-only decisions counted separately. |
| **No period, no source** | An assessor tests a period, and needs to know the population is complete and unaltered. | A closed `[since, until)` period, refused if retention pruned part of it; the chain head hash and signature status. |
| **"prompt injection attempts"** | When this sentence was proposed, IANUA had no prompt-injection detector, so nothing recorded that classification. It has one now (`agents/policies/injection_screen.py`), and it records a *rule match*, not an attempt: text that quotes an attack phrase is withheld too, and a paraphrased attack is not. A block count also says nothing about what the control *missed*. | "N **withheld** from the model, M allowed", naming the one detector version that decided the period. The statement says it is neither a count of attempts nor of detections, and not a detection rate. |

What the same evidence reads like once it is honest (the real output format):

```text
[SUPPORTED] PEP-TOOL-GATE - Policy gate on agent and MCP tool invocations
Between 2026-10-01T00:00:00+00:00 and 2026-11-01T00:00:00+00:00 the enforcement point
agents/tools/guarded.py::enforce recorded 1,204 enforced decisions: 450 blocked, 12 held
for human approval, 742 allowed.
30 further decisions were recorded in report-only mode and not enforced; excluded from
every count above.
Source: audit.log, 5,120 entries verified intact through seq 5119 (head 3fa2...), head
signature valid.
Mapping ianua.evidence_map v1 (sha256 2ce4...).
Supports (indicative):
  - NIST AI RMF 1.0 MEASURE 2.7: Default-deny refusal of tool calls outside the operator
    allow-list is a security control on the AI system; ...
Limits:
  - ... it does not measure what the control failed to block ...
```

(The numbers are illustrative; the wording is produced by code.)

## 2. Objectives

1. **Never overclaim.** Every count is the count of something that was *enforced*, and every
   mapping *supports* rather than *satisfies*.
2. **Testable by a third party.** A statement names the period, the population, the chain
   head and the mapping digest, so an assessor can reproduce it with the public verifier key.
3. **Fail closed.** If the evidence cannot be trusted, the statement says why and carries
   **no numbers**, so it cannot be copied into a report by mistake.
4. **Leak nothing.** Records name hosts, addresses and principals (sensitive under `AGENTS.md`
   §5). A statement carries counts and the chain head only.

## 3. Architecture

```
 enforcement points (unchanged)            compliance/telemetry.py                    output
 ─────────────────────────────            ───────────────────────                    ──────
 guarded.enforce ─┐                      load_evidence_map()  ◄── evidence_map.json
 authorize()     ─┼─► audit chain ──►    AuditLogger.scan_verified(visitor)       ─► statements
 sandbox, ...    ─┘   (hash-linked,       │ verify + visit under ONE lock and         (text / JSON)
                       signed head)       │ ONE snapshot; a failed chain is never
                                          ▼ visited
                                         classify → count → refuse or state
```

**`AuditLogger.scan_verified`** (new, read-only, in `agents/policies/audit.py`) is the one
primitive this needs. It is `find_record` without the early exit: it verifies the chain and
visits every record of **the same captured bytes** under one shared lock, and on a failed
verification it **never calls the visitor**. A count taken over bytes other than the ones
just verified is not evidence, and a reader that never receives a record from a failed chain
cannot count one by forgetting to check the verdict.

### 3.1 How a record is attributed to an enforcement point

Each rule in the map carries three **exact** selectors, over `actor`, `action` and
`action_class`. Each selector is `{"any": true}` or a list of exact values and/or prefixes,
optionally with prefixes to exclude. There are no substrings and no patterns. An emptied list
fails to load rather than matching everything.

| Rule | Writer (verified against the shipped code) | Selector | Classification |
|---|---|---|---|
| `PEP-TOOL-GATE` | `agents/tools/guarded.py::enforce`: `action="tool:<name>"`, actor suffixed `[report-only]` in report mode | action prefix `tool:` | `allow`→allowed · `deny`→blocked · `require_approval`→held |
| `PEP-EXEC-APPROVAL` | `agents/policies/execution_approval.py::authorize`: actor `approval` (refusal) or `approval/<id>` (accepted), class `containment` | actor exact/prefix, class `containment`, excluding the `containment:`, `model:`, `sandbox:` and `tool:` actions other writers use | `allow`→allowed · `deny`→blocked |
| `PEP-MODEL-GATE` | `agents/tools/llm.py::_send_gated`: one record per attempted model call, action `model:llm:generate`, class `model_inference`, actor the caller's principal; no report-only mode | action exact, class exact | `allow`→allowed · `deny`→blocked · `require_approval`→held |
| `PEP-EMBED-GATE` | `agents/tools/llm.py::_send_gated`: one record per attempted embedding request (up to 8 texts each), action `model:llm:embed`, class `model_inference`, actor the caller's principal; no report-only mode | action exact, class exact | `allow`→allowed · `deny`→blocked · `require_approval`→held |
| `PEP-PROMPT-INJECTION` | `agents/policies/injection_screen.py::screen`: one record per segment, action `screen:prompt_injection.direct` or `.indirect`, class `read_only`, actor suffixed `[report-only]` in report mode | action exact (both channels), any class; reads its reasons with the `injection_screen` grammar (§3.3), which refuses any class but `read_only` | `allow`→allowed · `deny`→withheld |

A statement lists only the outcomes its rule declares. The approval gate cannot hold an
action and the screen cannot block one, so neither reports a count it could never have.

The approval rule does not exclude `screen:`, unlike the other writers' prefixes. The
screen rule selects its two actions exactly, and a refused approval always records
`"<capability> <target>"`, so no record either writer produces matches both rules.
Excluding `screen:` would only drop a refusal whose caller named a screen action as the
capability, which would then be counted by no rule. A forged record that does match both
is refused by both, as every overlap is.

The approval rule **does** exclude `model:` (added 2026-12-06 with `PEP-MODEL-GATE`).
The model gate always writes class `model_inference` and the approval rule requires
`containment`, so no real record matches both. The exclusion is for the forged or
miswritten one: a `model:llm:generate` record under the approval actor and class would
otherwise be counted as a refused containment approval. A security test writes exactly
that record and asserts neither rule counts it.

`PEP-MODEL-GATE` declares no reason grammar. Its decision comes from the policy engine,
not a versioned detector, so there is no detector identity to bind and nothing from its
reasons reaches a statement. A `deny` is a deny-list label, a re-gated class, or a
destination that is not loopback or a declared lab host; a `require_approval` is a
re-gated class or a non-loopback host with no `llm:remote` grant. The counts do not say
which.

`PEP-EMBED-GATE` (added 2026-12-23) is the same writer under the embedder's own action,
`model:llm:embed`, so embedding requests and text-generation calls are counted apart and
no record matches both rules. It declares no reason grammar for the same reason. Its
count is of **requests**, not of texts: one request carries up to 8 texts. A `deny` is the
deny-list label `llm:embed`, a re-gated class, or a refused destination; a
`require_approval` is a re-gated class or a non-loopback host with no `llm:embed-remote`
grant. The approval rule's `model:` exclusion covers this action too, and a security test
asserts it.

**Deliberately not mapped:** the MCP sandbox (`mcp/sandbox`). It records `decision="deny"`
for a non-zero exit code, a timeout or a missing runtime. Those are execution failures, not
policy refusals, and counting them would report a crashing linter as a blocked attack. A
security test drives the sandbox's own audit call and asserts that no statement counts it.

### 3.2 The refusals

| Condition | Status | Why |
|---|---|---|
| No chain at the path | UNSUPPORTED | "Nothing was logged here" is not "nothing happened". |
| Chain fails verification | UNSUPPORTED | Tampered, truncated, reordered or forged. The visitor never runs. |
| Chain unsigned | UNSUPPORTED unless `--allow-unsigned` | Hash-linking alone is recomputable by anyone who can write the file. When allowed, every statement says so. |
| Period starts before the oldest retained record | UNSUPPORTED | Retention pruned records that may fall inside it, so the population is incomplete. |
| Period has not ended | refused (exit 2) | An open period's population is not complete. |
| A matched record has an unknown decision or a naive or unparseable timestamp | UNSUPPORTED | It cannot be classified or placed, and dropping it would change the population. |
| A record matches two rules | UNSUPPORTED (both) | The map is wrong. Attributing the record to either rule would be a guess. |
| Verified chain, no enforced decision in the period | NO_EVIDENCE | Never rendered as "0 blocked". Report-only decisions are named. |
| A record for a rule that reads its reasons has a reason the grammar does not parse, or one that contradicts its decision or its action class | UNSUPPORTED | It was not written by the declared writer, so it is not one of that control's decisions. |
| Records in the period name more than one detector version | UNSUPPORTED | A count over two detectors describes neither. Split the period where the detector changed. |

### 3.3 Rules that read their reasons

A rule may declare a `reason_grammar` (map version 2). The grammar is a name from a closed
table in the engine (`REASON_GRAMMARS`), so a map cannot point the engine at a parser that
does not exist. Today there is one, `injection_screen`, and it calls the screen's own
`parse_reason()`, the same strict grammar the screen's tests use to prove no content
reached the chain.

For every in-period record such a rule matches, report-only ones included:

1. The reason must parse in full, and the rest of the record must agree with it: the
   screen writes `deny` exactly when a rule matched and `allow` exactly when none did,
   and it writes every record with class `read_only` (`injection_screen.ACTION_CLASS`,
   read from the writer). Anything else was not written by the screen. This is why the
   rule selects on the action alone: a selector that pinned the class would pass a
   wrong-class record over silently, where the grammar refuses it.
2. The parsed **detector identity**, **engine version** and **ruleset sha256** form the
   record's detector version. Engine 2 catches inputs engine 1 missed, and a reworded
   ruleset is a different file, so all three must agree across the period.
3. A supported statement names that one detector version. It names nothing else from any
   reason: no matched rule ids, no segment position, and no source label.

## 4. Implementation and operation

```bash
AUDIT_ED25519_PUBLIC_KEY=<public key hex> python scripts/build_evidence_statements.py \
  --log data/mcp/audit.log \
  --since 2026-10-01T00:00:00+00:00 --until 2026-11-01T00:00:00+00:00
```

Add `--format json` for an export bundle (each object includes the rendered `statement`).
Add `--rule PEP-TOOL-GATE` to report one control. `--rule` narrows the output, not the
evaluation: every rule in the map still takes part in the scan, so a record matching the
selected rule and an unselected one is still an overlap and the statement is still
UNSUPPORTED. Exit codes:

| Exit | Meaning | Response |
|---|---|---|
| 0 | every statement SUPPORTED | attach to the evidence request |
| 1 | at least one UNSUPPORTED | investigate the chain; do not submit |
| 2 | refused before reading (bad period, invalid map, bad key material) | fix the invocation |
| 5 | no UNSUPPORTED, at least one NO_EVIDENCE | explain the gap: the control did not operate in the period |

**Prefer an Ed25519-signed chain.** With `AUDIT_ED25519_PUBLIC_KEY` an assessor verifies
with a key that cannot forge. An HMAC verifier holds the same key that signs.

**Changing the map** is a reviewed diff. Bump nothing for wording changes, because the
statement names the map's sha256 so any change is visible. Bump `version` only for a schema
change. Version 2 added `reason_grammar`, which every version 2 rule must state, as `null`
if it reads no reasons. Version 1 maps, which have no such key, still load. To add a rule,
first read the writer and record its exact `actor`, `action`, `action_class` and `decision`
values. Then add a security test that drives the **real** writer, as
`tests/security/test_telemetry_evidence.py` does for every shipped rule.

## 5. Risks and residuals

- **Writer identity is not authenticated.** The chain authenticates each record's bytes,
  not the process that wrote it. Any code with write access to a chain can append a record
  that matches a rule. Exact selectors and the overlap refusal narrow this. Only file
  permissions bound it, and every statement says so.
- **Clock monotonicity is assumed** by the retention-coverage check (pruned records are older
  than retained ones). Writers take their timestamp from the injected clock; a clock stepped
  backwards across a rotation could let a pruned record postdate the oldest retained one.
- **A block count is not effectiveness.** Nothing here measures false negatives. That needs
  a labelled test set run against the control (Phase 3), and is stated on every statement.
- **The mapping is an interpretation.** It is indicative and must be reviewed by whoever signs
  an assessment.

## 6. Cost considerations

Phase 1 has no runtime dependency, no network, and no new service. The cost is the map's
maintenance: a rule is only as correct as its selector's agreement with the writer, which is
why each rule needs a security test against the real writer.

## 7. Future enhancements

**Phase 2 — a prompt-injection enforcement point — shipped.** It is
`agents/policies/injection_screen.py` (see `PROMPT_INJECTION_SCREEN.md`), and the
`PEP-PROMPT-INJECTION` rule counts its decisions (§3.1, §3.3). It records the four things
this section required before a statement could mention prompt injection:

1. the **detector identity and version**: the detector name, the matching engine's version,
   and the ruleset's sha256;
2. the **classification label**, `prompt_injection.direct` or `.indirect`, as a closed set.
   The labels follow the direct/indirect distinction in NIST AI 100-2e2025, and are chosen
   by the call site, because that distinction is about the channel the text arrived by and
   the text cannot reveal it. Cite the edition, not its taxonomy IDs: a June 2025 errata
   *proposes* changing them, and its corrections are not yet official;
3. the **mode**, enforce or report-only, marked exactly as `guarded.enforce` marks it;
4. a **population** record for every segment evaluated, allowed and withheld alike.

The prompt is not assembled in `rag/`, which is where this section first expected it. It is
assembled in the two knowledge-base answer scripts, where *indirect* injection arrives in
retrieved passages, and in the incident report's narrative builder, where it arrives in
log-derived indicators. The screen sits on both. MCP tool results reach an external
client's model, not one inside IANUA, so they are not screened here.

**Phase 3 — effectiveness evidence.** Run a labelled corpus against the detector on a schedule,
record recall and false-positive rate as their own chained records, and let a statement cite
both. This is the only way to answer "what did it miss?"

**Also proposed:** a dashboard tab over the JSON export; a `compliance/` control asserting that
every rule's selector still matches its writer's record shape; and mappings to the NIST AI
600-1 Generative AI Profile's information-security actions.

## 8. A note on intellectual property

The proposal described this mapping as "the core intellectual property of your new service".
When it did, this repository was public under Apache-2.0. It was private from
2026-11-21, which withdrew nothing published before then, and it is public again (measured
2026-12-24), which published everything committed in between. `IP_AND_LICENSING.md` §5
records all three, and that publishing first is the irreversible step. So the engine is built to
keep a catalogue apart from it: it loads any map passed with `--map`, and the committed map
covers only IANUA's own enforcement points. A commercial catalogue of mappings for
*third-party* guardrails and clients can live in a separate private repository and be
evaluated by this engine without being disclosed. This repository is not the place for it,
private or public: a map committed here sits beside its Apache-2.0 `LICENSE`, and a private
repository can be made public again with the rest of its history, as this one was.

## Sources

- NIST AI 100-1, *AI RMF 1.0* (Jan 2023): <https://nvlpubs.nist.gov/nistpubs/ai/nist.ai.100-1.pdf>
- NIST AI RMF Core (subcategory text): <https://airc.nist.gov/airmf-resources/airmf/5-sec-core/>
- NIST AI RMF Playbook, MEASURE: <https://airc.nist.gov/airmf-resources/playbook/measure/>
- NIST AI 600-1, *Generative AI Profile* (Jul 2024): <https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf>
- NIST AI 100-2e2025, *Adversarial Machine Learning: A Taxonomy and Terminology of Attacks and Mitigations* (Mar 2025): <https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-2e2025.pdf>
- NIST CSWP 29, *The NIST Cybersecurity Framework (CSF) 2.0* (Feb 2024), DE.CM-09: <https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf>
