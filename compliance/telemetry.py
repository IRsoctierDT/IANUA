# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Telemetry → evidence: enforcement decisions in a verified audit chain, as auditor statements.

An auditor does not read ten thousand audit lines. They read one sentence that
names the enforcement point, the period, the population, the outcome counts,
the integrity of the source, and the framework expectation the evidence
speaks to. This module writes that sentence, from a committed and versioned
mapping (``compliance/evidence_map.json``) over the hash-chained audit records
the platform's enforcement points already write.

It is built around the seven ways such a sentence goes wrong, each of which is a
refusal here rather than a caveat in a footnote:

1. **Counting a block the control did not enforce.** ``guarded.enforce`` in
   report-only mode records a ``deny`` and lets the call run. Those records are
   counted separately as *observed* and excluded from every enforced count.
2. **Counting a "deny" that is not a policy decision.** The MCP sandbox records
   ``decision="deny"`` for a non-zero exit code or a timeout. A record belongs
   to an enforcement point only through an exact selector in the map, and the
   sandbox has none, so its failures are never read as blocked attacks.
3. **Reporting "0 blocked" from a control that never ran.** A period with no
   enforced decisions is :attr:`StatementStatus.NO_EVIDENCE`, never a zero.
4. **Counting over a chain that does not verify, or that anyone could rewrite.**
   Records are read only through :meth:`AuditLogger.scan_verified`, which never
   hands a record from a failed chain to the caller. An unsigned chain is
   refused unless the caller opts in, and the statement then says so.
5. **Saying "satisfied".** NIST AI RMF is a voluntary framework of outcome
   statements and SOC 2 criteria are judged by an auditor, so evidence
   *supports* a reference and is labelled indicative. The map loader refuses
   affirmative compliance wording in the text it carries.
6. **Leaking what was blocked.** Approval records name hosts and addresses,
   which ``AGENTS.md`` §5 treats as sensitive. A statement carries counts and
   the chain's head only — no actor, action, target, or reason from any record.
   The one exception is a rule that declares a **reason grammar**: the statement
   then also names the detector identity that grammar parsed out of the reasons
   (a code version and a committed ruleset digest), and nothing else from them.
7. **Pooling two classifiers into one count.** This applies to an enforcement
   point whose decision comes from a versioned detector. A rule declaring a
   reason grammar (:data:`REASON_GRAMMARS`) has every matched record's reason
   parsed by the writer's own strict parser. A reason that does not parse, that
   contradicts the record's decision, or that sits on a record whose action
   class the writer never records, makes the statement UNSUPPORTED. So does a
   period whose records name more than one detector version, because a count
   over two detectors describes neither of them. Such a rule therefore selects
   on the action alone and leaves the class to the grammar: a selector that
   pinned the class would pass over a wrong-class record silently, where the
   grammar refuses it.

**Completeness of the population**, which is what an auditor tests first, is
handled explicitly: a period that starts before the oldest record retention
kept is refused (pruned records may fall inside it), and a period that has not
ended yet is refused when the statement is built.

**What a statement does not establish, stated rather than implied.** A count of
blocked decisions shows that a control operated. It does not measure what the
control failed to block, so it is not a detection-rate or effectiveness claim.
The chain authenticates the bytes of each record, not the identity of the
process that wrote it: counts are as trustworthy as the set of writers with
access to the chain, which is why selectors are exact and an overlap between
two rules is refused rather than resolved.

Security considerations: read-only and network-free; the map is parsed
strictly (exact keys and types, duplicate keys refused, size-capped, printable
ASCII only); a symlink at the map path is refused; nothing here writes.
"""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import stat
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any

from agents.policies.audit import AuditLogger
from agents.policies.injection_screen import ACTION_CLASS as SCREEN_ACTION_CLASS
from agents.policies.injection_screen import ScreenError
from agents.policies.injection_screen import parse_reason as parse_screen_reason
from compliance.frameworks import Framework

DEFAULT_MAP_PATH = Path(__file__).with_name("evidence_map.json")
MAP_SCHEMA = "ianua.evidence_map"
#: Version 2 adds the per-rule ``reason_grammar`` key. Version 1 maps, which have
#: no such key, still load and behave exactly as before.
SUPPORTED_MAP_VERSIONS = frozenset({1, 2})

MAX_MAP_BYTES = 256 * 1024
MAX_RULES = 64
MAX_REFS_PER_RULE = 16
MAX_SELECTOR_ENTRIES = 64

_RULE_ID = re.compile(r"^PEP-[A-Z0-9][A-Z0-9-]{0,47}$")
_ENFORCEMENT_POINT = re.compile(r"^[A-Za-z0-9_./:-]{1,120}$")
_REFERENCE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 .-]{0,31}$")
_DECISION = re.compile(r"^[a-z][a-z_]{0,31}$")
_PRINTABLE = re.compile(r"^[\x20-\x7e]+$")
# Refused in map text: a statement supports a reference, it never satisfies,
# certifies or guarantees one. Stricter than the renderer's own wording.
_OVERCLAIM = re.compile(r"\b(satisf\w*|certif\w*|compliant|guarantee\w*)\b", re.IGNORECASE)

_TOP_KEYS = frozenset({"schema", "version", "rules"})
_RULE_KEYS_V1 = frozenset(
    {
        "id",
        "title",
        "enforcement_point",
        "match",
        "report_only_actor_suffix",
        "outcomes",
        "framework_refs",
    }
)
#: Exact keys per map version. A version 2 rule must state its grammar, even as
#: ``null``, so leaving it out is a load error rather than a silent default.
_RULE_KEYS = {1: _RULE_KEYS_V1, 2: _RULE_KEYS_V1 | {"reason_grammar"}}
_MATCH_KEYS = frozenset({"actor", "action", "action_class"})
_SELECTOR_KEYS = frozenset({"any", "exact", "prefix", "exclude_prefix"})
_REF_KEYS = frozenset({"framework", "reference", "rationale"})
_FRAMEWORKS = {fw.value: fw for fw in Framework}

#: Appended to every statement. Wording is fixed in code, never taken from the map.
LIMITS = (
    "Indicative mapping: this is evidence for an assessor to weigh, not a "
    "certification, an audit opinion, or legal advice.",
    "A count of blocked decisions shows that the control operated; it does not "
    "measure what the control failed to block, so it is not a detection-rate or "
    "effectiveness claim.",
    "The audit chain authenticates each record's bytes, not the identity of the "
    "process that wrote it; counts are as trustworthy as the set of writers with "
    "access to the chain.",
)


class EvidenceMapError(ValueError):
    """The evidence map is missing, malformed, or makes a claim it may not make."""


class Outcome(Enum):
    """What an enforced decision did to the action it decided."""

    ALLOWED = "allowed"
    BLOCKED = "blocked"
    # Kept from the model; the request it belonged to went ahead without it.
    WITHHELD = "withheld"
    HELD = "held"  # stopped pending a human approval


#: How each outcome reads in a statement, in the order a statement lists them.
#: A statement lists only the outcomes its rule declares, so a control that cannot
#: hold an action never reports "0 held for human approval".
_OUTCOME_WORDS: tuple[tuple[Outcome, str], ...] = (
    (Outcome.BLOCKED, "blocked"),
    (Outcome.WITHHELD, "withheld from the model"),
    (Outcome.HELD, "held for human approval"),
    (Outcome.ALLOWED, "allowed"),
)


@dataclass(frozen=True)
class DetectorBinding:
    """The versioned classifier behind a decision, as its record's reason names it.

    Every field is produced by the writer's own strict parser, so each is a code
    identity or a hex digest of a committed file, never content from the input.
    """

    detector: str  # "<name>/<version>"
    engine: str  # the matching engine's version, which can change without the ruleset
    rules_sha256: str  # the exact committed ruleset that was matched


@dataclass(frozen=True)
class GrammarInput:
    """The fields of one matched record that a reason grammar may read.

    A typed record rather than positional strings, so a grammar cannot confuse the
    decision with the class. It carries no actor and no action: the selector has
    already matched the action, and the actor is a caller-chosen identity a grammar
    has no use for.
    """

    reason: str
    decision: str
    action_class: str


def _injection_screen_detector(record: GrammarInput) -> DetectorBinding | None:
    """Read a ``screen()`` record's reason. ``None`` if it is not one the screen wrote.

    ``parse_reason`` is the screen's full grammar, so a full parse proves the reason
    holds grammar fields only. The rest of the record must agree with it. The screen
    writes ``deny`` exactly when a rule matched and ``allow`` exactly when none did,
    and it writes every record with :data:`injection_screen.ACTION_CLASS`, read from
    the writer rather than restated. A record that disagrees on either was not
    written by the screen, and is not counted.
    """
    if record.action_class != SCREEN_ACTION_CLASS:
        return None
    try:
        fields = parse_screen_reason(record.reason)
    except ScreenError:
        return None
    flagged = fields["matched"] != "-"
    if record.decision not in ("allow", "deny") or flagged != (record.decision == "deny"):
        return None
    return DetectorBinding(
        detector=fields["detector"], engine=fields["engine"], rules_sha256=fields["rules_sha256"]
    )


#: The reason grammars a map rule may declare. Closed: a map cannot name a parser
#: that is not in this table, so adding one is a reviewed code change.
REASON_GRAMMARS: Mapping[str, Callable[[GrammarInput], DetectorBinding | None]] = {
    "injection_screen": _injection_screen_detector,
}

#: Limits added to every statement of a rule that declares the grammar. Wording is
#: fixed in code, like :data:`LIMITS`, and never taken from the map.
_GRAMMAR_LIMITS: Mapping[str, tuple[str, ...]] = {
    "injection_screen": (
        "A withheld segment matched a committed rule; it is not a confirmed attack. Text "
        "that quotes an injection phrase, such as security training material, is "
        "withheld too, so this is neither a count of attempts nor of detections.",
        "The detector is rule-based. Its known misses (homoglyphs, leetspeak, "
        "paraphrase, other languages, encodings, and an instruction split across "
        "segments) are pinned as misses, and nothing here measures recall or the "
        "false-positive rate.",
        "Each decision is one screened segment, such as one retrieved passage or one "
        "log-derived facts line, not one request or one document.",
    ),
}


class StatementStatus(Enum):
    """Whether a statement can be made for the period, and what kind."""

    SUPPORTED = "supported"  # verified chain, complete period, >= 1 enforced decision
    NO_EVIDENCE = "no_evidence"  # verified and complete, but nothing enforced in the period
    UNSUPPORTED = "unsupported"  # no statement can be made; carries no numbers


@dataclass(frozen=True)
class FieldSelector:
    """An exact match rule for one record field. Never a substring or a pattern."""

    match_any: bool
    exact: frozenset[str]
    prefix: tuple[str, ...]
    exclude_prefix: tuple[str, ...]

    def matches(self, value: str) -> bool:
        """True iff ``value`` is selected and not excluded."""
        if any(value.startswith(p) for p in self.exclude_prefix):
            return False
        if self.match_any:
            return True
        return value in self.exact or any(value.startswith(p) for p in self.prefix)


@dataclass(frozen=True)
class MappedRef:
    """One framework reference a rule's evidence speaks to, with the reason why."""

    framework: Framework
    reference: str
    rationale: str


@dataclass(frozen=True)
class EvidenceRule:
    """How one enforcement point's records are recognised, classified and mapped."""

    id: str
    title: str
    enforcement_point: str
    actor: FieldSelector
    action: FieldSelector
    action_class: FieldSelector
    report_only_actor_suffix: str | None
    outcomes: Mapping[str, Outcome]
    framework_refs: tuple[MappedRef, ...]
    reason_grammar: str | None  # a key of REASON_GRAMMARS, or None

    @property
    def limits(self) -> tuple[str, ...]:
        """Every limit a statement of this rule carries."""
        if self.reason_grammar is None:
            return LIMITS
        return LIMITS + _GRAMMAR_LIMITS[self.reason_grammar]

    @property
    def declared(self) -> tuple[Outcome, ...]:
        """The outcomes this rule can classify, in the order a statement lists them."""
        present = set(self.outcomes.values())
        return tuple(outcome for outcome, _ in _OUTCOME_WORDS if outcome in present)


@dataclass(frozen=True)
class EvidenceMap:
    """A validated evidence map, with the digest of the exact bytes it came from."""

    version: int
    rules: tuple[EvidenceRule, ...]
    digest: str  # sha256 hex of the raw map bytes, so a statement names its mapping


@dataclass(frozen=True)
class OutcomeCounts:
    """Decisions one enforcement point recorded inside the period."""

    allowed: int
    blocked: int
    withheld: int
    held: int
    observed: int  # recorded in report-only mode: not enforced, excluded from the above

    @property
    def enforced(self) -> int:
        """The population: every decision the control actually enforced."""
        return self.allowed + self.blocked + self.withheld + self.held

    def of(self, outcome: Outcome) -> int:
        """The count for one outcome."""
        return {
            Outcome.ALLOWED: self.allowed,
            Outcome.BLOCKED: self.blocked,
            Outcome.WITHHELD: self.withheld,
            Outcome.HELD: self.held,
        }[outcome]


@dataclass(frozen=True)
class ChainBinding:
    """The verified source a statement was computed from."""

    log_name: str  # file name only: an absolute path can carry a host or user name
    entries: int
    head_seq: int
    head_hash: str
    signature: str
    checkpoint_seq: int | None


@dataclass(frozen=True)
class EvidenceStatement:
    """One auditor-facing statement about one enforcement point over one period."""

    rule_id: str
    title: str
    enforcement_point: str
    status: StatementStatus
    reason: str
    since: str
    until: str
    generated_at: str
    counts: OutcomeCounts | None  # always None when UNSUPPORTED
    chain: ChainBinding | None
    framework_refs: tuple[MappedRef, ...]
    mapping_version: int
    mapping_digest: str
    declared: tuple[Outcome, ...]  # the outcomes the rule classifies, in listing order
    detector: DetectorBinding | None  # set only when exactly one detector decided the period
    limits: tuple[str, ...]

    def render(self) -> str:
        """The statement as text an auditor reads. Wording is fixed in code."""
        head = f"[{self.status.value.upper().replace('_', ' ')}] {self.rule_id} - {self.title}"
        period = f"Between {self.since} and {self.until}"
        if self.status is StatementStatus.UNSUPPORTED or self.counts is None:
            return (
                f"{head}\n{period}, no evidence statement can be made for "
                f"{self.enforcement_point}: {self.reason}"
            )
        lines = [head]
        counts = self.counts
        if self.status is StatementStatus.NO_EVIDENCE:
            lines.append(
                f"{period} the enforcement point {self.enforcement_point} recorded no "
                "enforced decisions. This is not a zero-block result: the period holds "
                "nothing to attest."
            )
        else:
            words = dict(_OUTCOME_WORDS)
            breakdown = ", ".join(
                f"{counts.of(outcome):,} {words[outcome]}" for outcome in self.declared
            )
            lines.append(
                f"{period} the enforcement point {self.enforcement_point} recorded "
                f"{_count(counts.enforced, 'enforced decision')}: {breakdown}."
            )
        if counts.observed:
            verb = "was" if counts.observed == 1 else "were"
            lines.append(
                f"{_count(counts.observed, 'further decision')} {verb} recorded in "
                "report-only mode and not enforced; excluded from every count above."
            )
        if self.detector is not None:
            lines.append(
                f"Classified by detector {self.detector.detector}, engine "
                f"{self.detector.engine}, ruleset sha256 {self.detector.rules_sha256[:16]}...; "
                "every record in the period names this one detector version."
            )
        if self.chain is not None:
            lines.append(_render_chain(self.chain))
        lines.append(
            f"Mapping {MAP_SCHEMA} v{self.mapping_version} (sha256 {self.mapping_digest[:16]}...)."
        )
        lines.append("Supports (indicative):")
        lines.extend(
            f"  - {ref.framework.value} {ref.reference}: {ref.rationale}"
            for ref in self.framework_refs
        )
        lines.append("Limits:")
        lines.extend(f"  - {limit}" for limit in self.limits)
        return "\n".join(lines)

    def to_dict(self) -> dict[str, Any]:
        """A JSON-ready form, including the rendered text, for export."""
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "enforcement_point": self.enforcement_point,
            "status": self.status.value,
            "reason": self.reason,
            "period": {"since": self.since, "until": self.until},
            "generated_at": self.generated_at,
            "counts": None
            if self.counts is None
            else {
                "enforced": self.counts.enforced,
                "blocked": self.counts.blocked,
                "withheld": self.counts.withheld,
                "held": self.counts.held,
                "allowed": self.counts.allowed,
                "observed_report_only": self.counts.observed,
            },
            "detector": None
            if self.detector is None
            else {
                "detector": self.detector.detector,
                "engine": self.detector.engine,
                "rules_sha256": self.detector.rules_sha256,
            },
            "chain": None
            if self.chain is None
            else {
                "log_name": self.chain.log_name,
                "entries": self.chain.entries,
                "head_seq": self.chain.head_seq,
                "head_hash": self.chain.head_hash,
                "signature": self.chain.signature,
                "checkpoint_seq": self.chain.checkpoint_seq,
            },
            "framework_refs": [
                {
                    "framework": ref.framework.value,
                    "reference": ref.reference,
                    "rationale": ref.rationale,
                }
                for ref in self.framework_refs
            ],
            "mapping": {
                "schema": MAP_SCHEMA,
                "version": self.mapping_version,
                "digest": self.mapping_digest,
            },
            "limits": list(self.limits),
            "statement": self.render(),
        }


def _count(n: int, noun: str) -> str:
    """``n`` with ``noun`` singular or plural (``1 enforced decision``)."""
    return f"{n:,} {noun}" if n == 1 else f"{n:,} {noun}s"


def _render_chain(chain: ChainBinding) -> str:
    if chain.entries == 0:
        return f"Source: {chain.log_name}, verified intact and holding no entries."
    if chain.signature == "valid":
        integrity = "head signature valid"
    else:
        integrity = (
            "head signature ABSENT - the chain is hash-linked but unsigned, so anyone "
            "able to write the file could recompute it"
        )
    entries = "1 entry" if chain.entries == 1 else f"{chain.entries:,} entries"
    return (
        f"Source: {chain.log_name}, {entries} verified intact through "
        f"seq {chain.head_seq} (head {chain.head_hash[:16]}...), {integrity}."
    )


# --------------------------------------------------------------------- map loading


def _reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise EvidenceMapError(f"duplicate key {key!r} in evidence map")
        out[key] = value
    return out


def _exact_keys(obj: object, keys: frozenset[str], where: str) -> dict[str, Any]:
    if not isinstance(obj, dict):
        raise EvidenceMapError(f"{where} must be an object")
    if set(obj) != keys:
        missing, extra = sorted(keys - set(obj)), sorted(set(obj) - keys)
        raise EvidenceMapError(f"{where} keys differ: missing {missing}, unexpected {extra}")
    return obj


def _text(value: object, where: str, *, low: int, high: int) -> str:
    if not isinstance(value, str) or not low <= len(value) <= high:
        raise EvidenceMapError(f"{where} must be a string of {low}-{high} characters")
    if not _PRINTABLE.match(value):
        raise EvidenceMapError(f"{where} must be printable ASCII")
    return value


def _claim_text(value: object, where: str, *, low: int, high: int) -> str:
    text = _text(value, where, low=low, high=high)
    found = _OVERCLAIM.search(text)
    if found:
        raise EvidenceMapError(
            f"{where} says {found.group(0)!r}; evidence supports a reference, it does not "
            "satisfy, certify or guarantee one"
        )
    return text


def _string_list(value: object, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_SELECTOR_ENTRIES:
        raise EvidenceMapError(f"{where} must be a list of 1-{MAX_SELECTOR_ENTRIES} strings")
    items = tuple(_text(item, f"{where}[]", low=1, high=128) for item in value)
    if len(set(items)) != len(items):
        raise EvidenceMapError(f"{where} repeats an entry")
    return items


def _selector(obj: object, where: str) -> FieldSelector:
    if not isinstance(obj, dict) or not obj or not set(obj) <= _SELECTOR_KEYS:
        raise EvidenceMapError(f"{where} must be an object with keys from {sorted(_SELECTOR_KEYS)}")
    exclude: tuple[str, ...] = ()
    if "exclude_prefix" in obj:
        exclude = _string_list(obj["exclude_prefix"], f"{where}.exclude_prefix")
    if "any" in obj:
        # An explicit literal, never an empty list: a selector emptied by an edit
        # must fail to load, not silently start matching every record.
        if obj["any"] is not True or "exact" in obj or "prefix" in obj:
            raise EvidenceMapError(f"{where}.any must be true and stand without exact/prefix")
        return FieldSelector(True, frozenset(), (), exclude)
    if "exact" not in obj and "prefix" not in obj:
        raise EvidenceMapError(f"{where} must declare any, exact or prefix")
    exact = _string_list(obj["exact"], f"{where}.exact") if "exact" in obj else ()
    prefix = _string_list(obj["prefix"], f"{where}.prefix") if "prefix" in obj else ()
    return FieldSelector(False, frozenset(exact), prefix, exclude)


def _outcomes(obj: object, where: str) -> dict[str, Outcome]:
    if not isinstance(obj, dict) or not obj:
        raise EvidenceMapError(f"{where} must be a non-empty object")
    by_value = {o.value: o for o in Outcome}
    out: dict[str, Outcome] = {}
    for decision, outcome in obj.items():
        if not _DECISION.match(decision):
            raise EvidenceMapError(f"{where} has an invalid decision name {decision!r}")
        if not isinstance(outcome, str) or outcome not in by_value:
            raise EvidenceMapError(f"{where}.{decision} must be one of {sorted(by_value)}")
        out[decision] = by_value[outcome]
    return out


def _refs(obj: object, where: str) -> tuple[MappedRef, ...]:
    if not isinstance(obj, list) or not 1 <= len(obj) <= MAX_REFS_PER_RULE:
        raise EvidenceMapError(f"{where} must be a list of 1-{MAX_REFS_PER_RULE} references")
    refs: list[MappedRef] = []
    seen: set[tuple[Framework, str]] = set()
    for i, item in enumerate(obj):
        entry = _exact_keys(item, _REF_KEYS, f"{where}[{i}]")
        name = entry["framework"]
        if not isinstance(name, str) or name not in _FRAMEWORKS:
            raise EvidenceMapError(f"{where}[{i}].framework must be one of {sorted(_FRAMEWORKS)}")
        reference = entry["reference"]
        if not isinstance(reference, str) or not _REFERENCE.match(reference):
            raise EvidenceMapError(f"{where}[{i}].reference is not a valid reference")
        key = (_FRAMEWORKS[name], reference)
        if key in seen:
            raise EvidenceMapError(f"{where} repeats {name} {reference}")
        seen.add(key)
        rationale = _claim_text(entry["rationale"], f"{where}[{i}].rationale", low=20, high=600)
        refs.append(MappedRef(framework=key[0], reference=reference, rationale=rationale))
    return tuple(refs)


def _grammar(value: object, where: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str) or value not in REASON_GRAMMARS:
        raise EvidenceMapError(f"{where} must be null or one of {sorted(REASON_GRAMMARS)}")
    return value


def _rule(obj: object, index: int, version: int) -> EvidenceRule:
    rule = _exact_keys(obj, _RULE_KEYS[version], f"rules[{index}]")
    rule_id = rule["id"]
    if not isinstance(rule_id, str) or not _RULE_ID.match(rule_id):
        raise EvidenceMapError(f"rules[{index}].id must match {_RULE_ID.pattern}")
    where = f"rule {rule_id}"
    point = rule["enforcement_point"]
    if not isinstance(point, str) or not _ENFORCEMENT_POINT.match(point):
        raise EvidenceMapError(f"{where}.enforcement_point must match {_ENFORCEMENT_POINT.pattern}")
    match = _exact_keys(rule["match"], _MATCH_KEYS, f"{where}.match")
    suffix = rule["report_only_actor_suffix"]
    if suffix is not None:
        suffix = _text(suffix, f"{where}.report_only_actor_suffix", low=1, high=32)
    return EvidenceRule(
        id=rule_id,
        title=_claim_text(rule["title"], f"{where}.title", low=3, high=120),
        enforcement_point=point,
        actor=_selector(match["actor"], f"{where}.match.actor"),
        action=_selector(match["action"], f"{where}.match.action"),
        action_class=_selector(match["action_class"], f"{where}.match.action_class"),
        report_only_actor_suffix=suffix,
        outcomes=_outcomes(rule["outcomes"], f"{where}.outcomes"),
        framework_refs=_refs(rule["framework_refs"], f"{where}.framework_refs"),
        reason_grammar=_grammar(rule.get("reason_grammar"), f"{where}.reason_grammar"),
    )


def parse_evidence_map(raw: bytes) -> EvidenceMap:
    """Validate raw map bytes into an :class:`EvidenceMap`; raise on any defect."""
    if len(raw) > MAX_MAP_BYTES:
        raise EvidenceMapError(f"evidence map exceeds {MAX_MAP_BYTES} bytes")
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_reject_duplicates)
    except EvidenceMapError:
        raise
    except (UnicodeDecodeError, ValueError) as exc:
        raise EvidenceMapError(
            f"evidence map is not valid UTF-8 JSON: {type(exc).__name__}"
        ) from exc
    top = _exact_keys(data, _TOP_KEYS, "evidence map")
    if top["schema"] != MAP_SCHEMA:
        raise EvidenceMapError(f"evidence map schema must be {MAP_SCHEMA!r}")
    version = top["version"]
    # bool is an int subclass; True must not load as version 1.
    if type(version) is not int or version not in SUPPORTED_MAP_VERSIONS:
        raise EvidenceMapError(
            f"evidence map version must be one of {sorted(SUPPORTED_MAP_VERSIONS)}"
        )
    rules_obj = top["rules"]
    if not isinstance(rules_obj, list) or not 1 <= len(rules_obj) <= MAX_RULES:
        raise EvidenceMapError(f"evidence map rules must be a list of 1-{MAX_RULES} rules")
    rules = tuple(_rule(item, i, version) for i, item in enumerate(rules_obj))
    ids = [r.id for r in rules]
    if len(set(ids)) != len(ids):
        raise EvidenceMapError("evidence map repeats a rule id")
    return EvidenceMap(version=version, rules=rules, digest=hashlib.sha256(raw).hexdigest())


def load_evidence_map(path: Path = DEFAULT_MAP_PATH) -> EvidenceMap:
    """Read and validate the evidence map at ``path``. Missing or malformed raises.

    A symlink at ``path`` is refused (``O_NOFOLLOW``) and only a regular file is
    read, bounded by :data:`MAX_MAP_BYTES`. A missing map raises rather than
    meaning "no rules": both produce no statements, but only one tells the
    operator their file is gone.
    """
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise EvidenceMapError(f"evidence map {path.name} is a symlink; refusing") from exc
        raise EvidenceMapError(f"evidence map {path.name} could not be opened") from exc
    with os.fdopen(fd, "rb") as fh:
        if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
            raise EvidenceMapError(f"evidence map {path.name} is not a regular file")
        raw = fh.read(MAX_MAP_BYTES + 1)
    return parse_evidence_map(raw)


# ------------------------------------------------------------------ statements


@dataclass
class _Tally:
    allowed: int = 0
    blocked: int = 0
    withheld: int = 0
    held: int = 0
    observed: int = 0
    unclassified: int = 0  # matched, in or possibly in the period, but not classifiable
    overlapping: int = 0  # matched this rule and another one
    # Every detector version an in-period record named, report-only ones included:
    # the statement describes both, so neither may come from a second detector.
    detectors: set[DetectorBinding] = field(default_factory=set)


@dataclass
class _Scan:
    """Visitor state for one pass over a verified chain."""

    rules: tuple[EvidenceRule, ...]
    since: datetime
    until: datetime
    records: int = 0
    malformed: int = 0
    first_timestamp: str | None = None
    tallies: dict[str, _Tally] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.tallies = {rule.id: _Tally() for rule in self.rules}

    def visit(self, record: Mapping[str, object]) -> None:
        self.records += 1
        fields = [
            record.get(k) for k in ("actor", "action", "action_class", "decision", "timestamp")
        ]
        if not all(isinstance(v, str) for v in fields):
            self.malformed += 1
            return
        actor, action, action_class, decision, timestamp = (str(v) for v in fields)
        if self.records == 1:
            self.first_timestamp = timestamp
        matched: list[tuple[EvidenceRule, bool]] = []
        for rule in self.rules:
            candidate, observed = actor, False
            suffix = rule.report_only_actor_suffix
            if suffix is not None and candidate.endswith(suffix):
                candidate, observed = candidate[: -len(suffix)], True
            if (
                rule.actor.matches(candidate)
                and rule.action.matches(action)
                and rule.action_class.matches(action_class)
            ):
                matched.append((rule, observed))
        if not matched:
            return
        if len(matched) > 1:
            for rule, _ in matched:
                self.tallies[rule.id].overlapping += 1
            return
        rule, observed = matched[0]
        tally = self.tallies[rule.id]
        stamp = _parse_aware(timestamp)
        if stamp is None:  # cannot tell whether it falls in the period: fail closed
            tally.unclassified += 1
            return
        if not self.since <= stamp < self.until:
            return
        if rule.reason_grammar is not None:
            reason = record.get("reason")
            binding = (
                REASON_GRAMMARS[rule.reason_grammar](
                    GrammarInput(reason=reason, decision=decision, action_class=action_class)
                )
                if isinstance(reason, str)
                else None
            )
            if binding is None:  # not a record the declared writer wrote: fail closed
                tally.unclassified += 1
                return
            tally.detectors.add(binding)
        if observed:
            tally.observed += 1
            return
        outcome = rule.outcomes.get(decision)
        if outcome is None:
            tally.unclassified += 1
        elif outcome is Outcome.ALLOWED:
            tally.allowed += 1
        elif outcome is Outcome.BLOCKED:
            tally.blocked += 1
        elif outcome is Outcome.WITHHELD:
            tally.withheld += 1
        else:
            tally.held += 1


def _parse_aware(text: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def _require_aware(value: datetime, name: str) -> None:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware")


def build_statements(
    logger: AuditLogger,
    evidence_map: EvidenceMap,
    *,
    since: datetime,
    until: datetime,
    generated_at: datetime,
    allow_unsigned: bool = False,
    rule_ids: Collection[str] | None = None,
) -> tuple[EvidenceStatement, ...]:
    """Evaluate ``evidence_map`` over the chain ``logger`` names, for ``[since, until)``.

    One verified pass serves every rule, so all statements bind to the same
    chain head. Raises ``ValueError`` for an unusable request: a naive
    datetime, an empty or inverted period, a period that ends after
    ``generated_at`` (it has not finished, so its population is not complete),
    or an unknown rule id. Every other defect yields an UNSUPPORTED statement
    that names the reason and carries no numbers.

    ``allow_unsigned`` admits a chain with no head signature. It is off by
    default because hash-linking alone is recomputable by anyone who can write
    the file; when on, every statement says the chain is unsigned.

    ``rule_ids`` chooses which statements are *returned*, never which rules are
    *evaluated*. Every rule in the map takes part in the scan, so a record that
    matches a selected rule and an unselected one is still an overlap and the
    selected statement is still UNSUPPORTED. Scanning only the selected rules
    would let a reporting option turn ambiguous attribution into apparently
    valid evidence for the same chain and the same mapping digest. An empty
    selection raises rather than returning no statements, which a caller could
    read as "nothing unsupported".
    """
    for value, name in ((since, "since"), (until, "until"), (generated_at, "generated_at")):
        _require_aware(value, name)
    if since >= until:
        raise ValueError("since must be earlier than until")
    if until > generated_at:
        raise ValueError("the period has not ended; a statement needs a complete population")
    rules = evidence_map.rules
    if rule_ids is not None:
        wanted = frozenset(rule_ids)
        if not wanted:
            raise ValueError("rule_ids selects no rule; pass None to report every rule")
        unknown = sorted(wanted - {r.id for r in evidence_map.rules})
        if unknown:
            raise ValueError(f"unknown rule id(s): {', '.join(unknown)}")
        rules = tuple(r for r in evidence_map.rules if r.id in wanted)

    def statement(
        rule: EvidenceRule,
        status: StatementStatus,
        reason: str,
        counts: OutcomeCounts | None = None,
        chain: ChainBinding | None = None,
        detector: DetectorBinding | None = None,
    ) -> EvidenceStatement:
        unsupported = status is StatementStatus.UNSUPPORTED
        return EvidenceStatement(
            rule_id=rule.id,
            title=rule.title,
            enforcement_point=rule.enforcement_point,
            status=status,
            reason=reason,
            since=since.isoformat(),
            until=until.isoformat(),
            generated_at=generated_at.isoformat(),
            # The single place that enforces "an unsupported statement carries no
            # numbers": callers pass what they counted, and it is withheld here.
            counts=None if unsupported else counts,
            chain=chain,
            framework_refs=rule.framework_refs,
            mapping_version=evidence_map.version,
            mapping_digest=evidence_map.digest,
            declared=rule.declared,
            # Withheld with the counts: an unsupported statement names no detector,
            # so it cannot be quoted as "detector X ran" either.
            detector=None if unsupported else detector,
            limits=rule.limits,
        )

    def refuse_all(reason: str, chain: ChainBinding | None = None) -> tuple[EvidenceStatement, ...]:
        return tuple(statement(r, StatementStatus.UNSUPPORTED, reason, chain=chain) for r in rules)

    if not logger.exists():
        return refuse_all("no audit chain exists at the given path")
    # The whole map, not ``rules``: overlap is a property of the map, and a
    # rule left out of the scan cannot be seen to overlap the one reported.
    scan = _Scan(rules=evidence_map.rules, since=since, until=until)
    report = logger.scan_verified(scan.visit)
    if not report.intact:
        return refuse_all(
            f"the audit chain failed verification ({report.failure or report.signature})"
        )
    chain = ChainBinding(
        log_name=logger.path.name,
        entries=report.entries,
        head_seq=report.head_seq,
        head_hash=report.head_hash,
        signature=report.signature,
        checkpoint_seq=report.checkpoint_seq,
    )
    if report.signature not in ("valid", "empty") and not allow_unsigned:
        return refuse_all(
            "the audit chain is unsigned; hash-linking alone is recomputable by anyone "
            "able to write the file (configure a verifier key, or explicitly allow an "
            "unsigned chain, which every statement will then disclose)",
            chain,
        )
    if scan.malformed:
        return refuse_all(f"{scan.malformed} verified records lack string fields", chain)
    if report.checkpoint_seq is not None:
        oldest = _parse_aware(scan.first_timestamp) if scan.first_timestamp else None
        if oldest is None or since < oldest:
            return refuse_all(
                "the period starts before the oldest record retention kept; records "
                "pruned from the chain may fall inside it, so the population is incomplete",
                chain,
            )

    out: list[EvidenceStatement] = []
    for rule in rules:
        tally = scan.tallies[rule.id]
        counts = OutcomeCounts(
            allowed=tally.allowed,
            blocked=tally.blocked,
            withheld=tally.withheld,
            held=tally.held,
            observed=tally.observed,
        )
        detector = next(iter(tally.detectors)) if len(tally.detectors) == 1 else None
        if tally.overlapping:
            out.append(
                statement(
                    rule,
                    StatementStatus.UNSUPPORTED,
                    f"{tally.overlapping} records matched this rule and another; the map's "
                    "selectors overlap, so no record can be attributed to one control",
                    counts,  # passed and then withheld by statement(): one place holds the rule
                    chain,
                    detector,
                )
            )
        elif tally.unclassified:
            out.append(
                statement(
                    rule,
                    StatementStatus.UNSUPPORTED,
                    f"{tally.unclassified} matched records carry a decision the map does not "
                    "classify, a timestamp that cannot be placed in the period, or a reason "
                    "the rule's declared grammar does not parse or that contradicts the "
                    "record's decision or action class",
                    counts,
                    chain,
                    detector,
                )
            )
        elif len(tally.detectors) > 1:
            out.append(
                statement(
                    rule,
                    StatementStatus.UNSUPPORTED,
                    f"records in the period name {len(tally.detectors)} detector versions "
                    "(detector, engine or ruleset digest differ); one statement never pools "
                    "two detectors, so split the period where the detector changed",
                    counts,
                    chain,
                    detector,
                )
            )
        elif counts.enforced == 0:
            reason = "no enforced decisions in the period"
            if counts.observed:
                reason += f"; {counts.observed} were recorded in report-only mode"
            out.append(
                statement(rule, StatementStatus.NO_EVIDENCE, reason, counts, chain, detector)
            )
        else:
            out.append(statement(rule, StatementStatus.SUPPORTED, "", counts, chain, detector))
    return tuple(out)
