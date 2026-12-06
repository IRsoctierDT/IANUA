# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""ATT&CK coverage for assembled incidents — which techniques were observed, and on what.

``correlation.assemble`` says which events were the same story. It deliberately
says nothing about *what kind* of story: ``correlation/incidents.py`` refuses to
map techniques itself because a second mapping path would be unreviewed. This
module is the join that was missing (P7 in ``docs/DETECTION_INTELLIGENCE_PLAN.md``).
It maps nothing. It takes the technique references the committed, reference-gated
behavioral corpus already carries (``detections/behaviors.index.json``, evaluated
by ``agents/tools/behavior_runtime.py``), and records which of them matched a
member event of each incident.

Four rules, each a decision:

* **No new mapping.** A technique reaches an incident only through a committed
  behavioral rule matching typed fields of a member event. No keyword, no message
  text and no observable is read here, so nothing in this module can turn an
  attacker-chosen string into a technique. The event→technique ruleset under
  ``agents/mapping/`` is *not* consulted: it keys on the keyword classifier's
  ``event_type`` label, which a :class:`~ingest.schema.NormalizedEvent` does not
  carry, and inventing that bridge here would be exactly the unreviewed mapping
  path the correlation layer declined.
* **Every reference is re-validated against the pinned corpus, and a dead one
  stops the stamp.** The index is drift-gated in CI, but a gate that ran at merge
  is not a property of the file read today. A technique that is unknown, revoked
  or deprecated in the pinned release raises :class:`CoverageError` for the whole
  catalog — before any incident is stamped, so the failure does not depend on
  which rule happened to match.
* **Absence is reported with its denominator.** "No technique" means two
  different things: no member event could have matched (no eligible sensor
  signal — every cloud, identity, email and network event today), or eligible
  events were evaluated and nothing matched. :attr:`IncidentCoverage.events_eligible`
  separates them, because an empty list read as "clean" is how a coverage gap
  becomes a false negative nobody is told about.
* **Coverage annotates; it does not score.** ``Incident.score`` is arithmetic
  over domains, entities and events, and stays that. Folding a technique count
  into it would change what an incident's number means for every consumer.

Pure: no clock, no filesystem, no network, no subprocess. The caller loads the
rules and the corpus.

**``attack`` is imported for typing only, and that is a control.**
``compliance.controls`` imports ``sli``, which imports this package, and the
corpus-integrity check there must be importable without binding ``attack`` to
whatever is first on ``sys.path``
(``tests/security/test_compliance_hardening.py``, the shadow-package tests). A
runtime ``from attack import ...`` here broke exactly that when this module was
first written. So validation reads the :class:`~attack.Corpus` the caller
already loaded and verified, and ``tests/security/test_coverage_hardening.py``
asserts no module in ``pipeline/`` imports ``attack`` outside ``TYPE_CHECKING``.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from correlation import Incident
from pipeline.errors import PipelineError
from store.events import StoredEvent

if TYPE_CHECKING:
    from agents.tools.behavior_runtime import BehavioralRule, BehavioralRules
    from attack import Corpus

#: Member events named per technique. An incident can hold thousands of events
#: and one noisy rule can match most of them; the count is always exact
#: (:attr:`TechniqueEvidence.event_count`), the listing is bounded so a report
#: stays readable and an audit consumer cannot be handed an unbounded array.
MAX_EVIDENCE_EVENTS = 32


class CoverageError(PipelineError, ValueError):
    """The behavioral catalog cannot be trusted to name techniques.

    Also a :class:`ValueError`, so ``scripts/run_pipeline.py`` handles it on the
    path it already has for an unusable rule index: exit 1, cursor held.
    """


@dataclass(frozen=True, slots=True)
class TechniqueEvidence:
    """One technique observed on an incident, with what observed it."""

    technique_id: str
    #: The technique's name as the pinned corpus declares it — never text from
    #: an event or a rule file.
    name: str
    #: Member events a rule carrying this technique matched (exact).
    event_count: int
    #: Up to :data:`MAX_EVIDENCE_EVENTS` of those events, in incident order.
    event_ids: tuple[str, ...]
    #: The committed rules that matched, sorted by name.
    rules: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class IncidentCoverage:
    """What the behavioral corpus observed on one incident.

    Evidence that a rule matched, **not** a finding that the technique was
    used: a behavioral rule is a detection heuristic and can match benign
    activity. Read ``event_count`` and ``rules`` before reading the technique.
    """

    #: The incident this describes; equal to ``pipeline.reference(incident)``.
    reference: str
    #: The ATT&CK release every technique below was validated against.
    attack_version: str
    #: Member events of the incident.
    events: int
    #: Members that offered at least one sensor signal a rule could evaluate.
    #: Zero means "nothing here could have matched", not "nothing matched".
    events_eligible: int
    #: Members at least one rule matched.
    events_matched: int
    #: Sorted by technique id. Empty is a real answer; see ``events_eligible``.
    techniques: tuple[TechniqueEvidence, ...] = field(default_factory=tuple)

    @property
    def observable(self) -> bool:
        """Whether any member event could have matched a rule at all."""
        return self.events_eligible > 0


def _reference(incident: Incident) -> str:
    """Same digest as :func:`pipeline.cycle.reference`; kept beside its use.

    Duplicated rather than imported because ``pipeline.cycle`` imports this
    module. ``tests/unit/test_incident_coverage.py`` asserts the two agree.
    """
    digest = hashlib.sha256()
    for event_id in sorted(incident.event_ids):
        digest.update(event_id.encode("utf-8"))
        digest.update(b"\x00")
    return digest.hexdigest()[:16]


def validated_names(rules: BehavioralRules, corpus: Corpus) -> dict[str, str]:
    """Resolve every technique the catalog references; refuse the catalog otherwise.

    Returns ``technique_id -> corpus name``. Raises :class:`CoverageError` when
    the catalog and the corpus name different ATT&CK releases, or when any
    reference is malformed, unknown, revoked or deprecated in the pinned release.
    The whole catalog is checked, not only the rules that go on to match, so a
    bad reference fails every cycle rather than the one where it fires.
    """
    if rules.attack_version != corpus.attack_version:
        raise CoverageError(
            f"behavioral rules name ATT&CK {rules.attack_version} but the pinned "
            f"corpus is {corpus.attack_version}; refusing to stamp techniques"
        )
    names: dict[str, str] = {}
    for rule in rules.rules:
        for technique_id in rule.techniques:
            if isinstance(technique_id, str) and technique_id in names:
                continue
            # Read from the corpus the caller loaded, not through a second
            # import of ``attack`` (see the module docstring). Membership is
            # the shape check: a malformed id is simply not a key.
            technique = (
                corpus.techniques.get(technique_id) if isinstance(technique_id, str) else None
            )
            if technique is None or technique.status != "active" or not technique.name:
                tombstone = (
                    corpus.tombstones.get(technique_id) if isinstance(technique_id, str) else None
                )
                status: str
                if tombstone is not None:
                    status = tombstone.status
                    successor = (
                        f" (successor: {tombstone.successor})" if tombstone.successor else ""
                    )
                elif technique is not None:
                    status, successor = technique.status, ""
                else:
                    status, successor = "unknown", ""
                raise CoverageError(
                    f"behavioral rule {rule.name!r} carries a technique reference that is "
                    f"{status} in ATT&CK {corpus.attack_version}{successor}; "
                    "refusing to stamp techniques"
                )
            names[technique_id] = technique.name
    return names


def stamp(
    incidents: tuple[Incident, ...],
    window: tuple[StoredEvent, ...],
    rules: BehavioralRules,
    corpus: Corpus,
) -> tuple[IncidentCoverage, ...]:
    """Coverage for each of ``incidents``, in the same order.

    ``window`` is the events the incidents were assembled from. A member event
    that is not in it raises :class:`CoverageError`: coverage computed over a
    subset would under-report silently, which is the failure this module's
    denominators exist to prevent.
    """
    names = validated_names(rules, corpus)
    by_id = {item.event_id: item for item in window}
    # One evaluation per event, however many incidents share it.
    evaluated: dict[str, tuple[bool, tuple[BehavioralRule, ...]]] = {}

    stamped: list[IncidentCoverage] = []
    for incident in incidents:
        eligible = 0
        matched = 0
        counts: dict[str, int] = {}
        listed: dict[str, list[str]] = {}
        rule_names: dict[str, set[str]] = {}
        for event_id in incident.event_ids:
            outcome = evaluated.get(event_id)
            if outcome is None:
                item = by_id.get(event_id)
                if item is None:
                    raise CoverageError(
                        "an incident names an event outside the window it was "
                        "assembled from; refusing to report partial coverage"
                    )
                signals, hits = rules.evaluate_event(item.event)
                outcome = (bool(signals), hits)
                evaluated[event_id] = outcome
            had_signal, hits = outcome
            eligible += had_signal
            matched += bool(hits)
            # A technique is counted once per event, however many rules agree.
            seen: set[str] = set()
            for rule in hits:
                for technique_id in rule.techniques:
                    rule_names.setdefault(technique_id, set()).add(rule.name)
                    if technique_id in seen:
                        continue
                    seen.add(technique_id)
                    counts[technique_id] = counts.get(technique_id, 0) + 1
                    events = listed.setdefault(technique_id, [])
                    if len(events) < MAX_EVIDENCE_EVENTS:
                        events.append(event_id)
        stamped.append(
            IncidentCoverage(
                reference=_reference(incident),
                attack_version=corpus.attack_version,
                events=len(incident.event_ids),
                events_eligible=eligible,
                events_matched=matched,
                techniques=tuple(
                    TechniqueEvidence(
                        technique_id=technique_id,
                        name=names[technique_id],
                        event_count=counts[technique_id],
                        event_ids=tuple(listed[technique_id]),
                        rules=tuple(sorted(rule_names[technique_id])),
                    )
                    for technique_id in sorted(counts)
                ),
            )
        )
    return tuple(stamped)
