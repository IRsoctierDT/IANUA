# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Bounded, aggregate SOC telemetry and incident views for a local operator."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from agents.tools.behavior_runtime import load_behavioral_rules
from attack import AttackError, load_corpus
from correlation import Incident, assemble
from pipeline import IncidentCoverage, stamp
from store import EventStore, Query

MAX_EVENTS = 500


@dataclass(frozen=True)
class SocSnapshot:
    """Aggregate activity and freshness for the requested source-time window."""

    counts: dict[str, int]
    incidents: tuple[Incident, ...]
    last_ingested: float | None
    limited: bool
    #: ATT&CK coverage for ``incidents``, index for index. Empty when the rule
    #: index or the pinned corpus could not be trusted — the incidents are still
    #: shown, without techniques, and ``coverage_unavailable`` says so.
    coverage: tuple[IncidentCoverage, ...] = ()
    coverage_unavailable: bool = False


def soc_snapshot(root: Path, start: float, end: float) -> SocSnapshot:
    """Read existing telemetry using IANUA's store and correlation engine."""
    with EventStore.open_read_only(root) as events:
        latest = events.query(Query(limit=1))
        rows = events.query(Query(since=start, until=end, limit=MAX_EVENTS + 1))
    window = rows[:MAX_EVENTS]
    incidents = assemble(window)
    coverage: tuple[IncidentCoverage, ...] = ()
    unavailable = False
    try:
        coverage = stamp(incidents, window, load_behavioral_rules(), load_corpus())
    except (AttackError, ValueError, OSError):
        # Fail closed on the techniques, not on the view: an unusable rule index
        # or corpus must not name a technique, and must not hide the incidents.
        unavailable = True
    return SocSnapshot(
        dict(Counter(f"{r.event.source_type} / {r.event.vendor}" for r in window)),
        incidents,
        latest[0].ingested_at if latest else None,
        len(rows) > MAX_EVENTS,
        coverage,
        unavailable,
    )


def attack_cell(coverage: IncidentCoverage | None) -> str:
    """One incident's coverage as a table cell.

    Three different empties are kept apart, because "no technique" read as
    "clean" is a false negative: coverage unavailable, no member event a rule
    could evaluate, and eligible events that matched nothing.
    """
    if coverage is None:
        return "Unavailable"
    if not coverage.observable:
        return "Not observable (no eligible sensor)"
    if not coverage.techniques:
        return f"No rule matched ({coverage.events_eligible} eligible)"
    return ", ".join(
        f"{item.technique_id} {item.name} ({item.event_count})" for item in coverage.techniques
    )
