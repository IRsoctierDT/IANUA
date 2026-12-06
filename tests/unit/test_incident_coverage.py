# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""ATT&CK coverage stamped onto assembled incidents (P7).

What these hold: a technique reaches an incident only through a committed
behavioral rule matching a member event; the count beside it is exact; and the
three different "no technique" answers stay distinguishable.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agents.tools.behavior_runtime import BehavioralRules, load_behavioral_rules
from attack import Corpus, load_corpus
from correlation import assemble
from dashboard.lab_soc import attack_cell, soc_snapshot
from ingest import normalize
from pipeline import MAX_EVIDENCE_EVENTS, reference, run_cycle, stamp
from pipeline.coverage import _reference
from scripts.run_pipeline import _attack_text, _report
from store import EventStore, Query

_HOST = "ws-01.lab.example"


def _sysmon(image: str, command: str, parent: str = "explorer.exe") -> dict[str, Any]:
    return {
        "Provider": "Microsoft-Windows-Sysmon",
        "EventID": 1,
        "Computer": _HOST,
        "EventData": {
            "Image": image,
            "CommandLine": command,
            "ParentImage": parent,
            "User": "LAB\\alice",
        },
    }


#: Matches ``office_app_spawns_shell``.
_OFFICE_SHELL = _sysmon("cmd.exe", "cmd.exe", "WINWORD.EXE")
#: Matches ``certutil_remote_download``.
_CERTUTIL = _sysmon("certutil.exe", "certutil -urlcache http://198.51.100.20/a")
#: Eligible (a Sysmon process event) and matches nothing.
_BENIGN = _sysmon("notepad.exe", "notepad.exe report.txt")
#: Two domains no behavioral rule reads, sharing a principal and an address.
_CLOUD = {
    "eventVersion": "1.08",
    "eventSource": "sts.amazonaws.com",
    "eventName": "AssumeRole",
    "eventTime": "2026-10-14T01:00:00Z",
    "awsRegion": "us-east-1",
    "recipientAccountId": "1",
    "userIdentity": {"type": "IAMUser", "userName": "svc-deploy"},
    "sourceIPAddress": "198.51.100.7",
    "eventID": "e1",
}
_IDENTITY = {
    "userPrincipalName": "svc-deploy@corp.example",
    "ipAddress": "198.51.100.7",
    "createdDateTime": "2026-10-14T01:05:00Z",
    "id": "e2",
    "appDisplayName": "Portal",
    "status": {"errorCode": 0},
    "userDisplayName": "Svc Deploy",
}


@pytest.fixture(scope="module")
def rules() -> BehavioralRules:
    return load_behavioral_rules()


@pytest.fixture(scope="module")
def corpus() -> Corpus:
    return load_corpus()


def _seed(root: Path, *records: dict[str, Any], at: float = 100.0) -> None:
    with EventStore.open(root) as store:
        store.append_many(tuple(normalize(record) for record in records), ingested_at=at)


@pytest.mark.unit
def test_a_matched_rule_stamps_its_techniques_with_exact_counts(
    tmp_path: Path, rules: BehavioralRules, corpus: Corpus
) -> None:
    _seed(tmp_path, _OFFICE_SHELL, _CERTUTIL, _BENIGN)
    with EventStore.open(tmp_path) as store:
        result = run_cycle(store, behavioral_rules=rules, corpus=corpus)

    assert len(result.incidents) == 1
    assert len(result.coverage) == 1
    coverage = result.coverage[0]
    assert coverage.reference == reference(result.incidents[0])
    assert coverage.attack_version == corpus.attack_version
    assert (coverage.events, coverage.events_eligible, coverage.events_matched) == (3, 3, 2)

    expected = {
        technique
        for rule in rules.rules
        if rule.name in {"office_app_spawns_shell", "certutil_remote_download"}
        for technique in rule.techniques
    }
    assert {item.technique_id for item in coverage.techniques} == expected
    assert [item.technique_id for item in coverage.techniques] == sorted(expected)
    for item in coverage.techniques:
        assert item.event_count == 1
        assert set(item.event_ids) <= set(result.incidents[0].event_ids)
        # The name is the corpus's, never a rule file's or an event's.
        assert item.name == corpus.techniques[item.technique_id].name


@pytest.mark.unit
def test_an_incident_no_rule_can_read_is_not_observable_rather_than_clean(
    tmp_path: Path, rules: BehavioralRules, corpus: Corpus
) -> None:
    _seed(tmp_path, _CLOUD, _IDENTITY)
    with EventStore.open(tmp_path) as store:
        result = run_cycle(store, behavioral_rules=rules, corpus=corpus)

    assert len(result.incidents) == 1
    coverage = result.coverage[0]
    assert coverage.techniques == ()
    assert coverage.events_eligible == 0
    assert not coverage.observable
    assert "not observable" in _attack_text(coverage)
    assert attack_cell(coverage).startswith("Not observable")


@pytest.mark.unit
def test_eligible_events_that_match_nothing_say_so_distinctly(
    tmp_path: Path, rules: BehavioralRules, corpus: Corpus
) -> None:
    _seed(tmp_path, _BENIGN, _sysmon("calc.exe", "calc.exe"))
    with EventStore.open(tmp_path) as store:
        result = run_cycle(store, behavioral_rules=rules, corpus=corpus)

    coverage = result.coverage[0]
    assert coverage.techniques == ()
    assert (coverage.events_eligible, coverage.events_matched) == (2, 0)
    assert coverage.observable
    assert "no rule matched 2 eligible" in _attack_text(coverage)
    assert attack_cell(coverage) == "No rule matched (2 eligible)"


@pytest.mark.unit
def test_coverage_reads_the_lookback_context_not_only_the_new_events(
    tmp_path: Path, rules: BehavioralRules, corpus: Corpus
) -> None:
    """The matching event was consumed last cycle; the incident is assembled now."""
    _seed(tmp_path, _OFFICE_SHELL, at=100.0)
    with EventStore.open(tmp_path) as store:
        first = run_cycle(store, behavioral_rules=rules, corpus=corpus)
        assert first.incidents == ()
    _seed(tmp_path, _BENIGN, at=200.0)
    with EventStore.open(tmp_path) as store:
        second = run_cycle(store, cursor=first.cursor, behavioral_rules=rules, corpus=corpus)

    assert len(second.fresh) == 1
    # The new event matched nothing, so the per-event hits are empty...
    assert second.detection_hits == ()
    # ...and the incident still carries the technique its older member matched.
    assert second.coverage[0].events_matched == 1
    assert second.coverage[0].techniques


@pytest.mark.unit
def test_no_coverage_is_stamped_without_a_corpus_to_validate_against(
    tmp_path: Path, rules: BehavioralRules
) -> None:
    _seed(tmp_path, _OFFICE_SHELL, _CERTUTIL)
    with EventStore.open(tmp_path) as store:
        with_rules_only = run_cycle(store, behavioral_rules=rules)
        bare = run_cycle(store)
    assert with_rules_only.incidents and with_rules_only.coverage == ()
    assert bare.coverage == ()
    report = json.loads(json.dumps(_report(with_rules_only, elapsed=0.0, advancing=False)))
    assert [entry["attack"] for entry in report["incidents"]] == [None]


@pytest.mark.unit
def test_a_technique_is_counted_once_per_event_and_the_listing_is_bounded(
    tmp_path: Path, rules: BehavioralRules, corpus: Corpus
) -> None:
    records = [
        _sysmon("certutil.exe", f"certutil -urlcache http://198.51.100.20/{n}")
        for n in range(MAX_EVIDENCE_EVENTS + 5)
    ]
    _seed(tmp_path, *records)
    with EventStore.open(tmp_path) as store:
        window = store.query(Query(newest_first=False, limit=1000))
    incidents = assemble(window)
    coverage = stamp(incidents, window, rules, corpus)[0]
    assert coverage.events_matched == MAX_EVIDENCE_EVENTS + 5
    for item in coverage.techniques:
        assert item.event_count == MAX_EVIDENCE_EVENTS + 5
        assert len(item.event_ids) == MAX_EVIDENCE_EVENTS
        assert len(set(item.event_ids)) == MAX_EVIDENCE_EVENTS


@pytest.mark.unit
def test_stamping_does_not_change_the_incident_or_its_score(
    tmp_path: Path, rules: BehavioralRules, corpus: Corpus
) -> None:
    _seed(tmp_path, _OFFICE_SHELL, _CERTUTIL, _BENIGN)
    with EventStore.open(tmp_path) as store:
        stamped = run_cycle(store, behavioral_rules=rules, corpus=corpus)
        plain = run_cycle(store)
    assert stamped.incidents == plain.incidents
    assert stamped.fresh == plain.fresh


@pytest.mark.unit
def test_the_two_reference_digests_agree(
    tmp_path: Path, rules: BehavioralRules, corpus: Corpus
) -> None:
    _seed(tmp_path, _OFFICE_SHELL, _CERTUTIL)
    with EventStore.open(tmp_path) as store:
        result = run_cycle(store, behavioral_rules=rules, corpus=corpus)
    for incident in result.incidents:
        assert _reference(incident) == reference(incident)


@pytest.mark.unit
def test_the_json_report_carries_coverage_and_serializes(
    tmp_path: Path, rules: BehavioralRules, corpus: Corpus
) -> None:
    _seed(tmp_path, _OFFICE_SHELL, _BENIGN)
    with EventStore.open(tmp_path) as store:
        result = run_cycle(store, behavioral_rules=rules, corpus=corpus)
    report = json.loads(json.dumps(_report(result, elapsed=0.0, advancing=True)))
    block = report["incidents"][0]["attack"]
    assert block["version"] == corpus.attack_version
    assert (block["events_eligible"], block["events_matched"]) == (2, 1)
    assert block["techniques"]
    assert set(block["techniques"][0]) == {"technique_id", "name", "events", "event_ids", "rules"}
    assert block["techniques"][0]["rules"] == ["office_app_spawns_shell"]


@pytest.mark.unit
def test_the_dashboard_snapshot_carries_coverage_index_for_index(tmp_path: Path) -> None:
    # The dashboard window is on source time, so these two carry one.
    dated = [{**record, "UtcTime": "2026-10-14T01:00:00Z"} for record in (_OFFICE_SHELL, _BENIGN)]
    _seed(tmp_path, *dated)
    snapshot = soc_snapshot(tmp_path, 0.0, 4e9)
    assert len(snapshot.incidents) == 1
    assert len(snapshot.coverage) == 1
    assert not snapshot.coverage_unavailable
    assert snapshot.coverage[0].events_matched == 1
    assert attack_cell(snapshot.coverage[0]).startswith("T")


@pytest.mark.unit
def test_the_dashboard_keeps_incidents_and_names_no_technique_when_rules_fail(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def broken() -> BehavioralRules:
        raise ValueError("Behavioral rule index is invalid or out of date.")

    monkeypatch.setattr("dashboard.lab_soc.load_behavioral_rules", broken)
    dated = [{**record, "UtcTime": "2026-10-14T01:00:00Z"} for record in (_OFFICE_SHELL, _BENIGN)]
    _seed(tmp_path, *dated)
    snapshot = soc_snapshot(tmp_path, 0.0, 4e9)
    assert len(snapshot.incidents) == 1
    assert snapshot.coverage == ()
    assert snapshot.coverage_unavailable
    assert attack_cell(None) == "Unavailable"
