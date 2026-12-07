# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Orchestrator Agent — runs the full multi-agent pipeline over log input.

Coordinates the SOC Analyst, MITRE Mapper, Threat Intel, Knowledge Base,
Detection Matcher, and Incident Report agents for single events
(``process_log``) and ordered sequences (``process_sequence``), returning the
combined structured results. Input validation is fail-closed and delegated to
the boundary agents: ``SocAnalystAgent`` validates the raw log input and
``IncidentReportAgent`` validates the report path — malformed input raises
before any partial work is done.

The only model call is the incident report's AI narrative. It is made through a
generator from ``agents/tools/llm.py``, which decides and records every call
under a :class:`~agents.tools.llm.ModelContext` (policy engine, audit chain,
principal). An orchestrator built with neither a generator nor a
``model_context`` has no generator and calls no model: there is no ambient
default.
"""

import json
from collections.abc import Sequence
from dataclasses import asdict
from datetime import date
from typing import Any

from agents.detection_matcher_agent import DetectionMatcherAgent
from agents.incident_report_agent import IncidentReportAgent
from agents.knowledge_base_agent import KnowledgeBaseAgent
from agents.mitre_mapper_agent import MitreMapperAgent
from agents.policies.audit import AuditLogger
from agents.policies.injection_screen import Channel
from agents.response import ResponsePlanner
from agents.risk_engine import RiskContribution, RiskEngine
from agents.soc_analyst_agent import SocAnalystAgent
from agents.threat_intel_agent import ThreatIntelAgent
from agents.tools.llm import Generator, ModelContext, resolve_generator
from agents.tools.scanner_labels import canary_source, label_source
from intel import IntelStore


class OrchestratorAgent:
    def __init__(
        self,
        *,
        generator: Generator | None = None,
        model_context: ModelContext | None = None,
        intel_store: IntelStore | None = None,
        intel_as_of: date | None = None,
        screen_audit: AuditLogger | None = None,
        screen_channel: Channel = "indirect",
    ) -> None:
        self.soc = SocAnalystAgent()
        self.mitre = MitreMapperAgent()
        self.threat = ThreatIntelAgent(intel_store)
        self.intel_as_of = intel_as_of
        self.knowledge_base = KnowledgeBaseAgent()
        self.detections = DetectionMatcherAgent()
        self.report = IncidentReportAgent()
        # Plan-only containment: emits draft guidance for a human, never acts
        # (DESIGN.md §5 boundary 8 — no executor consumes a plan).
        self.response = ResponsePlanner()
        # Risk-based alerting: aggregates the sequence's per-event scores into
        # per-entity (source) risk findings (deterministic; see RiskEngine).
        self.risk = RiskEngine()
        # The report's AI narrative needs a generator, and a generator needs a
        # ModelContext: the policy engine, audit chain and principal every model
        # call is decided and recorded under (agents/tools/llm.py). With a context,
        # the environment picks the backend (LLM_NARRATIVE=auto|on|off, LLM_BACKEND)
        # and the narrative fails soft if the model is unreachable. With neither a
        # generator nor a context there is no generator, so nothing is sent: an
        # orchestrator built with no arguments used to resolve one from the
        # environment and call the model with no decision and no record.
        if generator is not None:
            self.generator: Generator | None = generator
        elif model_context is not None:
            self.generator = resolve_generator(model_context)
        else:
            self.generator = None
        # The audit chain for the prompt-injection screen on the narrative's input
        # (agents/policies/injection_screen.py). The screen enforces either way; this
        # is what makes its decisions evidence. It defaults to the model context's
        # chain, so a caller that supplies a context records the screen as well.
        if screen_audit is None and model_context is not None:
            screen_audit = model_context.audit
        self.screen_audit = screen_audit
        # How the screen labels the narrative's input. ``indirect`` for logs the
        # system read (collected, scheduled, a file on disk); the dashboard passes
        # ``direct``, since there the log is the signed-in user's own input.
        self.screen_channel: Channel = screen_channel

    def _verified_citations(
        self, soc_result: dict[str, Any], mitre_result: dict[str, Any]
    ) -> list[dict[str, Any]]:
        """Passage-level citations for the event, attached only if they verify.

        Builds the same query the knowledge-base references use, cites the exact
        matching passages, then runs the anti-hallucination check
        (``verify_citations``). Fail-closed: citations that do not verify
        verbatim at their recorded offsets are dropped rather than reported.
        """
        parts = [
            value
            for key in ("event_type", "summary")
            if isinstance(value := soc_result.get(key), str)
        ]
        parts += [
            value
            for key in ("tactic", "technique")
            if isinstance(value := mitre_result.get(key), str)
        ]
        citations = self.knowledge_base.cite(" ".join(parts), k=3)
        if not citations or not self.knowledge_base.verify_citations(citations):
            return []
        return [asdict(c) for c in citations]

    def process_log(
        self,
        log_text: str,
        report_path: str = "data/reports/orchestrated_incident.md",
    ) -> dict[str, Any]:
        """Run the full agent pipeline over a single log line.

        Inputs:
            log_text: Raw log line to analyze.
            report_path: Destination for the generated Markdown incident
                report. Defaults to the tracked sample location; tests should
                override this to a temporary path to avoid mutating the working
                tree.

        Returns a dict with the SOC, MITRE, threat-intel, knowledge-base,
        detection, and verified-citation results for the event.
        """
        soc_result = self.soc.analyze_log(log_text)

        mitre_result = self.mitre.map_event(
            soc_result["event_type"],
            log_text,
        )

        indicators = soc_result.get("indicators", [])

        intel_results = [
            self.threat.analyze_indicator(ind, as_of=self.intel_as_of) for ind in indicators
        ]

        kb_references = self.knowledge_base.reference_for_event(soc_result, mitre_result)

        detection_matches = self.detections.match_for_event(mitre_result)
        # Post-compromise behavioral coverage across every attributed
        # technique, each flagged with whether its telemetry is ingested here.
        behavior_matches = self.detections.match_behaviors_for_event(mitre_result)

        citations = self._verified_citations(soc_result, mitre_result)

        plan = self.response.plan_for_event(mitre_result, soc_result)
        response_plan = plan.to_dict() if plan is not None else None

        self.report.generate_report(
            log_text,
            report_path,
            soc_result=soc_result,
            mitre_result=mitre_result,
            kb_references=kb_references,
            detection_matches=detection_matches,
            behavior_matches=behavior_matches,
            response_plan=response_plan,
            citations=citations,
            citations_verified=True,
            generator=self.generator,
            screen_audit=self.screen_audit,
            screen_channel=self.screen_channel,
        )

        return {
            "soc": soc_result,
            "mitre": mitre_result,
            "threat_intel": intel_results,
            "knowledge_base": kb_references,
            "detections": detection_matches,
            "behaviors": behavior_matches,
            "response_plan": response_plan,
            "citations": citations,
        }

    def process_sequence(
        self,
        events: Sequence[str | dict[str, Any]],
        report_path: str = "data/reports/orchestrated_sequence_incident.md",
    ) -> dict[str, Any]:
        """Run the pipeline over an ordered batch of log events.

        The SOC agent correlates the sequence (brute force, failure-then-success
        credential compromise — see ``analyze_sequence``); the standard
        single-event pipeline then runs on the batch's most severe event so the
        report keeps its familiar sections, with the sequence findings surfaced
        in a dedicated "Sequence Correlation" section. Threat intel covers the
        union of indicators across the whole sequence.

        Deterministic apart from the report's AI narrative, which is the one
        model call ``process_log`` makes too: with a generator configured it sends
        the narrative's facts line to the model server, through the model gate.
        With no generator nothing leaves the process. Input validation is
        fail-closed (delegated to ``analyze_sequence``).
        """
        event_list: list[str | dict[str, Any]] = list(events)
        sequence_result = self.soc.analyze_sequence(event_list)

        # Anchor the standard report sections on the most severe event
        # (highest severity score; earliest event wins ties — deterministic).
        top_summary = max(
            sequence_result["events"],
            key=lambda e: (e["severity_score"], -e["index"]),
        )
        top_event = event_list[top_summary["index"]]
        log_text = (
            top_event if isinstance(top_event, str) else json.dumps(top_event, sort_keys=True)
        )

        soc_result = self.soc.analyze_log(top_event)
        mitre_result = self.mitre.map_event(soc_result["event_type"], log_text)

        # Union of indicators across the sequence, deterministic order.
        all_indicators = sorted(
            {ind for entry in sequence_result["events"] for ind in entry["indicators"]}
        )
        intel_results = [
            self.threat.analyze_indicator(ind, as_of=self.intel_as_of) for ind in all_indicators
        ]

        kb_references = self.knowledge_base.reference_for_event(soc_result, mitre_result)
        detection_matches = self.detections.match_for_event(mitre_result)
        sequence_detections = self.detections.match_for_sequence(sequence_result)
        citations = self._verified_citations(soc_result, mitre_result)

        # Risk-based alerting: score each attributable event against its source
        # entity; findings surface entities whose accumulated risk crosses the
        # threshold (source-less events cannot be attributed and are skipped —
        # they are already reported in the sequence's uncorrelated count).
        risk_contributions = [
            RiskContribution(
                entity=entry["source"],
                event_type=entry["event_type"],
                score=float(entry["severity_score"]),
                detail=f"event #{entry['index']} ({entry['severity']})",
            )
            for entry in sequence_result["events"]
            if entry["source"]
        ]
        risk_findings = self.risk.score_as_dicts(risk_contributions)

        # Deterministic source labeling (GreyNoise-style four-way taxonomy from
        # static reviewed lists; canary interactions mark a source malicious).
        # The label population is the UNION of extracted event sources and
        # canary-event sources: canary sources come from the src_host field,
        # and intersecting two differently-extracted populations previously
        # made the canary->malicious path unreachable (review finding).
        canary_sources = {src for event in event_list if (src := canary_source(event))}
        extracted_sources = {
            entry["source"] for entry in sequence_result["events"] if entry["source"]
        }
        source_labels = [
            label_source(source, canary_hit=source in canary_sources)
            for source in sorted(extracted_sources | canary_sources)
        ]

        self.report.generate_report(
            log_text,
            report_path,
            soc_result=soc_result,
            mitre_result=mitre_result,
            kb_references=kb_references,
            detection_matches=detection_matches,
            sequence_result=sequence_result,
            sequence_detections=sequence_detections,
            citations=citations,
            citations_verified=True,
            generator=self.generator,
            screen_audit=self.screen_audit,
            screen_channel=self.screen_channel,
        )

        return {
            "soc": soc_result,
            "sequence": sequence_result,
            "mitre": mitre_result,
            "threat_intel": intel_results,
            "knowledge_base": kb_references,
            "detections": detection_matches,
            "sequence_detections": sequence_detections,
            "citations": citations,
            "risk_findings": risk_findings,
            "source_labels": source_labels,
        }


if __name__ == "__main__":
    log = "Failed password for root from 10.0.0.5 port 22 ssh2"
    # No model context, so no generator: this demonstration is deterministic.
    agent = OrchestratorAgent()
    result = agent.process_log(log)
    print(result)
