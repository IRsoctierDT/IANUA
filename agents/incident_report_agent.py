# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Incident Report Agent — composes the pipeline's results into Markdown.

Renders SOC, MITRE, threat-intel, knowledge-base, detection, and citation
results into a reviewable Markdown incident report (optional PDF export).
Deterministic and network-free; the only write is the report file itself.
Cell content is escaped so untrusted log text cannot break table structure,
the AI narrative is escaped the same way (model output is untrusted text that
a crafted log line can steer), and the "(verified)" citations heading renders
only when the caller attests verification (see ``generate_report``).
"""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path

from agents import __version__
from agents.mitre_mapper_agent import MitreMapperAgent
from agents.policies.audit import AuditLogger
from agents.policies.injection_screen import Channel, screen
from agents.policies.principal import Principal
from agents.soc_analyst_agent import SocAnalystAgent
from agents.tools.llm import Generator, ModelConfigurationError, ModelGateError
from agents.tools.validation import ValidationError

#: Who the prompt-injection screen records as the actor for the narrative path.
NARRATIVE_SCREEN_ACTOR = Principal("incident-report")

_NARRATIVE_SYSTEM = (
    "You are a SOC analyst assistant. In 2-3 sentences, summarize ONLY the facts "
    "provided. Do not invent hosts, accounts, IPs, or conclusions not present in the "
    "input. Be precise and defensive."
)


# Upper bound on one rendered inline value. Log-derived text flows into
# evidence values and mapper output; an oversized value must not be able to
# balloon the report or the PDF renderer downstream.
_MAX_INLINE_LEN = 500

# Line breaks flattened to a space: CR/LF plus NEL, U+2028 and U+2029, which
# ``str.splitlines()`` also splits on — and the PDF renderer splits the report
# with it, so each one left in started a new PDF line (measured: "ok\u2028##
# Severity" rendered a forged heading). The other splitlines() separators are
# C0 controls, stripped below.
_LINE_BREAKS_RE = re.compile("\r\n|[\r\n\x85\u2028\u2029]")

# C0 and C1 control characters (minus the newlines handled above) and DEL:
# stripped rather than escaped — they have no legitimate place in a report and
# NUL in particular breaks downstream tooling.
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")

# A value that begins its own line can open a block (heading, quote, list,
# thematic break, HTML block) with its first ASCII punctuation mark, or with an
# ordered list's digits and ``.``/``)``. A backslash makes that mark literal.
_BLOCK_START_RE = re.compile(r"^(\d{1,9}(?=[.)]))?([!-/:-@\[\]^_`{-~])", re.ASCII)


def _sanitize(text: str) -> str:
    """Flatten line breaks, strip control characters, and cap the length."""
    text = _LINE_BREAKS_RE.sub(" ", text)
    text = _CONTROL_CHARS_RE.sub("", text)
    if len(text) > _MAX_INLINE_LEN:
        text = text[:_MAX_INLINE_LEN] + " …[truncated]"
    return text


def _md_cell(text: str) -> str:
    """Escape untrusted text for a Markdown table cell or inline position.

    Pipes and backticks are backslash-escaped (a raw backtick would open a
    code span and swallow the rest of the line), as are ``[`` and ``<``, so
    under CommonMark no link, image beacon, ``<...>`` autolink or raw HTML is
    live; the backslash itself is escaped first, so one in the input cannot
    re-arm the mark after it. Line breaks are flattened and control characters
    stripped via ``_sanitize``. Emphasis (``*``/``_``) stays live: it changes
    styling, not structure.

    Residual, not closed: GFM autolink literals need neither ``[`` nor ``<``,
    so a bare ``http(s)://`` URL, a ``www.`` host or an email address passes
    through unchanged and is a live link under a GFM renderer (measured with
    pandoc's gfm reader; the dashboard renders reports with ``st.markdown``,
    which was not measured). The link text is the URL itself and needs a click.
    """
    text = _sanitize(text).replace("\\", "\\\\")
    for mark in "|`[<":
        text = text.replace(mark, "\\" + mark)
    return text


def _md_line(text: str) -> str:
    """``_md_cell`` for a value that starts its own line: no leading block marker."""
    return _BLOCK_START_RE.sub(r"\1\\\2", _md_cell(text).strip(), count=1)


def _md_code(text: str) -> str:
    """Neutralize untrusted text destined for *inside* a Markdown code span.

    Backslash escapes do not work inside code spans, so a backtick in the
    value would terminate the span and let the remainder render as active
    Markdown. The backtick is replaced with an apostrophe — a visible,
    documented substitution rather than a structural break.
    """
    return _sanitize(text).replace("`", "'")


def _build_narrative(
    soc: dict,
    mitre: dict,
    generator: Generator | None,
    *,
    screen_audit: AuditLogger | None = None,
    screen_report_only: bool = False,
    screen_channel: Channel = "indirect",
) -> str:
    """Return an AI-generated narrative, or a clear note when it is off/unavailable.

    Opt-in and fail-soft: with no generator the deterministic report is unchanged;
    if the local model errors, the section records that rather than failing the report.
    A shipped generator decides and records every call under its own
    :class:`~agents.tools.llm.ModelContext`; if that gate refuses, or cannot write its
    record, the section says the call was withheld and nothing is sent.

    The facts line carries log-derived indicators, which is *indirect* model input in
    NIST AI 100-2e2025's sense: it arrives through a resource the system reads, not
    from the operator. It therefore crosses
    :func:`agents.policies.injection_screen.screen` before the generator sees it.
    A flagged line is withheld (the section says so and nothing is sent) unless
    ``screen_report_only`` is set. A screen that cannot run or cannot record also
    withholds. ``screen_audit`` receives one decision per report, allow or deny.

    ``screen_channel`` is the label that decision is recorded under, and it is chosen
    by the caller because only the caller knows where the log came from. It defaults
    to ``indirect``: a collected or scheduled log is a resource the system read. The
    dashboard passes ``direct``, because there the log is what a signed-in user typed
    or uploaded themselves (owner decision, 2026-12-06). The label changes the audit
    action and nothing else: the same rules are matched and the same text is withheld.

    Security consideration: model output is **untrusted** — the prompt carries
    log-derived indicators, so a crafted log line can steer what comes back. Both
    narrative paths therefore pass through ``_md_cell`` (see it for exactly what
    is escaped; the cap is 500 characters *before* escaping, so the output is at
    most about twice that), and the free-text narrative, which starts its own
    line, through ``_md_line`` so its first character cannot open a block.
    Measured before this: a generator returning a Markdown heading, an image
    beacon, a NUL byte and 5,000 characters landed in the report verbatim.
    """
    if generator is None:
        return "_AI narrative not enabled (no local model configured)._"
    facts = (
        f"event_type={soc.get('event_type')}; severity={soc.get('severity')} "
        f"({soc.get('severity_score')}/100); indicators={soc.get('indicators')}; "
        f"mitre={mitre.get('technique_id')} {mitre.get('technique')}."
    )
    try:
        verdict = screen(
            [facts],
            channel=screen_channel,
            actor=NARRATIVE_SCREEN_ACTOR,
            audit=screen_audit,
            report_only=screen_report_only,
        )
    except ValidationError:
        # Fail closed: a screen that cannot run, or cannot record its decision, is
        # not a screen that passed. The detail stays out of a client deliverable.
        return (
            "_AI narrative withheld: the prompt-injection screen could not run, so "
            "nothing was sent to the model. All findings above are deterministic and "
            "unaffected._"
        )
    if verdict.withheld:
        return (
            "_AI narrative withheld: the log-derived input matched the prompt-injection "
            f"screen ({', '.join(verdict.rule_ids())}), so nothing was sent to the model. "
            "All findings above are deterministic and unaffected._"
        )
    # Prefer grammar-constrained JSON when the backend supports it (e.g. llama.cpp),
    # so the narrative is structured and parseable rather than free text.
    generate_json = getattr(generator, "generate_json", None)
    try:
        if callable(generate_json):
            return _render_structured(generate_json(facts, system=_NARRATIVE_SYSTEM))
        return _md_line(generator.generate(facts, system=_NARRATIVE_SYSTEM))
    except ModelConfigurationError as exc:
        # The configured host, model name or timeout was refused before any call.
        # This used to read "not enabled", which hid a fixable setting (the common
        # one: OLLAMA_HOST naming localhost instead of 127.0.0.1). The message is
        # written to be shown and never quotes the configured value.
        return (
            f"_AI narrative unavailable — the model configuration was refused: "
            f"{_md_cell(str(exc))}. Nothing was sent to the model. All findings above "
            "are deterministic and unaffected._"
        )
    except ModelGateError:
        # The model gate (agents/tools/llm.py) refused, or could not record: a
        # policy decision other than allow, a destination that is not loopback or a
        # declared lab host, or an audit chain it could not write. Checked before
        # the offline branch below, because an unwritable chain also has an OSError
        # cause and is not a model being offline. The detail (a destination, a
        # policy reason) is in the audit chain and stays out of a client deliverable.
        return (
            "_AI narrative withheld: the model-inference gate did not allow the call, "
            "so nothing was sent to the model. All findings above are deterministic "
            "and unaffected._"
        )
    except ValidationError as exc:
        # Analyst-facing taxonomy: a transport failure (model simply not
        # running — the generator chains URLError/TimeoutError/OSError as the
        # cause) gets an actionable message instead of a raw socket trace,
        # which reads as breakage in a client-deliverable report. Genuine
        # generator misbehavior (e.g. unparseable model output) stays verbatim
        # — that detail is the debugging signal.
        if isinstance(exc.__cause__, OSError):
            return (
                "_AI narrative unavailable — local LLM offline (model not "
                "reachable on loopback). Start Ollama or llama-server to enable "
                "this section; all findings above are deterministic and "
                "unaffected._"
            )
        return f"_AI narrative unavailable (generator error: {_md_cell(str(exc))})._"


def _render_structured(data: dict) -> str:
    """Render a grammar-constrained narrative object as Markdown bullets."""
    fields = [
        ("Summary", "summary"),
        ("Assessment", "assessment"),
        ("Recommended next step", "recommended_next_step"),
    ]
    lines = [f"- **{label}:** {_md_cell(str(data[key]))}" for label, key in fields if data.get(key)]
    return "\n".join(lines) or "_AI narrative returned no content._"


def _render_sequence(
    sequence_result: dict | None,
    sequence_detections: list[dict] | None = None,
) -> str:
    """Render the multi-event correlation section (from ``analyze_sequence``).

    ``sequence_detections`` (from ``DetectionMatcherAgent.match_for_sequence``)
    lists the Sigma correlation rules covering the findings, closing the loop
    between sequence triage and detection content.
    """
    if sequence_result is None:
        return "- Single-event analysis (no sequence context)"
    findings = sequence_result.get("findings", [])
    lines = [
        f"- **Events analyzed:** {sequence_result.get('event_count', 'N/A')}",
        f"- **Overall severity:** {sequence_result.get('severity', 'N/A')} "
        f"({sequence_result.get('severity_score', 'N/A')}/100)",
        "",
        "### Correlated Findings",
    ]
    if findings:
        lines.extend(
            f"- **{_md_cell(str(f.get('pattern', '')))}** from `{_md_code(str(f.get('source', '')))}` "
            f"[{f.get('severity', 'N/A')}] — {_md_cell(str(f.get('description', '')))} "
            f"(events {f.get('event_indices', [])})"
            for f in findings
        )
    else:
        lines.append("- No multi-event patterns detected")
    if findings:
        lines.extend(["", "### Matching Detections"])
        if sequence_detections:
            lines.extend(
                f"- **{_md_cell(str(d.get('title', '')))}** [{d.get('level', 'unknown')}] — "
                f"`{_md_code(str(d.get('file', '')))}` "
                f"({d.get('technique', '')}, covers {_md_cell(str(d.get('pattern', '')))})"
                for d in sequence_detections
            )
        else:
            lines.append("- No correlation rule covers these patterns yet")
    return "\n".join(lines)


def _render_behaviors(behavior_matches: list[dict] | None) -> str:
    """Render behavioral (post-compromise TTP) coverage for the event.

    Technique coverage is a rule reference. Sensor verification and actual
    event matches are reported by the scheduled pipeline and dashboard.
    """
    if not behavior_matches:
        return "- No behavioral rule covers this technique yet"
    lines = []
    for match in behavior_matches:
        validation = str(match.get("validation", "unknown"))
        flag = (
            "audit daemon telemetry"
            if validation == "telemetry-available"
            else "endpoint sensor required"
        )
        lines.append(
            f"- **{_md_cell(str(match.get('title', '')))}** "
            f"[{_md_cell(str(match.get('level', 'unknown')))}] — "
            f"`{_md_code(str(match.get('file', '')))}` "
            f"({_md_cell(str(match.get('technique', '')))}; {flag})"
        )
    return "\n".join(lines)


def _render_response_plan(response_plan: dict | None) -> str:
    """Render the draft containment plan — guidance for a human, never an act.

    The disclaimer, the per-action owner, and the explicit rollback are all
    load-bearing: a reader must never mistake this section for something the
    platform did. Irreversible and evidence-affecting steps are called out
    before the step list so the cost is visible before the instruction.
    """
    if not response_plan:
        return (
            "- No containment plan proposed — the attributed techniques do not warrant "
            "action on this evidence alone"
        )
    lines = [
        f"> **{_md_cell(str(response_plan.get('disclaimer', '')))}**",
        "",
        f"- **Plan:** `{_md_code(str(response_plan.get('plan_id', '')))}` "
        f"(state: {_md_cell(str(response_plan.get('execution_state', 'draft')))})",
        f"- **Targets:** {_md_cell(', '.join(map(str, response_plan.get('targets', []))))}",
    ]
    actions = response_plan.get("actions", [])
    irreversible = [a for a in actions if not a.get("reversible", True)]
    evidence = [a for a in actions if a.get("destroys_evidence", False)]
    if irreversible:
        lines.append(
            "- **Irreversible steps requiring explicit approval:** "
            + _md_cell(", ".join(str(a.get("title", "")) for a in irreversible))
        )
    if evidence:
        lines.append(
            "- **Evidence-affecting steps (capture first):** "
            + _md_cell(", ".join(str(a.get("title", "")) for a in evidence))
        )
    for action in actions:
        lines.extend(
            [
                "",
                f"### Tier {action.get('tier', '?')} — {_md_cell(str(action.get('title', '')))}",
                f"- **Target:** `{_md_code(str(action.get('target', '')))}`",
                f"- **Performed by:** {_md_cell(str(action.get('owner', '')))}",
                f"- **Why:** {_md_cell(str(action.get('rationale', '')))}",
                "- **Steps:**",
            ]
        )
        lines.extend(f"  1. {_md_cell(str(step))}" for step in action.get("steps", []))
        lines.append(f"- **Rollback:** {_md_cell(str(action.get('rollback', '')))}")
    return "\n".join(lines)


def _render_citations(citations: list[dict] | None) -> str:
    """Render verified passage-level citations with char-offset locators."""
    if not citations:
        return "- None captured"
    return "\n".join(
        f"{i}. **{_md_cell(str(c.get('source', '')))}** "
        f"(chars {c.get('char_start', '?')}-{c.get('char_end', '?')}, "
        f'relevance {c.get("score", 0.0):.2f}): "{_md_cell(str(c.get("quote", "")))}"'
        for i, c in enumerate(citations, 1)
    )


#: Provenance footer appended to every generated report.
#:
#: A report is the artifact that leaves the building — it reaches a client, an
#: auditor, or an incident file, and it is read by people who will never open
#: the repository. Apache-2.0 §4 requires attribution notices to be retained in
#: redistributed *source*; nothing carries them into a generated document. So
#: the document states its own origin, which is also what makes a rebranded
#: deployment's output visibly inconsistent with its branding rather than
#: silently unattributed.
#:
#: The version comes from :data:`agents.__version__` (resolved from
#: ``pyproject.toml``), so this cannot drift from the release.
_PROVENANCE = (
    f"*Generated by IANUA v{__version__} — "
    "https://github.com/IRsoctierDT/IANUA*  \n"
    "*Copyright 2026 Ivan Rozenblad. Licensed under Apache-2.0; see `NOTICE` for "
    "attribution and trademark terms. Not legal, audit, or compliance advice.*"
)


#: The repository working tree. ``/data/`` beneath it is the only gitignored
#: place an incident report may be written.
_REPO_ROOT = Path(__file__).resolve().parent.parent
_LAB_ROOT = _REPO_ROOT / "data"


def _refuse_tracked_destination(target: Path) -> None:
    """Refuse a report destination inside the repository but outside ``data/``.

    An incident report contains event content — the hostname, the account, the
    source address and the raw log message — and the default destination used
    to be ``reports/markdown/orchestrated_incident.md``, which is a **tracked
    file**. Both shipped entry points (``cli/run_incident.py`` and
    ``cli/batch_run_incidents.py``) call ``process_log`` without a path, so
    running either over a real log line wrote real telemetry into the working
    tree, one ``git add -A`` away from being published. AGENTS.md §5 forbids
    committing logs and client information; nothing stopped it. Found by
    review.

    The default now points under the gitignored lab root, and this refuses the
    rest: a caller may still write anywhere *outside* the repository — which is
    what tests and operators legitimately do — but not back into it, except
    under ``data/``. The check is on the resolved path, so a relative path, a
    ``..`` traversal and a symlink all land where they actually point.
    """
    resolved = target.resolve()
    if not resolved.is_relative_to(_REPO_ROOT):
        return
    if resolved.is_relative_to(_LAB_ROOT):
        return
    raise ValidationError(
        f"refusing to write an incident report to {resolved}: it is inside the "
        f"repository ({_REPO_ROOT}) but outside the gitignored {_LAB_ROOT}. A report "
        "carries event content — hostnames, accounts, addresses and the raw message — "
        "and AGENTS.md §5 forbids committing that. Write it under data/, or outside "
        "the repository entirely."
    )


class IncidentReportAgent:
    def __init__(self) -> None:
        self.soc_agent = SocAnalystAgent()
        self.mitre_mapper = MitreMapperAgent()

    def generate_report(
        self,
        log_text: str,
        output_path: str,
        *,
        soc_result: dict | None = None,
        mitre_result: dict | None = None,
        kb_references: list[dict] | None = None,
        detection_matches: list[dict] | None = None,
        behavior_matches: list[dict] | None = None,
        response_plan: dict | None = None,
        sequence_result: dict | None = None,
        sequence_detections: list[dict] | None = None,
        citations: list[dict] | None = None,
        citations_verified: bool = False,
        generator: Generator | None = None,
        pdf_path: str | None = None,
        screen_audit: AuditLogger | None = None,
        screen_report_only: bool = False,
        screen_channel: Channel = "indirect",
    ) -> Path:
        """Write a markdown incident report.

        Pass pre-computed ``soc_result`` and ``mitre_result`` to avoid
        re-running analysis when the orchestrator has already done it.
        ``kb_references`` (from the Knowledge Base Agent) adds cited framework
        context; ``detection_matches`` (from the Detection Matcher Agent) lists
        the Sigma rules that cover the event's technique; ``behavior_matches``
        lists the post-compromise behavioral rules covering it, each flagged
        with whether its telemetry is actually ingested; ``sequence_result``
        (from ``SocAnalystAgent.analyze_sequence``) surfaces multi-event
        correlated findings; ``citations`` (passage-level citations from
        ``KnowledgeBaseAgent.cite``) quote the exact grounding passages with
        char-offset locators. When any is omitted, the report notes that none
        were attached.

        Security consideration: the section heading claims "(verified)" only
        when ``citations_verified=True`` — set it solely after
        ``KnowledgeBaseAgent.verify_citations`` has passed (as the orchestrator
        does). This report agent does not re-verify; the default (``False``)
        renders a neutral heading so a direct caller cannot mislabel
        unchecked citations as verified.

        ``screen_audit`` is the audit chain that records the prompt-injection screen's
        decision on the AI narrative's input. Without one the screen still enforces,
        but leaves no evidence that it ran. ``screen_channel`` labels that decision
        ``indirect`` (the default) or ``direct``; see ``_build_narrative``.
        ``screen_report_only`` records a would-be
        withholding without withholding; use it only during a deliberate staged rollout.
        """
        if not isinstance(log_text, str):
            raise ValueError("log_text must be a string.")
        if not isinstance(output_path, str) or not output_path.strip():
            raise ValueError("output_path must be a non-empty string.")
        if soc_result is None:
            soc_result = self.soc_agent.analyze_log(log_text)
        if mitre_result is None:
            mitre_result = self.mitre_mapper.map_event(
                soc_result["event_type"],
                log_text,
            )

        target = Path(output_path)
        _refuse_tracked_destination(target)
        target.parent.mkdir(parents=True, exist_ok=True)

        indicators = soc_result.get("indicators", [])
        narrative = _build_narrative(
            soc_result,
            mitre_result,
            generator,
            screen_audit=screen_audit,
            screen_report_only=screen_report_only,
            screen_channel=screen_channel,
        )

        report = f"""# Incident Report

## Generated
{datetime.now(UTC).isoformat()}

## Summary
{_md_cell(str(soc_result["summary"]))}

## Analyst Narrative (AI-generated)
{narrative}

## Severity
{soc_result["severity"]}

## Event Type
{soc_result["event_type"]}

## MITRE ATT&CK Mapping

- **Tactic:** {mitre_result["tactic"]}
- **Technique:** {mitre_result["technique"]}
- **Technique ID:** {mitre_result["technique_id"]}
- **Confidence:** {mitre_result["confidence"]}

### MITRE Evidence
{chr(10).join(f"- {_md_cell(str(e))}" for e in mitre_result["evidence"])}

### MITRE Investigation Steps
{chr(10).join(f"- {_md_cell(str(s))}" for s in mitre_result["recommended_investigation"])}

## Evidence

| Field | Value | Significance |
|-------|-------|--------------|
{chr(10).join(f"| {_md_cell(e['field'])} | {_md_cell(e['value'])} | {_md_cell(e['significance'])} |" for e in soc_result.get("evidence", [])) or "| — | — | No structured evidence captured. |"}

## Severity Score

**{soc_result.get("severity_score", "N/A")} / 100**

## Indicators
{chr(10).join(f"- `{_md_code(str(i))}`" for i in indicators) if indicators else "- None detected"}

## Recommended Actions
{chr(10).join(f"- {_md_cell(str(a))}" for a in soc_result["recommended_actions"])}

## Sequence Correlation
{_render_sequence(sequence_result, sequence_detections)}

## Knowledge Base References
{chr(10).join(f"- **{_md_cell(r['source'])}** (relevance {r['score']:.2f}) — {_md_cell(r['snippet'])}" for r in kb_references) if kb_references else "- None captured"}

## Cited Passages{" (verified)" if citations_verified else ""}
{_render_citations(citations)}

## Detection Coverage
{chr(10).join(f"- **{_md_cell(str(d['title']))}** [{_md_cell(str(d['level']))}] — `{_md_code(str(d['file']))}` ({_md_cell(str(d['technique']))})" for d in detection_matches) if detection_matches else "- No Sigma rule covers this technique yet"}

## Behavioral Coverage (post-compromise)
{_render_behaviors(behavior_matches)}

## Response Plan (DRAFT — not executed)
{_render_response_plan(response_plan)}

## Assumptions
{chr(10).join(f"- {_md_cell(str(a))}" for a in soc_result["assumptions"])}

---
{_PROVENANCE}
"""

        target.write_text(report, encoding="utf-8")

        if pdf_path is not None:
            # Optional PDF export (requires the '.[pdf]' extra). Imported lazily so
            # the Markdown report never depends on reportlab being installed.
            from agents.tools.pdf_report import render_markdown_to_pdf

            render_markdown_to_pdf(report, pdf_path)
        return target


if __name__ == "__main__":
    agent = IncidentReportAgent()
    agent.generate_report(
        "Failed password for root from 10.0.0.5 port 22 ssh2",
        "reports/markdown/sample_incident_report.md",
    )
    print("Generated reports/markdown/sample_incident_report.md")
