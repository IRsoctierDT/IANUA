# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Run the SOC incident workflow over one log, given as a string or a file.

Usage: ``python cli/run_incident.py --log "<text>"`` or ``--file <path>``.
Exactly one of the two is required. The report is written by the orchestrator
to its default path under the working directory's ``data/reports/``.

Security consideration: the log is untrusted. It is validated by
:mod:`cli._input` (bounded; a file must be regular and UTF-8) before any agent
is built, and every value echoed from the result is escaped for the terminal.
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from agents.orchestrator_agent import OrchestratorAgent
from cli._input import (
    MAX_LOG_BYTES,
    InputRefused,
    add_context_arguments,
    check_log_text,
    model_context,
    read_log_file,
    shown,
)


def _log_text(args: argparse.Namespace) -> str:
    """The one log this run analyses, validated.

    Raises :class:`InputRefused` unless exactly one of ``--log`` and ``--file``
    was given and it passes :mod:`cli._input`'s rules.
    """
    if args.log and args.file:
        raise InputRefused("give --log or --file, not both")
    if args.file:
        return check_log_text(read_log_file(args.file, max_bytes=MAX_LOG_BYTES))
    return check_log_text(args.log)


def main(argv: Sequence[str] | None = None) -> None:
    """Parse ``argv`` (default: the process arguments), run the workflow, print a summary.

    Exits non-zero through :class:`SystemExit`, having built no agent and
    written nothing, if the input or the caller is refused.
    """
    parser = argparse.ArgumentParser(
        description="Run SOC AI incident workflow from a log string or file."
    )
    parser.add_argument("--log", help="Raw log text to analyze.")
    parser.add_argument("--file", help="Path to a log file to analyze.")
    add_context_arguments(parser)
    args = parser.parse_args(argv)

    if not args.log and not args.file:
        raise SystemExit("Provide either --log or --file")
    try:
        log_text = _log_text(args)
    except InputRefused as exc:
        raise SystemExit(f"error: {exc}") from exc

    agent = OrchestratorAgent(model_context=model_context(args))
    result = agent.process_log(log_text)

    print("\nSOC AI Workflow Complete\n")
    print("Event Type:", shown(result["soc"]["event_type"]))
    print("Severity:", shown(result["soc"]["severity"]))
    print(
        "MITRE Technique:",
        shown(result["mitre"]["technique_id"]),
        shown(result["mitre"]["technique"]),
    )

    if result["threat_intel"]:
        print("Threat Intel:")
        for item in result["threat_intel"]:
            print(
                "-",
                shown(item["indicator"]),
                shown(item["indicator_type"]),
                shown(item["risk_level"]),
            )

    print("\nReport generated:")
    print("data/reports/orchestrated_incident.md")


if __name__ == "__main__":
    main()
