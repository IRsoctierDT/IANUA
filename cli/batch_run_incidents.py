# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Run the SOC incident workflow over each non-empty line of a log file.

Usage: ``python cli/batch_run_incidents.py --file <path>``.

Security consideration: the file is untrusted. It is validated whole by
:mod:`cli._input` (bounded in bytes, entries and entry size; regular; UTF-8)
before any agent is built, so a refused batch processes nothing. Every log
line and every value echoed from a result is escaped for the terminal.
"""

from __future__ import annotations

import argparse
from collections.abc import Sequence

from agents.orchestrator_agent import OrchestratorAgent
from cli._input import (
    MAX_BATCH_BYTES,
    InputRefused,
    add_context_arguments,
    batch_lines,
    model_context,
    read_log_file,
    shown,
)


def main(argv: Sequence[str] | None = None) -> None:
    """Parse ``argv`` (default: the process arguments) and process each entry in order.

    Exits non-zero through :class:`SystemExit`, having built no agent and
    written nothing, if the file or the caller is refused.
    """
    parser = argparse.ArgumentParser(
        description="Run SOC AI incident workflow against each line in a log file."
    )
    parser.add_argument("--file", required=True, help="Path to log file.")
    add_context_arguments(parser)
    args = parser.parse_args(argv)

    try:
        lines = batch_lines(read_log_file(args.file, max_bytes=MAX_BATCH_BYTES))
    except InputRefused as exc:
        raise SystemExit(f"error: {exc}") from exc

    agent = OrchestratorAgent(model_context=model_context(args))

    print(f"Processing {len(lines)} log entries...\n")

    for index, line in enumerate(lines, start=1):
        result = agent.process_log(line)

        print(f"=== Event {index} ===")
        print("Log:", shown(line))
        print("Event Type:", shown(result["soc"]["event_type"]))
        print("Severity:", shown(result["soc"]["severity"]))
        print(
            "MITRE:",
            shown(result["mitre"]["technique_id"]),
            shown(result["mitre"]["technique"]),
        )

        if result["threat_intel"]:
            for item in result["threat_intel"]:
                print(
                    "Indicator:",
                    shown(item["indicator"]),
                    shown(item["indicator_type"]),
                    shown(item["risk_level"]),
                )

        print()

    print("Batch processing complete.")


if __name__ == "__main__":
    main()
