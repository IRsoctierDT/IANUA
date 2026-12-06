# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

import argparse
from pathlib import Path

from agents.orchestrator_agent import OrchestratorAgent
from agents.policies.bundle import DEFAULT_BUNDLE_PATH
from agents.policies.principal import Principal, PrincipalError
from agents.tools.llm import ModelContext, ModelGateError

#: Gitignored lab data (AGENTS.md section 4). Records the model gate's and the
#: prompt-injection screen's decisions for the report's AI narrative.
DEFAULT_AUDIT = Path("data") / "agents" / "audit.log"


def model_context(args):
    """The policy, audit chain and principal the narrative's model call runs under.

    ``--caller`` is explicit or absent; identity is never read from the environment.
    """
    try:
        return ModelContext.open(
            principal=Principal("cli", args.caller),
            audit_path=args.audit,
            policy_path=args.policy,
        )
    except (PrincipalError, ModelGateError) as exc:
        raise SystemExit(f"error: {exc}") from exc


def main():
    parser = argparse.ArgumentParser(
        description="Run SOC AI incident workflow from a log string or file."
    )

    parser.add_argument("--log", help="Raw log text to analyze.")

    parser.add_argument("--file", help="Path to a log file to analyze.")

    parser.add_argument(
        "--caller", default=None, help="Who this run is for, recorded in the audit chain."
    )
    parser.add_argument(
        "--audit", type=Path, default=DEFAULT_AUDIT, help="Audit chain for model-call decisions."
    )
    parser.add_argument(
        "--policy", type=Path, default=DEFAULT_BUNDLE_PATH, help="Policy bundle to enforce."
    )

    args = parser.parse_args()

    if not args.log and not args.file:
        raise SystemExit("Provide either --log or --file")

    log_text = Path(args.file).read_text(encoding="utf-8") if args.file else args.log

    agent = OrchestratorAgent(model_context=model_context(args))
    result = agent.process_log(log_text)

    print("\nSOC AI Workflow Complete\n")
    print("Event Type:", result["soc"]["event_type"])
    print("Severity:", result["soc"]["severity"])
    print("MITRE Technique:", result["mitre"]["technique_id"], result["mitre"]["technique"])

    if result["threat_intel"]:
        print("Threat Intel:")
        for item in result["threat_intel"]:
            print("-", item["indicator"], item["indicator_type"], item["risk_level"])

    print("\nReport generated:")
    print("data/reports/orchestrated_incident.md")


if __name__ == "__main__":
    main()
