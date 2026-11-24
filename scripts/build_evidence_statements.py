#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Turn enforcement decisions in an audit chain into auditor-facing evidence statements.

Reads one hash-chained audit log, verifies it, and evaluates the committed
evidence map (``compliance/evidence_map.json``) over a closed period, printing
one statement per enforcement point: the population, a count for each
outcome the rule declares (blocked, withheld, held, allowed), the detector
version where the rule reads one, the chain head the counts were taken from,
the framework references the evidence supports, and the limits of what it
shows. See
``docs/TELEMETRY_EVIDENCE.md`` for how to read a statement and what each
refusal means.

Read-only and network-free: it never appends, rotates or rewrites anything,
and the output carries counts only — no actor, action, target or reason from
any record.

Signature verification is resolved by
:func:`agents.policies.audit.verifier_from_env` (``AUDIT_ED25519_PUBLIC_KEY``
or ``AUDIT_HMAC_KEY``), exactly as ``scripts/audit_verify.py`` resolves it. An
unsigned chain is refused unless ``--allow-unsigned`` is passed, and every
statement then says the chain is unsigned.

Usage::

    AUDIT_ED25519_PUBLIC_KEY=... python scripts/build_evidence_statements.py \\
        --log data/mcp/audit.log \\
        --since 2026-10-01T00:00:00+00:00 --until 2026-11-01T00:00:00+00:00

    # one rule, JSON for an export bundle
    python scripts/build_evidence_statements.py --log data/mcp/audit.log \\
        --since ... --until ... --rule PEP-TOOL-GATE --format json

Exit codes (most severe wins):

====  ==============================================================
exit  meaning
====  ==============================================================
0     every statement is SUPPORTED
1     at least one statement is UNSUPPORTED — the chain is missing,
      failed verification, is unsigned without ``--allow-unsigned``,
      or holds records the map cannot classify; investigate
2     refused before reading anything: bad arguments, an invalid
      evidence map, or unusable verifier key material
5     nothing is UNSUPPORTED but at least one statement is
      NO_EVIDENCE: the chain verified and the period holds no
      enforced decision for that control — a gap to explain, not
      a failure of the chain
====  ==============================================================

``5`` is distinct from ``1`` deliberately: "the evidence cannot be trusted"
and "there is nothing to attest" call for opposite responses, and a gate that
conflated them would teach an operator to ignore the one that matters.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:  # script may run from anywhere
    sys.path.insert(0, str(REPO_ROOT))

from agents.policies.audit import AuditLogger, verifier_from_env  # noqa: E402
from compliance.telemetry import (  # noqa: E402
    DEFAULT_MAP_PATH,
    EvidenceMapError,
    StatementStatus,
    build_statements,
    load_evidence_map,
)
from scripts._terminal import escape_unencodable, printable  # noqa: E402

EXIT_SUPPORTED = 0
EXIT_UNSUPPORTED = 1
EXIT_REFUSED = 2
EXIT_NO_EVIDENCE = 5


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log", type=Path, required=True, help="Path to the active audit log.")
    parser.add_argument(
        "--since", required=True, help="Period start, ISO-8601 with a UTC offset (inclusive)."
    )
    parser.add_argument(
        "--until", required=True, help="Period end, ISO-8601 with a UTC offset (exclusive)."
    )
    parser.add_argument(
        "--rule",
        action="append",
        default=None,
        help=(
            "Report only this rule id (repeatable). Every rule in the map is still "
            "evaluated, so selecting one of two overlapping rules is still UNSUPPORTED. "
            "Default: report every rule."
        ),
    )
    parser.add_argument(
        "--map",
        type=Path,
        default=DEFAULT_MAP_PATH,
        help="Evidence map to evaluate (default: the committed compliance/evidence_map.json).",
    )
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument(
        "--allow-unsigned",
        action="store_true",
        help=(
            "Evaluate a chain with no head signature. Every statement then says the "
            "chain is unsigned; without this flag such a chain is UNSUPPORTED."
        ),
    )
    return parser.parse_args(argv)


def _aware(text: str, name: str) -> datetime:
    try:
        value = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"--{name} is not an ISO-8601 timestamp") from exc
    if value.tzinfo is None:
        raise ValueError(f"--{name} must carry a UTC offset (e.g. +00:00)")
    return value


def _now() -> datetime:
    return datetime.now(tz=UTC)


def main(argv: list[str] | None = None, *, clock: Callable[[], datetime] = _now) -> int:
    """CLI entry point. Returns a process exit code; ``clock`` is injectable for tests."""
    escape_unencodable()
    args = _parse_args(argv)
    try:
        since, until = _aware(args.since, "since"), _aware(args.until, "until")
        evidence_map = load_evidence_map(args.map)
        signer = verifier_from_env()
        statements = build_statements(
            AuditLogger(args.log, signer=signer),
            evidence_map,
            since=since,
            until=until,
            generated_at=clock(),
            allow_unsigned=args.allow_unsigned,
            rule_ids=args.rule,
        )
    except EvidenceMapError as exc:
        print(printable(f"error: invalid evidence map: {exc}"), file=sys.stderr)
        return EXIT_REFUSED
    except (ValueError, RuntimeError) as exc:
        # Bad timestamps, an unfinished period, an unknown rule, or unusable
        # verifier key material (bad hex, Ed25519 without the crypto extra).
        print(printable(f"error: {exc}"), file=sys.stderr)
        return EXIT_REFUSED

    if args.format == "json":
        print(json.dumps([s.to_dict() for s in statements], indent=2, sort_keys=True))
    else:
        print("\n\n".join("\n".join(map(printable, s.render().splitlines())) for s in statements))

    statuses = {s.status for s in statements}
    if StatementStatus.UNSUPPORTED in statuses:
        return EXIT_UNSUPPORTED
    if StatementStatus.NO_EVIDENCE in statuses:
        return EXIT_NO_EVIDENCE
    return EXIT_SUPPORTED


if __name__ == "__main__":  # pragma: no cover - process entrypoint
    raise SystemExit(main())
