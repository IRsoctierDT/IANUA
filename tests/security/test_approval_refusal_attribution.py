# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Security tests: every refused approval is counted by ``PEP-EXEC-APPROVAL``, and only by it.

``compliance/evidence_map.json`` keeps rules apart by the audit record's
action prefix, and ``execution_approval.authorize`` used to write the caller's
``capability`` — unvalidated on the refusal path — as that prefix. Measured on
``main`` at ``c0071ff``, through the real gate and the real statement builder:
``tool:read_kb`` was counted as a ``PEP-TOOL-GATE`` block, and ``sandbox:x`` and
``containment:x`` by no rule at all. A lone surrogate in the token, the
capability or the target went further: the audit write raised
``UnicodeEncodeError``, so the refusal was recorded nowhere.

Each test drives the **real** writer, following
``tests/security/test_telemetry_evidence.py``; they live in their own file
because #360 was editing that one when they were written. The attribution test runs
against the shipped map **and** against a map in which every prefix a caller
tried is claimed by another rule, so it holds whatever prefixes later writers
take, not only the ones the map names today.
"""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from agents.policies import AuditLogger, HmacSigner
from agents.policies import execution_approval as ea
from agents.policies.signing import Ed25519Signer, generate_ed25519_keypair
from compliance.telemetry import (
    DEFAULT_MAP_PATH,
    EvidenceMap,
    StatementStatus,
    build_statements,
    load_evidence_map,
    parse_evidence_map,
)

SINCE = datetime(2026, 10, 1, tzinfo=UTC)
UNTIL = datetime(2026, 11, 1, tzinfo=UTC)
NOW = datetime(2026, 11, 20, tzinfo=UTC)
IN_PERIOD = datetime(2026, 10, 15, 12, tzinfo=UTC)
APPROVAL_RULE = "PEP-EXEC-APPROVAL"
PLAN = "plan-0123456789abcdef"
TARGET = "198.51.100.7"
SIGNED_AT = 1_800_000_000
#: Not a credential: a string no signer produced, refused before any key is read.
GARBAGE_TOKEN = "not-a-token"

#: What a direct Python caller passed as ``capability``, and what it was counted
#: as before this fix (measured). The CLI restricts ``--capability`` to
#: :data:`ea.CAPABILITIES`, so every hostile row needs a direct caller.
CAPABILITY_CASES = {
    "listed": "isolate_host",  # PEP-EXEC-APPROVAL blocked (correct)
    "tool-gate-prefix": "tool:read_kb",  # PEP-TOOL-GATE blocked
    "sandbox-prefix": "sandbox:x",  # no rule
    "screen-prefix": "screen:prompt_injection.direct",  # no rule under #360's first-draft exclusion
    "containment-prefix": "containment:x",  # no rule
}


def _clock() -> Callable[[], str]:
    n = 0

    def clock() -> str:
        nonlocal n
        n += 1
        return (IN_PERIOD + timedelta(seconds=n)).isoformat()

    return clock


def _hardened_map() -> EvidenceMap:
    """The shipped map, with every prefix in :data:`CAPABILITY_CASES` claimed by another rule.

    Each claim is a clone of ``PEP-TOOL-GATE``, the loosest selector shipped
    (any actor, any class), and the approval rule excludes it, which is what
    #360 first proposed for ``screen:``. A writer that let its caller choose its prefix
    is misattributed under this map for every case, not only ``tool:``.
    """
    raw = json.loads(DEFAULT_MAP_PATH.read_text(encoding="utf-8"))
    rules: list[dict[str, Any]] = raw["rules"]
    approval = next(rule for rule in rules if rule["id"] == APPROVAL_RULE)
    template = next(rule for rule in rules if rule["id"] == "PEP-TOOL-GATE")
    claimed = {p for rule in rules for p in rule["match"]["action"].get("prefix", [])}
    excluded: list[str] = approval["match"]["action"]["exclude_prefix"]
    for capability in CAPABILITY_CASES.values():
        if ":" not in capability:
            continue
        prefix = capability.split(":", 1)[0] + ":"
        if prefix not in excluded:
            excluded.append(prefix)
        if prefix not in claimed:
            claim = json.loads(json.dumps(template))
            claim["id"] = f"PEP-CLAIMS-{prefix.rstrip(':').upper()}"
            claim["match"]["action"] = {"prefix": [prefix]}
            rules.append(claim)
            claimed.add(prefix)
    return parse_evidence_map(json.dumps(raw).encode())


_MAPS: dict[str, Callable[[], EvidenceMap]] = {
    "shipped-map": load_evidence_map,
    "every-prefix-claimed": _hardened_map,
}


def _signed_for_another_capability() -> tuple[str, dict[str, ea.Ed25519Verifier]]:
    """A genuine approval, for ``block_indicator`` — so every case here refuses it."""
    private, public = generate_ed25519_keypair()
    token = ea.issue_approval(
        Ed25519Signer(private),
        approver="owner",
        capability="block_indicator",
        target=TARGET,
        plan_id=PLAN,
        ttl_seconds=300,
        now=SIGNED_AT,
    )
    return token, {"owner": ea.Ed25519Verifier(public)}


_TOKENS: dict[str, Callable[[], tuple[str, dict[str, ea.Ed25519Verifier]]]] = {
    "garbage-token": lambda: (GARBAGE_TOKEN, {}),
    "signed-for-another-capability": _signed_for_another_capability,
}


def _refuse(tmp_path: Path, audit: AuditLogger, *, token: str = GARBAGE_TOKEN, **kw: Any) -> None:
    args: dict[str, Any] = {
        "capability": "isolate_host",
        "target": TARGET,
        "plan_id": PLAN,
        "approvers": {},
        "ledger": ea.ApprovalLedger(tmp_path / "approvals.ledger"),
        "audit": audit,
        "now": SIGNED_AT + 10,
    }
    args.update(kw)
    with pytest.raises(ea.ApprovalError):
        ea.authorize(token, **args)


def _records(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


# ------------------------------------------------------------- attribution


@pytest.mark.security
@pytest.mark.parametrize("make_map", _MAPS.values(), ids=list(_MAPS))
@pytest.mark.parametrize("make_token", _TOKENS.values(), ids=list(_TOKENS))
@pytest.mark.parametrize("capability", CAPABILITY_CASES.values(), ids=list(CAPABILITY_CASES))
def test_every_refusal_is_counted_by_the_approval_rule_and_by_no_other(
    tmp_path: Path,
    capability: str,
    make_token: Callable[[], tuple[str, dict[str, ea.Ed25519Verifier]]],
    make_map: Callable[[], EvidenceMap],
) -> None:
    key = os.urandom(32)
    chain = tmp_path / "audit.log"
    token, approvers = make_token()
    _refuse(
        tmp_path,
        AuditLogger(chain, clock=_clock(), signer=HmacSigner(key)),
        token=token,
        capability=capability,
        approvers=approvers,
    )
    statements = build_statements(
        AuditLogger(chain, signer=HmacSigner(key)),
        make_map(),
        since=SINCE,
        until=UNTIL,
        generated_at=NOW,
    )
    by_id = {s.rule_id: s for s in statements}
    approval = by_id.pop(APPROVAL_RULE)
    assert approval.status is StatementStatus.SUPPORTED, approval.reason
    assert approval.counts is not None
    assert (approval.counts.blocked, approval.counts.allowed) == (1, 0)
    assert by_id, "the map holds no other rule, so 'no other rule' is vacuous"
    for rule_id, other in by_id.items():
        assert other.status is StatementStatus.NO_EVIDENCE, (rule_id, other.reason)


@pytest.mark.security
def test_the_hardened_map_misattributes_a_writer_that_lets_its_caller_choose() -> None:
    """The second map is not vacuous: a caller-chosen prefix lands in another rule.

    Shown on the map's own selectors, without the writer, so it holds whether
    or not the fix is present: under ``every-prefix-claimed`` each hostile
    case's text, written as the action, is matched by a rule other than
    ``PEP-EXEC-APPROVAL`` — which is exactly what the writer used to do.
    """
    hardened = _hardened_map()
    for name, capability in CAPABILITY_CASES.items():
        if ":" not in capability:
            continue
        action = f"{capability} {TARGET}"
        matching = [
            rule.id
            for rule in hardened.rules
            if rule.actor.matches("approval")
            and rule.action.matches(action)
            and rule.action_class.matches("containment")
        ]
        assert matching and APPROVAL_RULE not in matching, (name, matching)


# --------------------------------------------------- the writer's vocabulary


class _ClaimsToBeListed(str):
    """A ``str`` whose hash and equality say it is ``isolate_host``, whatever its text."""

    __slots__ = ()

    def __hash__(self) -> int:
        return hash("isolate_host")

    def __eq__(self, other: object) -> bool:
        return True

    def __ne__(self, other: object) -> bool:
        return False


class _Hostile:
    """A value whose every rendering raises, so the refusal path must not render it."""

    def __str__(self) -> str:
        raise RuntimeError("rendered a caller-supplied object")

    __repr__ = __str__

    def __format__(self, spec: str) -> str:
        raise RuntimeError("formatted a caller-supplied object")


_UNLISTED: dict[str, object] = {
    **{k: v for k, v in CAPABILITY_CASES.items() if k != "listed"},
    "empty": "",
    "trailing-word": "isolate_host tool:x",
    "wrong-case": "ISOLATE_HOST",
    "embedded-nul": "isolate_host\x00",
    "str-subclass-claiming-membership": _ClaimsToBeListed("tool:read_kb"),
    "none": None,
    "list": ["isolate_host"],
    "int": 42,
    "hostile-object": _Hostile(),
}


@pytest.mark.security
def test_the_sentinel_is_owned_by_this_writer_alone() -> None:
    assert ea.INVALID_CAPABILITY not in ea.CAPABILITIES
    assert ":" not in ea.INVALID_CAPABILITY and " " not in ea.INVALID_CAPABILITY
    assert all(":" not in c and " " not in c for c in ea.CAPABILITIES)


@pytest.mark.security
def test_a_listed_capability_is_recorded_as_itself(tmp_path: Path) -> None:
    chain = tmp_path / "audit.log"
    _refuse(tmp_path, AuditLogger(chain), capability="isolate_host")
    (record,) = _records(chain)
    assert record["action"] == f"isolate_host {TARGET}"
    assert record["reason"] == "approval token is not valid JSON"
    assert (record["actor"], record["action_class"], record["decision"]) == (
        "approval",
        "containment",
        "deny",
    )


@pytest.mark.security
@pytest.mark.parametrize("capability", _UNLISTED.values(), ids=list(_UNLISTED))
def test_an_unlisted_capability_never_reaches_the_action(
    tmp_path: Path, capability: object
) -> None:
    """Whatever the caller passes, the action's first word is the sentinel.

    The requested value is kept in ``reason`` for the operator investigating
    probing, rendered without running any method the caller wrote.
    """
    chain = tmp_path / "audit.log"
    audit = AuditLogger(chain)
    _refuse(tmp_path, audit, capability=capability)
    (record,) = _records(chain)
    assert record["action"] == f"{ea.INVALID_CAPABILITY} {TARGET}"
    assert record["reason"].startswith("approval token is not valid JSON; requested capability ")
    if type(capability) is str:
        assert ascii(capability) in record["reason"]
    else:
        assert f"<{type(capability).__name__}>" in record["reason"]
    assert audit.verify()


@pytest.mark.security
def test_the_requested_capability_survives_a_long_refusal_message(tmp_path: Path) -> None:
    """Each part is bounded on its own, so a long reason cannot truncate the request away.

    The token's own ``version`` is echoed into the refusal (``!r``), so a
    caller can make that message as long as the token ceiling allows.
    """
    fields = {
        "version": "v" * 3000,
        "approver": "owner",
        "capability": "block_indicator",
        "target": TARGET,
        "plan_id": PLAN,
        "issued_at": SIGNED_AT,
        "expires_at": SIGNED_AT + 60,
        "nonce": "0" * 32,
    }
    token = json.dumps({"approval": fields, "algo": "ed25519", "signature": "0" * 128})
    assert len(token) < ea.MAX_TOKEN_BYTES
    chain = tmp_path / "audit.log"
    _refuse(tmp_path, AuditLogger(chain), token=token, capability="tool:read_kb")
    (record,) = _records(chain)
    assert record["reason"].startswith("unsupported approval version 'vvv")
    assert record["reason"].endswith("; requested capability 'tool:read_kb'")
    assert record["action"] == f"{ea.INVALID_CAPABILITY} {TARGET}"


@pytest.mark.security
def test_a_long_requested_capability_is_bounded(tmp_path: Path) -> None:
    chain = tmp_path / "audit.log"
    _refuse(tmp_path, AuditLogger(chain), capability="tool:" + "x" * 10_000)
    (record,) = _records(chain)
    assert record["reason"].endswith("...")
    assert len(record["reason"]) < 400
    assert record["action"] == f"{ea.INVALID_CAPABILITY} {TARGET}"


# --------------------------------------------- a refusal is always recorded


#: Deliberately mistyped for ``authorize``, so typed ``Any``.
_UNENCODABLE: dict[str, dict[str, Any]] = {
    "surrogate-in-token": {"token": "\udcff"},
    "surrogate-in-capability": {"capability": "\udcff"},
    "surrogate-in-target": {"target": "\udcff"},
    "surrogate-everywhere": {"token": "\ud800", "capability": "tool:\udcfe", "target": "\udcfd"},
    "hostile-target": {"target": _Hostile()},
    "bytes-target": {"target": b"198.51.100.7"},
}


@pytest.mark.security
@pytest.mark.parametrize("inputs", _UNENCODABLE.values(), ids=list(_UNENCODABLE))
def test_a_refusal_is_recorded_whatever_the_caller_passes(
    tmp_path: Path, inputs: dict[str, Any]
) -> None:
    """A lone surrogate is what ``argv`` decoding makes of an invalid byte on Linux.

    Before this fix each of the surrogate rows raised ``UnicodeEncodeError``
    from the audit write (or, for the token, from sizing it), so the refusal
    was recorded nowhere and the caller saw an exception it does not catch.
    """
    key = os.urandom(32)
    chain = tmp_path / "audit.log"
    audit = AuditLogger(chain, clock=_clock(), signer=HmacSigner(key))
    _refuse(tmp_path, audit, **inputs)
    (record,) = _records(chain)
    assert (record["actor"], record["decision"]) == ("approval", "deny")
    assert record["action"].split(" ", 1)[0] in ea.CAPABILITIES | {ea.INVALID_CAPABILITY}
    assert audit.verify()
    statements = build_statements(
        AuditLogger(chain, signer=HmacSigner(key)),
        load_evidence_map(),
        since=SINCE,
        until=UNTIL,
        generated_at=NOW,
    )
    approval = {s.rule_id: s for s in statements}[APPROVAL_RULE]
    assert approval.counts is not None and approval.counts.blocked == 1


@pytest.mark.security
def test_an_unencodable_token_is_refused_as_an_approval_error(tmp_path: Path) -> None:
    with pytest.raises(ea.ApprovalError, match="not valid UTF-8"):
        ea.authorize(
            "\udcff",
            capability="isolate_host",
            target=TARGET,
            plan_id=PLAN,
            approvers={},
            ledger=ea.ApprovalLedger(tmp_path / "approvals.ledger"),
        )
