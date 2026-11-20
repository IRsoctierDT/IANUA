# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Security tests: trust-broker gate on the MCP tool surface (mcp/broker.py).

The broker layer must fail closed on every path — missing token, unbound
tool, deny, escalate — and must compose with (never replace) the existing
action-class policy gate. A fake broker keeps this suite dependency-free.
"""

from __future__ import annotations

import io
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest

from agents.policies import AuditLogger, PolicyEngine
from agents.tools.guarded import ToolBlockedError
from agents.tools.validation import ValidationError
from mcp.broker import BrokerBinding, BrokerBlockedError, authorize_or_raise
from mcp.server import Tool, ToolRegistry, read_text_file_tool
from mcp.transport import serve


@dataclass(frozen=True)
class _Decision:
    effect: str
    reason: str = "test"


@dataclass
class FakeBroker:
    """Records authorize calls and returns a scripted effect."""

    effect: str = "allow"
    calls: list[tuple[str, str, str]] = field(default_factory=list)

    def authorize(
        self,
        token: str,
        action: str,
        resource: str,
        context: Mapping[str, str] | None = None,
    ) -> _Decision:
        self.calls.append((token, action, resource))
        return _Decision(effect=self.effect)


def _validate_path(args: dict[str, Any]) -> dict[str, Any]:
    """The echo tool's validate step: a string ``path``, and nothing else forwarded.

    Required since a bound tool without one cannot be registered (see
    ``test_bound_tool_without_validate_is_refused``).
    """
    path = args.get("path", "")
    if not isinstance(path, str):
        raise ValidationError("'path' must be a string")
    return {"path": path}


def _registry(tmp_path: Path, broker: FakeBroker | None) -> ToolRegistry:
    registry = ToolRegistry(root=tmp_path, broker=broker)
    registry.register(
        Tool(
            name="echo",
            description="Return arguments unchanged (read-only test tool).",
            handler=lambda args: {"echo": args},
            broker_binding=BrokerBinding(
                scope="tool:log.read", resource=lambda args: str(args.get("path", ""))
            ),
            validate=_validate_path,
        )
    )
    registry.register(
        Tool(
            name="unbound",
            description="Tool with no broker binding.",
            handler=lambda args: {"ran": True},
        )
    )
    return registry


def test_missing_token_fails_closed(tmp_path: Path) -> None:
    """Broker configured + no caller token -> blocked before the handler runs."""
    registry = _registry(tmp_path, FakeBroker())
    with pytest.raises(BrokerBlockedError, match="identity token required"):
        registry.dispatch("echo", {"path": "logs/lab/a.jsonl"})


def test_unbound_tool_fails_closed(tmp_path: Path) -> None:
    """Broker configured + tool without a binding -> blocked (closed world)."""
    registry = _registry(tmp_path, FakeBroker())
    with pytest.raises(BrokerBlockedError, match="no broker binding"):
        registry.dispatch("unbound", {}, token="ATB-ID-000001.sig")


@pytest.mark.parametrize("effect", ["deny", "escalate", "garbage"])
def test_non_allow_decisions_block(tmp_path: Path, effect: str) -> None:
    """Any decision other than allow — including unknown shapes — blocks."""
    registry = _registry(tmp_path, FakeBroker(effect=effect))
    with pytest.raises(BrokerBlockedError, match=effect):
        registry.dispatch("echo", {"path": "logs/lab/a.jsonl"}, token="ATB-ID-000001.sig")


def test_allow_runs_and_scopes_are_forwarded(tmp_path: Path) -> None:
    """An allow decision dispatches, and the broker saw scope + resource."""
    broker = FakeBroker(effect="allow")
    registry = _registry(tmp_path, broker)
    result = registry.dispatch("echo", {"path": "logs/lab/a.jsonl"}, token="ATB-ID-000001.sig")
    assert result == {"echo": {"path": "logs/lab/a.jsonl"}}
    assert broker.calls == [("ATB-ID-000001.sig", "tool:log.read", "logs/lab/a.jsonl")]


def test_broker_absent_preserves_existing_behavior(tmp_path: Path) -> None:
    """No broker configured -> dispatch behaves exactly as before (no regression)."""
    registry = _registry(tmp_path, None)
    assert registry.dispatch("echo", {"path": "x"}) == {"echo": {"path": "x"}}


def test_enum_style_effect_allows(tmp_path: Path) -> None:
    """Decision.effect may be an enum with .value == 'allow' (ATB shape)."""

    class _Effect:
        value = "allow"

    @dataclass(frozen=True)
    class _EnumDecision:
        effect: Any = field(default_factory=_Effect)
        reason: str = "least_privilege_grant"

    class EnumBroker:
        def authorize(
            self,
            token: str,
            action: str,
            resource: str,
            context: Mapping[str, str] | None = None,
        ) -> _EnumDecision:
            return _EnumDecision()

    binding = BrokerBinding(scope="tool:log.read", resource=lambda args: "logs/lab/a.jsonl")
    authorize_or_raise(EnumBroker(), "ATB-ID-000001.sig", binding, "echo", {})


# --- the broker authorizes the validated request, never the raw one ----------------------


@dataclass
class PrefixBroker:
    """Grants one subtree by matching the resource string it is handed, as a glob would.

    The shape the case study describes for the reference broker ("pattern
    match"): it is only as sound as the string it is given.
    """

    grant: str = "public/"
    calls: list[str] = field(default_factory=list)

    def authorize(
        self,
        token: str,
        action: str,
        resource: str,
        context: Mapping[str, str] | None = None,
    ) -> _Decision:
        self.calls.append(resource)
        return _Decision(effect="allow" if resource.startswith(self.grant) else "deny")


def _brokered_reader(tmp_path: Path, broker: PrefixBroker) -> ToolRegistry:
    """A registry serving the shipped ``read_text_file`` tool behind ``broker``."""
    (tmp_path / "public").mkdir()
    (tmp_path / "private").mkdir()
    (tmp_path / "public" / "ok.txt").write_text("public", encoding="utf-8")
    (tmp_path / "private" / "secret.txt").write_text("PRIVATE", encoding="utf-8")
    registry = ToolRegistry(root=tmp_path.resolve(), broker=broker)
    tool = read_text_file_tool(registry.root)
    registry.register(
        Tool(
            name=tool.name,
            description=tool.description,
            handler=tool.handler,
            broker_binding=BrokerBinding(scope="fs:read", resource=lambda a: a["path"]),
            validate=tool.validate,
        )
    )
    return registry


def test_bound_tool_without_validate_is_refused(tmp_path: Path) -> None:
    """A binding over unvalidated arguments cannot be registered at all.

    This is the shape that let ``public/../private/secret.txt`` through a
    ``public/`` grant: the binding read the caller's raw string.
    """
    registry = ToolRegistry(root=tmp_path, broker=FakeBroker())
    with pytest.raises(ValueError, match="no validate step"):
        registry.register(
            Tool(
                name="raw",
                description="bound, never validated",
                handler=lambda args: {"ran": True},
                broker_binding=BrokerBinding(scope="fs:read", resource=lambda a: str(a)),
            )
        )


def test_dot_dot_does_not_pass_a_prefix_grant(tmp_path: Path) -> None:
    """``public/../private/...`` reaches the broker as ``private/...`` and is denied."""
    broker = PrefixBroker()
    registry = _brokered_reader(tmp_path, broker)
    with pytest.raises(BrokerBlockedError, match="deny"):
        registry.dispatch("read_text_file", {"path": "public/../private/secret.txt"}, token="t")
    assert broker.calls == ["private/secret.txt"]


def test_symlink_is_authorized_as_its_target(tmp_path: Path) -> None:
    """A link under the granted subtree is judged by where it leads."""
    broker = PrefixBroker()
    registry = _brokered_reader(tmp_path, broker)
    (tmp_path / "public" / "link.txt").symlink_to(tmp_path / "private" / "secret.txt")
    with pytest.raises(BrokerBlockedError, match="deny"):
        registry.dispatch("read_text_file", {"path": "public/link.txt"}, token="t")
    assert broker.calls == ["private/secret.txt"]


def test_granted_path_is_read_in_canonical_form(tmp_path: Path) -> None:
    """A legitimate call still works, and the broker saw the canonical spelling."""
    broker = PrefixBroker()
    registry = _brokered_reader(tmp_path, broker)
    result = registry.dispatch("read_text_file", {"path": "public/./ok.txt"}, token="t")
    assert result == {"path": "public/ok.txt", "content": "public"}
    assert broker.calls == ["public/ok.txt"]


def test_escape_is_refused_before_the_broker_is_asked(tmp_path: Path) -> None:
    """A path outside the root fails validation; the broker never sees it."""
    broker = PrefixBroker()
    registry = _brokered_reader(tmp_path, broker)
    with pytest.raises(ValidationError, match="escapes allowed root"):
        registry.dispatch("read_text_file", {"path": "public/../../outside"}, token="t")
    assert broker.calls == []


# --- the policy gate runs first, so every attempt is on the record ----------------------


def test_policy_gate_runs_before_validation(tmp_path: Path) -> None:
    """A tool the policy blocks never has its arguments read."""
    seen: list[dict[str, Any]] = []

    def validate(args: dict[str, Any]) -> dict[str, Any]:
        seen.append(args)
        return args

    registry = ToolRegistry(root=tmp_path)
    registry.register(
        Tool("wipe", "danger", lambda a: {"ran": True}, "destructive", validate=validate)
    )
    with pytest.raises(ToolBlockedError):
        registry.dispatch("wipe", {"path": "x"})
    assert seen == []


def test_attempt_with_invalid_arguments_is_still_audited(tmp_path: Path) -> None:
    """The policy record lands before validation can refuse the call."""
    audit = AuditLogger(tmp_path / "audit.log")
    registry = _registry(tmp_path, FakeBroker())
    registry.audit = audit
    with pytest.raises(ValidationError, match="must be a string"):
        registry.dispatch("echo", {"path": 7}, token="t")
    assert [e["action"] for e in _events(audit)] == ["tool:echo"]


# --- every broker outcome is audited, and the credential never is -----------------------

#: A canary, not a credential: a made-up caller token whose appearance in any
#: audit record, error message or transport response is the failure. Low
#: entropy on purpose, so neither secret scanner reads it as a key (the
#: precedent in .gitleaksignore for test_compliance_controls.py).
_CANARY_TOKEN = "canary-canary-canary-canary"


def _events(audit: AuditLogger) -> list[dict[str, Any]]:
    return [json.loads(line) for line in audit.path.read_text(encoding="utf-8").splitlines()]


def _broker_events(audit: AuditLogger) -> list[dict[str, Any]]:
    return [e for e in _events(audit) if e["action"].startswith("broker:")]


def test_every_broker_outcome_is_audited(tmp_path: Path) -> None:
    """Allow, deny, a missing token and an unbound tool each leave one record.

    Before this, only the policy gate wrote to the chain: a broker refusal left
    no record on it, and the two that never reach the broker were recorded
    nowhere.
    """
    audit = AuditLogger(tmp_path / "audit.log")
    broker = FakeBroker(effect="allow")
    registry = _registry(tmp_path, broker)
    registry.audit = audit

    registry.dispatch("echo", {"path": "logs/lab/a.jsonl"}, token=_CANARY_TOKEN)
    broker.effect = "deny"
    with pytest.raises(BrokerBlockedError):
        registry.dispatch("echo", {"path": "logs/lab/b.jsonl"}, token=_CANARY_TOKEN)
    with pytest.raises(BrokerBlockedError, match="identity token required"):
        registry.dispatch("echo", {"path": "logs/lab/a.jsonl"})
    with pytest.raises(BrokerBlockedError, match="no broker binding"):
        registry.dispatch("unbound", {}, token=_CANARY_TOKEN)

    records = _broker_events(audit)
    assert [(r["action"], r["decision"]) for r in records] == [
        ("broker:echo", "allow"),
        ("broker:echo", "deny"),
        ("broker:echo", "deny"),
        ("broker:unbound", "deny"),
    ]
    assert "resource=logs/lab/a.jsonl" in records[0]["reason"]
    assert "effect=deny" in records[1]["reason"]
    assert records[2]["reason"] == "caller identity token required"
    assert records[3]["reason"] == "no broker binding registered"
    assert audit.verify() is True
    assert _CANARY_TOKEN not in audit.path.read_text(encoding="utf-8")


def test_broker_that_raises_fails_closed_and_is_audited(tmp_path: Path) -> None:
    """A broker error is a refusal, recorded by type only — never its message or the token."""

    class Exploding:
        def authorize(
            self,
            token: str,
            action: str,
            resource: str,
            context: Mapping[str, str] | None = None,
        ) -> Any:
            raise RuntimeError(f"backend down while checking {token}")

    audit = AuditLogger(tmp_path / "audit.log")
    registry = _registry(tmp_path, None)
    registry.broker = Exploding()
    registry.audit = audit
    with pytest.raises(BrokerBlockedError, match="authorization error") as info:
        registry.dispatch("echo", {"path": "a"}, token=_CANARY_TOKEN)
    assert _CANARY_TOKEN not in str(info.value)
    (record,) = _broker_events(audit)
    assert record["decision"] == "deny"
    assert record["reason"].endswith("authorization error: RuntimeError")
    assert _CANARY_TOKEN not in audit.path.read_text(encoding="utf-8")


def test_non_string_resource_fails_closed() -> None:
    """A binding that derives something other than a string blocks the call."""
    binding = BrokerBinding(scope="fs:read", resource=lambda args: args["n"])
    with pytest.raises(BrokerBlockedError, match="authorization error"):
        authorize_or_raise(FakeBroker(), "t", binding, "echo", {"n": 7})


def test_hostile_resource_is_bounded_and_escaped(tmp_path: Path) -> None:
    """A caller-chosen resource cannot break the chain or flood a record."""
    audit = AuditLogger(tmp_path / "audit.log")
    registry = _registry(tmp_path, FakeBroker(effect="allow"))
    registry.audit = audit
    registry.dispatch("echo", {"path": "a|b" + "x" * 5000}, token="t")
    (record,) = _broker_events(audit)
    assert "|" not in record["reason"]
    assert "...[truncated]" in record["reason"]
    assert len(record["reason"]) < 1000
    assert audit.verify() is True


def test_shipped_policy_still_gates_a_brokered_call(tmp_path: Path) -> None:
    """An allow from the broker does not lift the action-class gate."""
    broker = FakeBroker(effect="allow")
    registry = ToolRegistry(root=tmp_path, policy=PolicyEngine(), broker=broker)
    registry.register(
        Tool(
            "sync",
            "deploy thing",
            lambda a: {"ran": True},
            "deployment",
            broker_binding=BrokerBinding(scope="deploy", resource=lambda a: "lab"),
            validate=lambda a: {},
        )
    )
    with pytest.raises(ToolBlockedError):
        registry.dispatch("sync", {}, token="t")
    assert broker.calls == []


# --- the broker is reachable over stdio, with a process-scoped identity -----------------


def _stdio_call(params: dict[str, Any]) -> str:
    return json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params})


def test_transport_forwards_the_process_token(tmp_path: Path) -> None:
    """A brokered registry served over stdio is usable, and the token is never echoed."""
    broker = FakeBroker(effect="allow")
    out = io.StringIO()
    line = _stdio_call({"name": "echo", "arguments": {"path": "logs/lab/a.jsonl"}})
    serve(_registry(tmp_path, broker), iter([line]), out, token=_CANARY_TOKEN)
    response = json.loads(out.getvalue())
    assert response["result"]["isError"] is False
    assert broker.calls == [(_CANARY_TOKEN, "tool:log.read", "logs/lab/a.jsonl")]
    assert _CANARY_TOKEN not in out.getvalue()


@pytest.mark.parametrize(
    "smuggled",
    [
        {"token": _CANARY_TOKEN},
        {"_meta": {"token": _CANARY_TOKEN}},
        {"arguments": {"path": "a", "token": _CANARY_TOKEN}},
    ],
)
def test_a_message_cannot_supply_an_identity(tmp_path: Path, smuggled: dict[str, Any]) -> None:
    """Without a process token, no field of the request authenticates the call."""
    broker = FakeBroker(effect="allow")
    out = io.StringIO()
    params: dict[str, Any] = {"name": "echo", "arguments": {"path": "a"}, **smuggled}
    serve(_registry(tmp_path, broker), iter([_stdio_call(params)]), out)
    response = json.loads(out.getvalue())
    assert response["result"]["isError"] is True
    assert "identity token required" in response["result"]["content"][0]["text"]
    assert broker.calls == []
