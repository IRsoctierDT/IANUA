# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Trust-broker seam for the MCP tool surface (DESIGN.md trust boundary #2).

Adds caller identity to the tool-dispatch trust model. The existing policy
engine gates *what kind* of action may run autonomously (action class); a
trust broker gates *who* may perform *which specific action on which
resource*. Both layers run on every brokered dispatch — defense in depth,
neither replaces the other.

The broker is consumed through a structural :class:`Protocol` so this module
adds no dependency: any object with a conforming ``authorize`` method works
(the IANUA Agent Trust Broker's ``PolicyEngine`` satisfies it directly).

Security considerations:

* **Fail closed.** When a registry carries a broker, a missing caller token, an
  unbound tool, a resource that cannot be derived, a broker that raises, or any
  non-allow decision blocks the call before the handler runs.
* **Authorize the canonical request.** ``ToolRegistry.dispatch`` passes this
  gate the output of the tool's ``validate`` step, never the caller's raw
  arguments, and ``ToolRegistry.register`` refuses a bound tool that has no
  such step. A broker matching ``public/*`` against the raw string
  ``public/../private/secret.txt`` would otherwise allow a read of
  ``private/secret.txt``: measured on the version before this rule, and pinned
  in ``tests/security/test_broker_gate.py``.
* **Every outcome is audited, the credential never is.** With an ``audit``
  logger, each decision — including the refusals that never reach the broker
  (no token, no binding) — is one record on the registry's hash-chained trail.
  The token is never written to a record or an error message; the scope, the
  canonical resource and the broker's reason are, delimiter-escaped and
  length-bounded.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any, NoReturn, Protocol, runtime_checkable

from agents.policies import ActionClass, AuditLogger, Principal, coerce, escape_delimiter
from agents.tools.validation import ValidationError

#: Longest caller-derived or broker-supplied text copied into one audit field.
#: A resource can be a 4096-character path (``resolve_within``'s ceiling), and
#: an audit record is evidence of a decision, not a transcript of the request.
_MAX_AUDIT_TEXT = 256


class BrokerBlockedError(ValidationError):
    """Raised when the trust broker does not allow a dispatch (fail closed)."""


@runtime_checkable
class TrustBroker(Protocol):
    """Structural interface for an identity-aware authorization broker.

    ``authorize`` returns a decision object whose ``effect`` is either the
    string ``"allow"`` or an enum whose ``value`` is ``"allow"`` when the call
    may proceed; anything else blocks. ``reason`` is recorded in the error.
    """

    def authorize(
        self,
        token: str,
        action: str,
        resource: str,
        context: Mapping[str, str] | None = None,
    ) -> Any:
        """Evaluate one privileged action request for an identified caller."""
        ...  # pragma: no cover - protocol definition


@dataclass(frozen=True)
class BrokerBinding:
    """Maps one registered tool onto the broker's scope/resource model.

    ``scope`` is the broker-side action (e.g. ``fs:workspace.read``);
    ``resource`` derives the concrete resource string from the tool's
    **validated** arguments — the object its ``validate`` step returned, so a
    path arrives already resolved inside the root and relative to it. Binding
    is per-tool and explicit: when a broker is present, an unbound tool cannot
    be dispatched, and a bound tool without a ``validate`` step cannot be
    registered.
    """

    scope: str
    resource: Callable[[dict[str, Any]], str]


def _bounded(value: object) -> str:
    """Render ``value`` for a hashed audit field: length-bounded, then delimiter-escaped.

    Truncated before escaping, so an escape sequence is never cut in half.
    """
    text = str(value)
    if len(text) > _MAX_AUDIT_TEXT:
        text = text[:_MAX_AUDIT_TEXT] + "...[truncated]"
    return escape_delimiter(text)


def authorize_or_raise(
    broker: TrustBroker,
    token: str | None,
    binding: BrokerBinding | None,
    tool_name: str,
    arguments: dict[str, Any],
    *,
    audit: AuditLogger | None = None,
    actor: Principal | str = "mcp",
    action_class: ActionClass = "read_only",
) -> None:
    """Run the broker gate for one dispatch; raise ``BrokerBlockedError`` unless allowed.

    Fail-closed rules (ATB-01): no token -> blocked; no binding -> blocked; a
    resource that cannot be derived or a broker that raises -> blocked; any
    decision other than ``allow`` (deny, escalate, unknown shape) -> blocked.

    ``arguments`` must be the tool's validated arguments (see
    :class:`BrokerBinding`). When ``audit`` is supplied, the outcome is recorded
    as ``broker:<tool_name>`` with ``decision`` ``allow`` or ``deny``, under
    ``actor`` (the registry's identity — the caller's identity is the token, and
    the token is never recorded) and the tool's ``action_class``.
    """

    def record(decision: str, reason: str) -> None:
        if audit is not None:
            audit.record(
                actor=coerce(actor),
                action=f"broker:{tool_name}",
                action_class=action_class,
                decision=decision,
                reason=reason,
            )

    def refuse(reason: str, message: str, cause: Exception | None = None) -> NoReturn:
        record("deny", reason)
        raise BrokerBlockedError(f"tool {tool_name!r}: {message}") from cause

    if not isinstance(token, str) or not token:
        refuse("caller identity token required", "caller identity token required")
    if binding is None:
        refuse("no broker binding registered", "no broker binding registered")

    scope = _bounded(binding.scope)
    try:
        resource = binding.resource(arguments)
        if not isinstance(resource, str):
            raise TypeError("broker binding resource is not a string")
        decision = broker.authorize(token, binding.scope, resource)
    except Exception as exc:
        # Any failure to decide is a refusal. The exception type only: its
        # message may quote the request, and the broker's frame may hold the
        # token in a local.
        refuse(
            f"scope={scope} authorization error: {type(exc).__name__}",
            "authorization error",
            exc,
        )

    effect = getattr(decision, "effect", None)
    effect_value = getattr(effect, "value", effect)
    reason = getattr(decision, "reason", "no reason supplied")
    detail = (
        f"scope={scope} resource={_bounded(resource)} "
        f"effect={_bounded(effect_value)} reason={_bounded(reason)}"
    )
    if effect_value != "allow":
        refuse(detail, f"broker returned {effect_value!r} ({reason})")
    record("allow", detail)
