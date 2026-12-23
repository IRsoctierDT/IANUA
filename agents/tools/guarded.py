# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Policy-guarded capability wrapper for agent tool surfaces.

The reusable enforcement primitive for a tool capability that reaches the
filesystem or the network. It evaluates the action against the policy engine
(AGENTS.md §5/§5.1), records the decision to the tamper-evident audit trail, and
**fails closed** — only an ``allow`` decision runs; ``require_approval`` and ``deny``
raise :class:`ToolBlockedError`.

The MCP tool surface (``mcp/server.py``) and the in-process tool adapters that call
:func:`enforce` share this one implementation. **It is not the gate on a model
call.** An earlier version of this docstring said every path to a model routes
through here, and none did. Text generation and embedding requests are gated in
their own transport (``agents/tools/llm.py::_send_gated``), which records under the
``model:`` action prefix and, unlike :func:`enforce`, refuses to run without an
audit logger. ``rag/embeddings.py`` re-exports the embedder defined there.

Staged rollout: pass ``report_only=True`` to record what *would* be blocked without
raising — for observing a new policy in production before turning on enforcement.
Report mode still audits every decision; it never downgrades a real ``allow``.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Generic, TypeVar

from agents.policies import (
    ActionClass,
    AuditLogger,
    PolicyDecision,
    PolicyEngine,
    Principal,
    coerce,
)
from agents.tools.validation import ValidationError

R = TypeVar("R")


class ToolBlockedError(ValidationError):
    """Raised when a capability is blocked by policy (require_approval or deny)."""


def enforce(
    *,
    action_class: ActionClass,
    name: str,
    engine: PolicyEngine,
    audit: AuditLogger | None = None,
    actor: Principal | str = "tool",
    report_only: bool = False,
) -> PolicyDecision:
    """Evaluate and audit a capability invocation; raise if it is not allowed.

    Returns the :class:`PolicyDecision` on ``allow``. Records the decision (including
    blocked attempts) when an ``audit`` logger is supplied. Fails closed: any
    non-``allow`` decision raises :class:`ToolBlockedError`.

    When ``report_only`` is ``True``, a non-``allow`` decision is recorded (with a
    ``report-only`` marker appended after the rendered principal) but does **not** raise, so a new policy can
    be observed before it is enforced. Use only during a deliberate staged rollout.
    """
    decision = engine.decide(action_class=action_class, label=name)
    if audit is not None:
        # Render once: a Principal becomes its audit-safe scalar, a legacy
        # string is validated to the same alphabet. The report-only marker is
        # appended after rendering so it stays outside the identity itself.
        rendered = coerce(actor)
        audit.record(
            actor=f"{rendered}[report-only]" if report_only else rendered,
            action=f"tool:{name}",
            action_class=decision.action_class,
            decision=decision.decision,
            reason=decision.reason,
        )
    if decision.decision != "allow" and not report_only:
        raise ToolBlockedError(
            f"tool {name!r} blocked by policy: {decision.decision} ({decision.reason})"
        )
    return decision


@dataclass
class GuardedCapability(Generic[R]):
    """Wrap a callable so each invocation is policy-gated and audited.

    Example::

        write = GuardedCapability(_write_file, name="write_file",
                                  action_class="destructive", engine=engine, audit=audit)
        write(path, data)   # raises ToolBlockedError unless allow-listed
    """

    func: Callable[..., R]
    name: str
    action_class: ActionClass
    engine: PolicyEngine
    audit: AuditLogger | None = None
    actor: str = "tool"

    def __call__(self, *args: Any, **kwargs: Any) -> R:
        enforce(
            action_class=self.action_class,
            name=self.name,
            engine=self.engine,
            audit=self.audit,
            actor=self.actor,
        )
        return self.func(*args, **kwargs)
