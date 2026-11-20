# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Minimal, secure-by-default MCP server stub.

Design goals (see DESIGN.md §3-§6, AGENTS.md §5-§6):
  * Allow-listed tool surface  -- only explicitly registered tools are callable.
  * Self-validating tools      -- each tool validates its own arguments. A tool
                                  may declare a ``validate`` step, which runs
                                  before any layer that authorizes on argument
                                  values; a tool with a broker binding must.
  * Least privilege            -- the shipped tool's filesystem reach is
                                  confined to a single root, re-checked per call.
  * Fail closed                -- unknown tools / bad input raise, never guess.
  * Default-deny network       -- this stub performs NO network egress.

Every call through :meth:`ToolRegistry.dispatch` passes these layers in order,
and each one can only refuse:

  1. allow-list    -- an unregistered name raises ``ValidationError``.
  2. policy gate   -- the tool's action class through ``agents/tools/guarded.
                      enforce``, audited. It reads no argument, so it runs first
                      and every attempt on a registered tool is recorded,
                      including one whose arguments then fail validation.
  3. validate      -- the tool's own step. Its output replaces the caller's
                      arguments, so the broker and the handler see one
                      canonical request and never the raw one.
  4. trust broker  -- optional caller identity, authorized per (scope,
                      resource) on the validated arguments (``mcp/broker.py``),
                      audited on both outcomes.
  5. handler       -- runs on the validated arguments. An external-command tool
                      built with :func:`sandboxed_command_tool` additionally runs
                      inside :class:`~mcp.sandbox.SandboxRunner`.

Transport wiring already exists: `mcp/transport.py` speaks line-delimited
JSON-RPC 2.0 over stdio against this registry with zero third-party
dependencies, so the gates run offline. Swapping in the official MCP SDK's
stdio server is an optional future step — a new dependency, so it is gated
(AGENTS.md §5.1) and needs a package-rename plan first (this local package
shares the SDK's `mcp` import name). The registry and the layers above stay
unchanged either way.
"""

from __future__ import annotations

import os
import stat
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agents.policies import ActionClass, AuditLogger, PolicyEngine, Principal
from agents.tools.guarded import enforce
from agents.tools.validation import ValidationError, resolve_within
from mcp.broker import BrokerBinding, TrustBroker, authorize_or_raise
from mcp.sandbox import SandboxRunner

ToolHandler = Callable[[dict[str, Any]], dict[str, Any]]
#: Checks a caller's arguments and returns the canonical object every later
#: layer sees. Raises :class:`ValidationError` for input it refuses.
ArgumentValidator = Callable[[dict[str, Any]], dict[str, Any]]

#: ``read_text_file``'s ceiling on one read, in bytes. Enforced on the bytes
#: actually read, not on a size reported before the read, so a file that grows
#: in between cannot exceed it.
MAX_READ_BYTES = 1_000_000
#: ``O_NOFOLLOW`` refuses a final component that became a symlink after the
#: path was resolved; ``O_NONBLOCK`` makes opening a FIFO planted in the root
#: return instead of waiting for a writer, so the descriptor check below can
#: refuse it. Reads of a regular file ignore ``O_NONBLOCK``.
_READ_FLAGS = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
_READ_CHUNK = 64 * 1024


@dataclass(frozen=True)
class Tool:
    """A single, named capability exposed to agents.

    ``action_class`` declares the capability's risk class so the registry's policy
    engine can gate it (AGENTS.md §5.1). Defaults to ``read_only``.

    ``validate``, when set, receives the caller's arguments and returns the
    validated, canonical arguments; the broker binding and the handler receive
    that output instead of the raw request. A tool with a ``broker_binding``
    must declare one, because a broker that authorizes one spelling of a path
    while the handler opens another is not authorizing anything.
    """

    name: str
    description: str
    handler: ToolHandler
    action_class: ActionClass = "read_only"
    broker_binding: BrokerBinding | None = None
    validate: ArgumentValidator | None = None


@dataclass
class ToolRegistry:
    """Allow-list of callable tools, gated by the policy engine (AGENTS.md §5/§5.1).

    Every dispatch is evaluated by ``policy`` before the handler runs: only
    ``allow`` decisions execute; ``require_approval`` and ``deny`` are blocked
    (fail closed). Under the default policy only the ``read_only`` and
    defensive ``containment`` classes are auto-allowed (see
    ``agents/policies/approval.py``); a tool in any other class cannot run
    autonomously without an operator allow-list entry. When an ``audit`` logger
    is provided, each policy decision and each broker decision is recorded to
    the tamper-evident trail.
    """

    root: Path
    policy: PolicyEngine = field(default_factory=PolicyEngine)
    audit: AuditLogger | None = None
    actor: Principal | str = "mcp"
    broker: TrustBroker | None = None
    _tools: dict[str, Tool] = field(default_factory=dict)

    def register(self, tool: Tool) -> None:
        """Add ``tool`` to the allow-list.

        Raises ``ValueError`` for a duplicate name, and for a tool that has a
        broker binding but no ``validate`` step: its resource would be derived
        from unvalidated input (see :class:`~mcp.broker.BrokerBinding`).
        """
        if tool.name in self._tools:
            raise ValueError(f"duplicate tool name: {tool.name!r}")
        if tool.broker_binding is not None and tool.validate is None:
            raise ValueError(
                f"tool {tool.name!r} has a broker binding but no validate step; "
                "the broker would authorize the caller's raw arguments"
            )
        self._tools[tool.name] = tool

    def list_tools(self) -> list[dict[str, str]]:
        """Names and descriptions of the registered tools, nothing else."""
        return [{"name": t.name, "description": t.description} for t in self._tools.values()]

    def dispatch(
        self, name: str, arguments: dict[str, Any], *, token: str | None = None
    ) -> dict[str, Any]:
        """Route a tool call through the layers in the module docstring; fail closed.

        ``token`` is the caller's identity for the trust broker and is ignored
        when no broker is configured. When one is, the token must verify and
        the tool's broker binding must authorize the specific (scope, resource)
        request derived from the *validated* arguments. The action-class gate
        runs on every call either way — the broker adds a layer, it never
        replaces one.
        """
        tool = self._tools.get(name)
        if tool is None:
            raise ValidationError(f"tool not in allow-list: {name!r}")
        if not isinstance(arguments, dict):
            raise ValidationError("arguments must be an object")

        # Single, shared enforcement path (agents/tools/guarded.py): evaluate +
        # audit + fail closed. Raises ToolBlockedError (a ValidationError) if gated.
        enforce(
            action_class=tool.action_class,
            name=tool.name,
            engine=self.policy,
            audit=self.audit,
            actor=self.actor,
        )

        if tool.validate is not None:
            arguments = tool.validate(arguments)
            if not isinstance(arguments, dict):
                raise TypeError(f"tool {tool.name!r}: validate must return an object")

        if self.broker is not None:
            authorize_or_raise(
                self.broker,
                token,
                tool.broker_binding,
                tool.name,
                arguments,
                audit=self.audit,
                actor=self.actor,
                action_class=tool.action_class,
            )
        return tool.handler(arguments)


def sandboxed_command_tool(
    name: str,
    description: str,
    build_argv: Callable[[dict[str, Any]], Sequence[str]],
    sandbox: SandboxRunner,
    *,
    action_class: ActionClass = "external_network",
) -> Tool:
    """Wrap an external-command tool so every call is confined by the sandbox.

    This composes the two layers of the trust model (Hardening Roadmap #1 + #5):
    the registry's policy gate in :meth:`ToolRegistry.dispatch` decides *whether*
    the call may run, and this handler then confines *how* it runs — executing
    ``build_argv(arguments)`` inside the rootless, seccomp/AppArmor-locked
    :class:`~mcp.sandbox.SandboxRunner`.

    Fail-closed by construction: in enforce mode a host with no container runtime
    raises :class:`~mcp.sandbox.SandboxUnavailableError` rather than running the
    command unsandboxed; in report mode the intended hardened command is audited
    but never executed. ``build_argv`` is responsible for validating and shaping
    the arguments into an argument vector (never a shell string): this factory
    declares no ``validate`` step, so nothing else validates them.
    """

    def handler(arguments: dict[str, Any]) -> dict[str, Any]:
        result = sandbox.run(build_argv(arguments), name=name)
        return {
            "executed": result.executed,
            "returncode": result.returncode,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "reason": result.reason,
        }

    return Tool(name=name, description=description, handler=handler, action_class=action_class)


def _read_regular_bounded(path: Path, max_bytes: int, label: str) -> bytes:
    """Read at most ``max_bytes`` from the regular file at ``path`` through one descriptor.

    The type check and the read use the same descriptor, so the file inspected
    is the file read. ``label`` is the caller's path as it may be echoed in an
    error. Raises :class:`ValidationError` if ``path`` cannot be opened (missing,
    unreadable, or a symlink at the final component), is not a regular file, or
    holds more than ``max_bytes``.
    """
    try:
        descriptor = os.open(path, _READ_FLAGS)
    except OSError as exc:
        raise ValidationError(f"not a file: {label!r}") from exc
    try:
        if not stat.S_ISREG(os.fstat(descriptor).st_mode):
            raise ValidationError(f"not a file: {label!r}")
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(descriptor, min(_READ_CHUNK, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
    finally:
        os.close(descriptor)
    data = b"".join(chunks)
    if len(data) > max_bytes:
        raise ValidationError(f"file exceeds {max_bytes}-byte read limit")
    return data


def read_text_file_tool(root: Path, *, max_bytes: int = MAX_READ_BYTES) -> Tool:
    """Build the read-only ``read_text_file`` tool confined to ``root``.

    Arguments are ``{"path": <relative path>}``. ``validate`` resolves the path
    inside ``root`` (blocking traversal and any symlink that leads out) and
    returns it relative to ``root`` in POSIX form, so ``public/../private/x``
    reaches a broker as ``private/x``. Other argument keys are not forwarded.

    The handler re-resolves the path and refuses one that no longer resolves to
    what was validated (a directory swapped for a symlink in between), then
    reads it through one descriptor: regular files only, at most ``max_bytes``,
    strict UTF-8. Line endings are translated as ``Path.read_text`` does.

    Residual: an ancestor directory swapped between the handler's resolve and
    its open is not caught; doing that requires write access inside ``root``.
    """
    base = root.resolve()

    def validate(args: dict[str, Any]) -> dict[str, Any]:
        rel = args.get("path")
        if not isinstance(rel, str) or not rel:
            raise ValidationError("'path' (non-empty string) is required")
        # resolve_within blocks path traversal outside the trusted root.
        target = resolve_within(base, rel)
        return {"path": target.relative_to(base).as_posix()}

    def handler(args: dict[str, Any]) -> dict[str, Any]:
        rel = validate(args)["path"]
        if rel != args.get("path"):
            raise ValidationError(
                "path is not canonical or changed after validation; refusing to read"
            )
        data = _read_regular_bounded(base / rel, max_bytes, rel)
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValidationError(f"not a UTF-8 text file: {rel!r}") from exc
        # Universal newlines, exactly as the Path.read_text this replaced.
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        return {"path": rel, "content": text}

    return Tool(
        name="read_text_file",
        description="Read a UTF-8 text file confined to the server root (read-only).",
        handler=handler,
        validate=validate,
    )


def build_default_registry(
    root: Path,
    *,
    policy: PolicyEngine | None = None,
    audit: AuditLogger | None = None,
) -> ToolRegistry:
    """Construct a registry with one safe, illustrative read-only tool.

    Pass a configured ``policy`` (e.g. with operator allow-lists) and/or an
    ``audit`` logger to gate and record tool calls; both default to a fresh
    default-deny policy and no audit sink.
    """
    registry = ToolRegistry(
        root=root.resolve(),
        policy=policy or PolicyEngine(),
        audit=audit,
    )
    registry.register(read_text_file_tool(registry.root))
    return registry
