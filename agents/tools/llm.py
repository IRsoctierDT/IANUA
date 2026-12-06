# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Local LLM generation client — the sanctioned, gated path to a text-generation model.

``OllamaGenerator`` and ``LlamaCppGenerator`` call a LOCAL model server. Every request
either of them makes passes through one private function, :func:`_send_gated`, and
nothing else in this module may call the transport
(``tests/security/test_model_gate.py`` asserts that over this file's AST).

**The gate, in order: destination, decide, record, send** (AGENTS.md §5, model
inference; DESIGN.md §11, 2026-12-06):

1. **A context is required.** A generator is built with a frozen
   :class:`ModelContext` holding the policy engine, an ``AuditLogger`` and an explicit
   :class:`~agents.policies.principal.Principal`. A call with no context sends
   nothing. Unlike :func:`agents.tools.guarded.enforce`, a missing audit logger is
   refused here: there is no ``audit=None`` form.
2. **The destination is an IP literal.** The host URL is parsed with
   :func:`agents.policies.egress.parse_address`, so a hostname (``localhost``
   included) is refused: a name means whatever the resolver answers at connect time.
   :data:`LOOPBACK` is a fixed set no caller can widen. Any other address needs two
   further things, and neither alone is sufficient: a declaration in the committed
   ``agents/policies/egress.json``, which ships empty, and an ``external_network``
   grant for the label ``llm:remote`` in the policy bundle's ``allow`` list, which
   ships empty too (owner decision, 2026-12-06). The first names the destination and
   the second names the action, the stage 7 rule for every other egress.
   The request URL is rebuilt from the parsed address, so what was checked is what is
   dialled.
3. **A policy decision.** ``engine.decide(action_class="model_inference",
   label="llm:generate")``. The class ships as ``allow``, which makes this a kill
   switch and an audit trail, not a restriction: an operator stops every model call
   by adding ``llm:generate`` to the bundle's ``deny`` list, or by re-gating the class.
4. **An audit record, on every outcome**, written *before* the request. ``actor`` is
   the principal, ``action`` is ``model:llm:generate``, and ``reason`` follows a
   strict grammar (:func:`parse_reason`): backend, model name, destination, endpoint
   and which check decided. **Never the prompt, the response, a digest of either, or
   their lengths.** If the record cannot be written, nothing is sent.
5. Only then the transport, with the proxy bypass and redirect refusal below.

Every gate failure raises :class:`ModelGateError`, a
:class:`~agents.tools.validation.ValidationError`, so callers that already degrade to
the deterministic report on that type keep doing so.

What the gate does not do, stated rather than implied: it has no report-only mode;
it records that a call was *decided*, not that the server answered; an injected
``transport`` is test seam and is trusted to go where it is told; and the embedder
(``rag/embeddings.py``) does not pass through it yet.

Only the Python standard library is used (urllib). Tests inject a fake transport.
The default model is read from ``LLM_MODEL`` (default ``qwen3.5:9b``) and the host
from ``OLLAMA_HOST`` (default ``http://127.0.0.1:11434``).
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import math
import os
import re
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, Any, Final, NoReturn, Protocol, cast
from urllib.parse import urlsplit

from agents.policies.approval import PolicyEngine
from agents.policies.audit import AuditLogger, signer_from_env
from agents.policies.bundle import DEFAULT_BUNDLE_PATH, load_bundle
from agents.policies.egress import (
    EgressAllowlist,
    EgressAllowlistError,
    EgressDenied,
    parse_address,
)
from agents.policies.principal import Principal
from agents.tools.validation import ValidationError

# Transport seam: (url, json_body, timeout) -> decoded JSON response.
Transport = Callable[[str, dict[str, object], float], dict[str, object]]

_Address = ipaddress.IPv4Address | ipaddress.IPv6Address

#: The loopback destinations a model may be served on without an egress declaration.
#: A module constant, not a generator field: the previous ``allowed_hosts`` field let
#: any caller widen it. ``localhost`` is deliberately absent (owner decision,
#: 2026-12-06): it is a name, and a name is resolved at connect time.
LOOPBACK: Final[frozenset[_Address]] = frozenset(
    {ipaddress.IPv4Address("127.0.0.1"), ipaddress.IPv6Address("::1")}
)
DEFAULT_MODEL = "qwen3.5:9b"
DEFAULT_HOST = "http://127.0.0.1:11434"
LLAMACPP_DEFAULT_HOST = "http://127.0.0.1:8080"
# A local model's answer, with headroom; a larger body is a misbehaving server, not a narrative.
MAX_RESPONSE_BYTES = 1 << 20

#: The policy class every model call is decided under (``agents/policies/approval.py``).
ACTION_CLASS: Final = "model_inference"
#: The label matched against the bundle's allow/deny lists. Deny-listing it is the
#: kill switch.
ACTION_LABEL: Final = "llm:generate"
#: Every record this module writes starts with this. ``tool:``, ``containment:``,
#: ``sandbox:`` and ``screen:`` belong to other writers; the prefixes are disjoint so
#: one record can never match two evidence-map rules.
MODEL_PREFIX: Final = "model:"
AUDIT_ACTION: Final = f"{MODEL_PREFIX}{ACTION_LABEL}"
#: A model host that is not loopback is egress from the node, so it also needs a
#: standing grant under this class and label, beside its ``egress.json`` entry. The
#: shipped bundle answers ``external_network`` with ``require_approval`` and its
#: ``allow`` list is empty, so the default answer is no.
REMOTE_ACTION_CLASS: Final = "external_network"
REMOTE_ACTION_LABEL: Final = "llm:remote"

#: Backend name -> the one endpoint it calls. Closed: the reason grammar names both.
_ENDPOINTS: Final[dict[str, str]] = {
    "ollama": "/api/generate",
    "llamacpp": "/v1/chat/completions",
}
_DEFAULT_PORTS: Final[dict[str, int]] = {"http": 80, "https": 443}
#: Recorded when a host cannot be parsed into an address, so a refusal never quotes it.
UNRECORDABLE_DESTINATION: Final = "?"

#: A model name comes from the environment and goes into a hash-chained record, so it
#: is held to a narrow alphabet: enough for ``qwen3.5:9b`` and
#: ``hf.co/org/model:tag``, without whitespace, ``;`` or the audit delimiter ``|``.
_MODEL = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}")

#: The reason grammar. Every alternative is a bounded class with an unambiguous
#: separator, so matching is linear, and nothing in it can hold prompt or response text.
_REASON = re.compile(
    r"backend=(?P<backend>ollama|llamacpp); "
    r"model=(?P<model>[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}); "
    r"dest=(?P<dest>\?|[0-9]{1,3}(?:\.[0-9]{1,3}){3}:[0-9]{1,5}|\[[0-9a-f:]{2,39}\]:[0-9]{1,5}); "
    r"endpoint=(?P<endpoint>/api/generate|/v1/chat/completions); "
    r"gate=(?P<gate>policy|destination|egress)"
)

# GBNF grammar (llama.cpp) constraining the analyst narrative to a strict JSON object
# with exactly these three string fields, in order. Guarantees parseable output.
NARRATIVE_GRAMMAR = r"""
root ::= "{" ws "\"summary\"" ws ":" ws string ws "," ws "\"assessment\"" ws ":" ws string ws "," ws "\"recommended_next_step\"" ws ":" ws string ws "}"
string ::= "\"" ( [^"\\] | "\\" . )* "\""
ws ::= [ \t\n]*
"""


class ModelGateError(ValidationError):
    """The model gate refused, or could not run or record. Nothing was sent."""


class ModelBlockedError(ModelGateError):
    """The policy engine answered ``deny`` or ``require_approval`` for the model call."""


class ModelConfigurationError(ModelGateError):
    """The configured host, model name or timeout was refused. Nothing was sent.

    Its message is written to be shown: it names what to change and never quotes the
    configured value, so it is safe in a report or on a dashboard.
    """


@dataclass(frozen=True, slots=True)
class ModelContext:
    """Who is calling a model, under which policy, recorded to which chain.

    Frozen, and every field is required and type-checked at construction, so a
    generator cannot hold a half-built context and none of the three can be swapped
    after the fact. The principal is an explicit
    :class:`~agents.policies.principal.Principal`, never a string and never read from
    the environment.
    """

    engine: PolicyEngine
    audit: AuditLogger
    principal: Principal

    def __post_init__(self) -> None:
        if not isinstance(self.engine, PolicyEngine):
            raise ModelGateError("model context needs a PolicyEngine")
        if not isinstance(self.audit, AuditLogger):
            raise ModelGateError(
                "model context needs an AuditLogger; a model call is always audited"
            )
        if not isinstance(self.principal, Principal):
            raise ModelGateError("model context needs an explicit Principal, not a string")

    @classmethod
    def open(
        cls,
        *,
        principal: Principal,
        audit_path: Path | str,
        policy_path: Path | str = DEFAULT_BUNDLE_PATH,
    ) -> ModelContext:
        """Build a context from a policy bundle file and an audit chain path.

        The chain is signed when a signing key is configured in the environment
        (``signer_from_env``), which is the one sanctioned environment read: a key
        must come from there, an identity must not. Raises
        :class:`ModelGateError` if the bundle or the key configuration is unusable;
        there is no fallback to an implicit policy.
        """
        try:
            engine = load_bundle(policy_path)
            audit = AuditLogger(audit_path, signer=signer_from_env())
        except (ValueError, OSError) as exc:  # PolicyBundleError, bad key configuration
            raise ModelGateError(f"model context could not be built: {exc}") from exc
        return cls(engine=engine, audit=audit, principal=principal)


@dataclass(frozen=True, slots=True)
class _Destination:
    """A parsed model destination. The request URL is rebuilt from these fields."""

    scheme: str
    address: _Address
    port: int

    @property
    def rendered(self) -> str:
        """``address:port`` with IPv6 bracketed, as the audit record carries it."""
        if isinstance(self.address, ipaddress.IPv6Address):
            return f"[{self.address}]:{self.port}"
        return f"{self.address}:{self.port}"

    def url(self, endpoint: str) -> str:
        return f"{self.scheme}://{self.rendered}{endpoint}"


def _parse_destination(host: object) -> _Destination:
    """Parse a base URL into scheme, IP literal and port, or raise :class:`ModelConfigurationError`.

    Refused: a scheme other than http/https, userinfo, a path, query or fragment (the
    URL is rebuilt from the parsed fields, so anything else would be silently
    dropped), a port that is not 1..65535, and every host
    :func:`~agents.policies.egress.parse_address` refuses, which includes any
    hostname. The message never quotes the host: it can end up in a report.
    """
    if not isinstance(host, str):
        raise ModelConfigurationError("model host must be a URL string")
    try:
        parts = urlsplit(host)
        port = parts.port
        hostname = parts.hostname
    except ValueError as exc:
        raise ModelConfigurationError("model host is not a valid URL") from exc
    if parts.scheme not in _DEFAULT_PORTS or not hostname:
        raise ModelConfigurationError("model host must be an http(s) URL naming an IP literal")
    if parts.username is not None or parts.password is not None:
        raise ModelConfigurationError("model host must not carry credentials")
    if parts.path not in ("", "/") or parts.query or parts.fragment:
        raise ModelConfigurationError(
            "model host must be a base URL with no path, query or fragment"
        )
    try:
        address = parse_address(hostname)
    except EgressAllowlistError as exc:
        raise ModelConfigurationError(
            "model host must be an IP literal such as 127.0.0.1; a hostname "
            "(localhost included) is refused"
        ) from exc
    if port is None:
        port = _DEFAULT_PORTS[parts.scheme]
    if not 1 <= port <= 65535:
        raise ModelConfigurationError("model host port must be 1..65535")
    return _Destination(scheme=parts.scheme, address=address, port=port)


def _declared_lab_hosts() -> EgressAllowlist:
    """The committed egress allow-list. A seam so tests can declare a host."""
    return EgressAllowlist.load()


def _authorize_destination(destination: _Destination) -> None:
    """Allow :data:`LOOPBACK`; anything else must be a declared lab host.

    The refusal is this module's own. ``EgressDenied`` names every declared host and
    is operator-facing only, and this error can reach a client-deliverable report.
    """
    if destination.address in LOOPBACK:
        return
    try:
        _declared_lab_hosts().require(str(destination.address), destination.port)
    except (EgressAllowlistError, EgressDenied) as exc:
        raise ModelConfigurationError(
            "model destination is not loopback and is not a declared lab host "
            "(agents/policies/egress.json)"
        ) from exc


def _validate_model(model: object) -> str:
    if not isinstance(model, str) or not _MODEL.fullmatch(model):
        raise ModelConfigurationError(f"model name must match {_MODEL.pattern!r}")
    return model


def _validate_timeout(timeout: object) -> float:
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, (int, float))
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ModelConfigurationError("timeout must be a positive, finite number of seconds")
    return float(timeout)


def _reason(backend: str, model: str, dest: str, gate: str) -> str:
    return (
        f"backend={backend}; model={model}; dest={dest}; "
        f"endpoint={_ENDPOINTS[backend]}; gate={gate}"
    )


def parse_reason(reason: str) -> dict[str, str]:
    """Parse a reason this module wrote. Raises :class:`ModelGateError` on anything else.

    Returns ``backend``, ``model``, ``dest``, ``endpoint`` and ``gate``. A full match
    proves the reason holds grammar fields only, which is how a test proves that no
    prompt or response text reached the chain.
    """
    if not isinstance(reason, str):
        raise ModelGateError("reason must be a string")
    found = _REASON.fullmatch(reason)
    if found is None:
        raise ModelGateError("reason does not follow the model gate's grammar")
    fields = cast(dict[str, str], found.groupdict())
    if _ENDPOINTS[fields["backend"]] != fields["endpoint"]:
        raise ModelGateError("reason names an endpoint its backend does not call")
    return fields


def _record(context: ModelContext, *, decision: str, reason: str) -> None:
    """Write one gate decision, or raise :class:`ModelGateError` so nothing is sent."""
    try:
        context.audit.record(
            actor=context.principal.render(),
            action=AUDIT_ACTION,
            action_class=ACTION_CLASS,
            decision=decision,
            reason=reason,
        )
    except Exception as exc:  # any failure to record must stop the send
        raise ModelGateError(
            f"model gate could not record its decision ({type(exc).__name__}); refusing to send"
        ) from exc


def _send_gated(
    generator: OllamaGenerator | LlamaCppGenerator, *, backend: str, body: dict[str, object]
) -> dict[str, object]:
    """The one path to the transport: destination, decide, record, send.

    Each generator field is read **once**, here, and the request is built from those
    snapshots: the generators are mutable dataclasses, and re-reading ``host`` after
    the check let a concurrent writer put a host the check never saw into the request
    (measured: 1,153 of 100,000 calls). The model name is added to ``body`` here for
    the same reason, so the model recorded is the model sent.

    A refused destination is recorded as a ``deny`` (``gate=destination``) before the
    refusal is raised; a non-loopback destination with no ``external_network`` grant
    is recorded as the engine's decision (``gate=egress``); and the class outcome is
    recorded as the engine's own decision (``gate=policy``). All of it happens before
    the transport is touched.
    """
    context, transport = generator.context, generator.transport
    host, model, timeout = generator.host, generator.model, generator.timeout
    if not isinstance(context, ModelContext):
        raise ModelGateError("model call has no policy context; nothing was sent")
    if backend not in _ENDPOINTS:
        raise ModelGateError("unknown model backend")
    model = _validate_model(model)
    timeout = _validate_timeout(timeout)

    rendered = UNRECORDABLE_DESTINATION
    try:
        destination = _parse_destination(host)
        rendered = destination.rendered
        _authorize_destination(destination)
    except ModelGateError:
        _record(context, decision="deny", reason=_reason(backend, model, rendered, "destination"))
        raise

    try:
        # Off the node: the destination is declared, and the action must be granted
        # too. Recorded only when it refuses, so one call is still one record.
        if destination.address not in LOOPBACK:
            grant = context.engine.decide(
                action_class=REMOTE_ACTION_CLASS, label=REMOTE_ACTION_LABEL
            )
            if grant.decision != "allow":
                _record(
                    context,
                    decision=grant.decision,
                    reason=_reason(backend, model, rendered, "egress"),
                )
                raise ModelBlockedError(
                    "model call blocked by policy: a model host that is not loopback needs "
                    f"an {REMOTE_ACTION_CLASS} grant for {REMOTE_ACTION_LABEL!r} "
                    f"({grant.decision})"
                )
        decision = context.engine.decide(action_class=ACTION_CLASS, label=ACTION_LABEL)
    except ModelGateError:
        raise
    except Exception as exc:  # a gate that cannot decide has not allowed
        raise ModelGateError(f"model gate could not decide ({type(exc).__name__})") from exc
    _record(context, decision=decision.decision, reason=_reason(backend, model, rendered, "policy"))
    if decision.decision != "allow":
        raise ModelBlockedError(
            f"model call blocked by policy: {decision.decision} ({decision.reason})"
        )
    return transport(destination.url(_ENDPOINTS[backend]), {"model": model, **body}, timeout)


def _validate_configuration(generator: OllamaGenerator | LlamaCppGenerator) -> None:
    """Construction-time checks. Records nothing: no call has been attempted yet."""
    if not isinstance(generator.context, ModelContext):
        raise ModelGateError("a generator needs a ModelContext (policy, audit, principal)")
    _validate_model(generator.model)
    _validate_timeout(generator.timeout)
    _authorize_destination(_parse_destination(generator.host))


class Generator(Protocol):
    """Anything that turns a prompt into text (lets agents/tests inject a fake)."""

    def generate(self, prompt: str, *, system: str | None = None) -> str: ...


class _RefuseRedirects(urllib.request.HTTPRedirectHandler):
    """Refuse every HTTP redirect instead of following it.

    The allow-list is checked on the configured host; urllib's default handler
    then followed a 301/302/303 from whatever answered on that loopback port to
    any host, re-issuing the POST as a GET with the body in the query string
    (measured: the full prompt and system prompt reached a second listener, and
    its reply came back as the model's answer). A redirect is a failure that
    names the host it pointed at, never a hop.
    """

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: IO[bytes],
        code: int,
        msg: str,
        headers: http.client.HTTPMessage,
        newurl: str,
    ) -> NoReturn:
        raise ValidationError(
            f"generation request failed: refusing HTTP {code} redirect "
            f"to {urlsplit(newurl).hostname!r}"
        )


def _open(req: urllib.request.Request, timeout: float) -> http.client.HTTPResponse:
    """Send ``req`` through an opener that uses no proxy and follows no redirect.

    ``urlopen`` honours ``http_proxy`` from the environment, so a request
    addressed to loopback could leave for a proxy the allow-list never saw
    (measured: ``http_proxy=http://203.0.113.9:3128`` received it).
    """
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _RefuseRedirects())
    return opener.open(req, timeout=timeout)  # type: ignore[no-any-return]


def _urllib_transport(url: str, body: dict[str, object], timeout: float) -> dict[str, object]:
    """POST ``body`` as JSON and return the decoded object, or raise :class:`ValidationError`.

    Every failure a local server can cause arrives as ``ValidationError``,
    because the caller degrades to the deterministic report on exactly that
    type. The first filter was ``(URLError, TimeoutError, JSONDecodeError)``
    and, measured, seven server-controlled failures slipped past it as their
    raw types: a 4301-digit numeric body (CPython's int-string limit raises a
    plain ``ValueError``, not ``JSONDecodeError``), invalid UTF-8, a
    100000-deep array (``RecursionError``), a short body under a long
    ``Content-Length``, a garbage status line, a connection closed without a
    response, and an over-long header line. The tiers are therefore the
    stdlib's own bases — ``OSError``, ``http.client.HTTPException``, ``ValueError``
    (a malformed redirect ``Location``) and ``OverflowError`` (chunk size
    ``-FFFFFFFFFFFFFFFFFFFF``) around open/read, ``ValueError`` and ``RecursionError``
    around decode. The body is read by ``read1`` (``read(n)`` reads a ``-1`` chunk to
    EOF) to at most 64 KiB past :data:`MAX_RESPONSE_BYTES`, and a body short of its
    ``Content-Length`` is refused rather than parsed as complete.
    """
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json"})  # noqa: S310 - the gate built this URL from a parsed, authorized IP literal
    try:
        with _open(req, timeout) as resp:
            raw = bytearray()
            while len(raw) <= MAX_RESPONSE_BYTES and (part := resp.read1(1 << 16)):
                raw += part
            missing = resp.length  # Content-Length bytes never sent; read1 does not raise
    except ValidationError:
        raise  # a refused redirect: already the right type and message
    except (OSError, http.client.HTTPException, ValueError, OverflowError) as exc:
        raise ValidationError(f"generation request failed: {exc}") from exc
    if len(raw) > MAX_RESPONSE_BYTES:
        raise ValidationError(f"generation response exceeds {MAX_RESPONSE_BYTES} bytes")
    if missing:
        raise ValidationError(f"generation response truncated: {missing} bytes never arrived")
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError) as exc:  # JSONDecodeError, UnicodeDecodeError, int limit
        raise ValidationError(f"generation response is not JSON: {type(exc).__name__}") from exc
    if not isinstance(payload, dict):
        raise ValidationError("generator returned a non-object payload")
    return payload


@dataclass(kw_only=True)
class OllamaGenerator:
    """Text-generation backend backed by a local Ollama instance.

    Args:
        context: The policy engine, audit chain and principal every call is decided
            and recorded under. Required; there is no default.
        host: Base URL of the Ollama server: an http(s) URL naming an IP literal.
        model: Generation model name (default from ``LLM_MODEL``).
        timeout: Per-socket-operation timeout in seconds, not a bound on the whole request.
        transport: Injectable HTTP seam (defaults to stdlib urllib). It is reached only
            through :func:`_send_gated`.
    """

    context: ModelContext
    host: str = field(default_factory=lambda: os.environ.get("OLLAMA_HOST", DEFAULT_HOST))
    model: str = field(default_factory=lambda: os.environ.get("LLM_MODEL", DEFAULT_MODEL))
    timeout: float = 120.0
    transport: Transport = field(default=_urllib_transport)

    def __post_init__(self) -> None:
        _validate_configuration(self)

    def generate(self, prompt: str, *, system: str | None = None) -> str:
        """Return the model's completion for ``prompt`` (non-streaming).

        Fails closed: a gate refusal (no context, a refused destination, a policy
        decision other than ``allow``, an audit record that cannot be written) raises
        :class:`ModelGateError` before anything is sent. Through the shipped
        transport, every failure a local server can cause — transport, framing,
        decoding, a body over the size bound, a payload that is not a JSON object, or
        a missing/empty ``response`` field — raises :class:`ValidationError`, the type
        callers degrade to the deterministic report on. An injected transport is
        trusted to keep that contract; this method re-checks the payload shape but
        does not wrap arbitrary exceptions it raises.
        """
        if not isinstance(prompt, str) or not prompt.strip():
            raise ValidationError("prompt must be a non-empty string")
        body: dict[str, object] = {"prompt": prompt, "stream": False}
        if system:
            body["system"] = system
        payload = _send_gated(self, backend="ollama", body=body)
        if not isinstance(payload, dict):
            raise ValidationError("generator returned a non-object payload")
        text = payload.get("response")
        if not isinstance(text, str) or not text.strip():
            raise ValidationError("generator returned no 'response' text")
        return text


@dataclass(kw_only=True)
class LlamaCppGenerator:
    """Text-generation backend backed by a local ``llama-server`` (llama.cpp).

    Targets llama.cpp's OpenAI-compatible ``/v1/chat/completions`` endpoint. Same
    gate as :class:`OllamaGenerator` (required context, IP-literal destination,
    policy decision, audit record, bounded timeout, fail closed). Use this for
    tighter resource control or GBNF grammar-constrained output; select it via
    ``LLM_BACKEND=llamacpp``.
    """

    context: ModelContext
    host: str = field(
        default_factory=lambda: os.environ.get("LLAMACPP_HOST", LLAMACPP_DEFAULT_HOST)
    )
    model: str = field(default_factory=lambda: os.environ.get("LLM_MODEL", DEFAULT_MODEL))
    timeout: float = 120.0
    transport: Transport = field(default=_urllib_transport)

    def __post_init__(self) -> None:
        _validate_configuration(self)

    def generate(
        self, prompt: str, *, system: str | None = None, grammar: str | None = None
    ) -> str:
        """Return the model's completion via the OpenAI-compatible chat endpoint.

        When ``grammar`` (a GBNF string) is supplied, it is sent to ``llama-server``
        so the output is constrained to that grammar — e.g. guaranteed-valid JSON.
        """
        if not isinstance(prompt, str) or not prompt.strip():
            raise ValidationError("prompt must be a non-empty string")
        messages: list[dict[str, str]] = []
        if system:
            messages.append({"role": "system", "content": system})
        messages.append({"role": "user", "content": prompt})
        body: dict[str, object] = {"messages": messages, "stream": False}
        if grammar:
            body["grammar"] = grammar  # llama-server GBNF extension
        payload = _send_gated(self, backend="llamacpp", body=body)
        try:
            choices = payload["choices"]
            text = choices[0]["message"]["content"]  # type: ignore[index]
        except (KeyError, IndexError, TypeError) as exc:
            raise ValidationError("generator returned no chat completion") from exc
        if not isinstance(text, str) or not text.strip():
            raise ValidationError("generator returned empty completion")
        return text

    def generate_json(
        self, prompt: str, *, system: str | None = None, grammar: str = NARRATIVE_GRAMMAR
    ) -> dict[str, Any]:
        """Generate GBNF-constrained output and return it parsed as a JSON object.

        Fails closed: output that is not a JSON object raises :class:`ValidationError`.
        """
        raw = self.generate(prompt, system=system, grammar=grammar)
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValidationError(f"grammar-constrained output was not valid JSON: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValidationError("grammar-constrained output was not a JSON object")
        return parsed


@dataclass(frozen=True, slots=True)
class UnavailableGenerator:
    """Stands in for a generator the environment's configuration could not build.

    ``resolve_generator`` used to return ``None`` here, which a report rendered as
    "not enabled": an operator whose ``OLLAMA_HOST`` named ``localhost`` lost the
    narrative with nothing saying why (owner decision, 2026-12-06). This carries the
    reason instead. It holds no transport and no context, so it cannot send; every
    call raises :class:`ModelConfigurationError` with the reason.
    """

    reason: str

    def generate(self, prompt: str, *, system: str | None = None) -> str:
        """Always raises :class:`ModelConfigurationError`. Nothing is sent."""
        raise ModelConfigurationError(self.reason)


def resolve_generator(context: ModelContext, env: dict[str, str] | None = None) -> Generator | None:
    """Build the configured local generator, or ``None`` to keep output deterministic.

    ``context`` is required and is checked first: without a policy engine, an audit
    chain and a principal there is no generator to build, whatever the environment
    says (:class:`ModelGateError`).

    Controlled by environment (defaults in parentheses):
    - ``LLM_NARRATIVE`` (``auto``): ``off`` returns ``None`` (deterministic);
      ``auto``/``on`` return a generator (which fails soft at call time if the
      server is unreachable).
    - ``LLM_BACKEND`` (``ollama``): ``ollama`` or ``llamacpp``.

    Returns ``None`` only when the narrative is switched off. If the configured host
    or model name is refused, it returns an :class:`UnavailableGenerator` carrying the
    reason rather than raising, so a misconfiguration still degrades to the
    deterministic report, and the report says what to change. A host that is a name
    rather than an IP literal is such a misconfiguration:
    ``OLLAMA_HOST=http://localhost:11434`` yields one whose reason names 127.0.0.1.
    """
    if not isinstance(context, ModelContext):
        raise ModelGateError("resolve_generator needs a ModelContext (policy, audit, principal)")
    environ = env if env is not None else dict(os.environ)
    mode = environ.get("LLM_NARRATIVE", "auto").strip().lower()
    if mode == "off":
        return None
    backend = environ.get("LLM_BACKEND", "ollama").strip().lower()
    model = environ.get("LLM_MODEL", DEFAULT_MODEL)
    try:
        if backend == "llamacpp":
            return LlamaCppGenerator(
                context=context,
                host=environ.get("LLAMACPP_HOST", LLAMACPP_DEFAULT_HOST),
                model=model,
            )
        return OllamaGenerator(
            context=context, host=environ.get("OLLAMA_HOST", DEFAULT_HOST), model=model
        )
    except ValidationError as exc:
        return UnavailableGenerator(reason=str(exc))
