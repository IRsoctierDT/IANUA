# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""The model-inference gate: every call to a text-generation model is decided and recorded.

``agents/tools/llm.py`` puts one function, ``_send_gated``, between every generator
and its transport (AGENTS.md §5, model inference; DESIGN.md §11, 2026-12-06). These
tests hold it to four claims:

* **Nothing is sent without a decision and a record.** With no context, a policy
  that does not allow, or an audit chain that cannot be written, a stub transport
  receives zero requests.
* **The record holds no prompt or response.** Marker strings planted in both never
  reach the chain, and every reason parses in full under the gate's own grammar.
* **The destination is an IP literal, loopback or declared.** No caller-supplied
  field widens it.
* **There is no way round.** Two AST guards walk the shipped tree, ``cli/``
  included: no module builds a generator without a context, and ``llm.py`` touches
  its transport nowhere but the gate. Each rule is driven against planted hostile
  source, because a guard that has never fired proves nothing.

The only sockets opened are loopback connects to a port this file has just closed.
"""

from __future__ import annotations

import ast
import dataclasses
import hashlib
import ipaddress
import json
import runpy
import socket
import sys
from pathlib import Path
from typing import Any, get_args

import pytest

import agents.tools.llm as llm
from agents.incident_report_agent import _build_narrative
from agents.orchestrator_agent import OrchestratorAgent
from agents.policies.approval import ActionClass, PolicyEngine, classify_action
from agents.policies.audit import AUDIT_FIELD_DELIMITER, AuditLogger
from agents.policies.bundle import DEFAULT_BUNDLE_PATH, load_bundle
from agents.policies.egress import EgressAllowlist, LabHost
from agents.policies.injection_screen import ACTION_PREFIX as SCREEN_PREFIX
from agents.policies.principal import Principal
from agents.tools.llm import (
    ACTION_CLASS,
    ACTION_LABEL,
    AUDIT_ACTION,
    LOOPBACK,
    MODEL_PREFIX,
    REMOTE_ACTION_LABEL,
    LlamaCppGenerator,
    ModelBlockedError,
    ModelConfigurationError,
    ModelContext,
    ModelGateError,
    OllamaGenerator,
    UnavailableGenerator,
    parse_reason,
    resolve_generator,
)
from agents.tools.validation import ValidationError

pytestmark = pytest.mark.security

_REPO = Path(__file__).resolve().parents[2]
_LLM = _REPO / "agents" / "tools" / "llm.py"

#: Planted in the prompt, the system prompt and the model's answer. None of them, and
#: no digest of them, may appear anywhere in the audit chain.
_PROMPT_MARK = "PROMPT-MARKER-7f3a incident facts for alice"
_SYSTEM_MARK = "SYSTEM-MARKER-91c2 be terse"
_ANSWER_MARK = "ANSWER-MARKER-5d0e the narrative"

_Gen = type[OllamaGenerator] | type[LlamaCppGenerator]
_GENERATORS: list[_Gen] = [OllamaGenerator, LlamaCppGenerator]


class _Stub:
    """A transport that counts what reaches it and answers both backends' shapes."""

    def __init__(self, chain: Path | None = None) -> None:
        self.calls: list[tuple[str, dict[str, object], float]] = []
        self.records_at_send: list[int] = []
        self._chain = chain

    def __call__(self, url: str, body: dict[str, object], timeout: float) -> dict[str, object]:
        self.calls.append((url, body, timeout))
        if self._chain is not None:
            self.records_at_send.append(len(_records(self._chain)))
        return {"response": _ANSWER_MARK, "choices": [{"message": {"content": _ANSWER_MARK}}]}


def _records(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def _context(tmp_path: Path, engine: PolicyEngine | None = None) -> ModelContext:
    return ModelContext(
        engine=engine if engine is not None else PolicyEngine(),
        audit=AuditLogger(tmp_path / "audit.log"),
        principal=Principal("gate-test", "alice"),
    )


# ------------------------------------------------------------------- the class
def test_model_inference_is_its_own_policy_class_and_ships_allowed() -> None:
    """A kill switch and an audit trail, the shape ``collection`` has (owner decision)."""
    assert ACTION_CLASS == "model_inference"
    assert ACTION_CLASS in get_args(ActionClass)
    bundle = json.loads(DEFAULT_BUNDLE_PATH.read_text(encoding="utf-8"))
    assert bundle["policy"]["model_inference"] == "allow"
    assert bundle["allow"] == [] and bundle["deny"] == []
    decision = load_bundle(DEFAULT_BUNDLE_PATH).decide(
        action_class="model_inference", label=ACTION_LABEL
    )
    assert decision.decision == "allow"
    assert "benign" not in decision.reason.lower() and "model inference" in decision.reason.lower()


def test_no_description_classifies_into_the_class() -> None:
    """The only route to ``model_inference`` is the gate declaring it."""
    for text in ("model inference", "llm:generate", "send a prompt to the model", "generate text"):
        assert classify_action(text) != "model_inference"


def test_the_action_prefix_is_disjoint_from_every_other_writer() -> None:
    """One record must never match two evidence-map rules (that refuses both)."""
    assert AUDIT_ACTION == "model:llm:generate" == f"{MODEL_PREFIX}{ACTION_LABEL}"
    for other in ("tool:", "containment:", "sandbox:", SCREEN_PREFIX):
        assert not MODEL_PREFIX.startswith(other) and not other.startswith(MODEL_PREFIX)
    assert AUDIT_FIELD_DELIMITER not in AUDIT_ACTION


# -------------------------------------------------- behaviour: the allowed call
@pytest.mark.parametrize("cls", _GENERATORS)
def test_an_allowed_call_is_recorded_before_it_is_sent(cls: _Gen, tmp_path: Path) -> None:
    context = _context(tmp_path)
    stub = _Stub(context.audit.path)
    out = cls(context=context, transport=stub).generate(_PROMPT_MARK, system=_SYSTEM_MARK)
    assert out == _ANSWER_MARK
    assert len(stub.calls) == 1
    assert stub.records_at_send == [1], "the request left before its record was written"
    (record,) = _records(context.audit.path)
    assert record["actor"] == "gate-test/alice"
    assert record["action"] == "model:llm:generate"
    assert record["action_class"] == "model_inference"
    assert record["decision"] == "allow"
    fields = parse_reason(record["reason"])
    backend = "ollama" if cls is OllamaGenerator else "llamacpp"
    assert fields["backend"] == backend and fields["gate"] == "policy"
    assert fields["model"] == llm.DEFAULT_MODEL == stub.calls[0][1]["model"]
    assert stub.calls[0][0] == f"http://{fields['dest']}{fields['endpoint']}"
    assert context.audit.verify()


@pytest.mark.parametrize("cls", _GENERATORS)
def test_the_record_holds_no_prompt_and_no_response(cls: _Gen, tmp_path: Path) -> None:
    """Not the text, not a digest of it, not its length."""
    context = _context(tmp_path)
    cls(context=context, transport=_Stub()).generate(_PROMPT_MARK, system=_SYSTEM_MARK)
    chain = context.audit.path.read_text(encoding="utf-8")
    for text in (_PROMPT_MARK, _SYSTEM_MARK, _ANSWER_MARK):
        assert text not in chain
        assert text.split()[0] not in chain
        for digest in (hashlib.sha256, hashlib.sha1, hashlib.md5):
            assert digest(text.encode()).hexdigest() not in chain
    (record,) = _records(context.audit.path)
    # A full parse proves the reason holds grammar fields only; none of them is a
    # length, and the grammar has no free-text alternative.
    assert set(parse_reason(record["reason"])) == {"backend", "model", "dest", "endpoint", "gate"}
    assert set(record) >= {"actor", "action", "action_class", "decision", "reason"}


@pytest.mark.parametrize(
    "reason",
    [
        "backend=ollama; model=m; dest=127.0.0.1:11434; endpoint=/api/generate; gate=policy; x",
        "backend=ollama; model=m; dest=127.0.0.1:11434; endpoint=/v1/chat/completions; gate=policy",
        "backend=ollama; model=a b; dest=127.0.0.1:11434; endpoint=/api/generate; gate=policy",
        "backend=ollama; model=m; dest=localhost:11434; endpoint=/api/generate; gate=policy",
        "backend=ollama; model=m; dest=127.0.0.1:11434; endpoint=/api/generate; gate=prompt",
        "backend=other; model=m; dest=127.0.0.1:11434; endpoint=/api/generate; gate=policy",
        f"backend=ollama; model={_PROMPT_MARK}; dest=?; endpoint=/api/generate; gate=policy",
        "",
    ],
)
def test_the_reason_grammar_is_strict(reason: str) -> None:
    with pytest.raises(ModelGateError):
        parse_reason(reason)


# ------------------------------------------- behaviour: nothing sent, fail closed
@pytest.mark.parametrize("cls", _GENERATORS)
def test_a_generator_cannot_be_built_without_a_context(cls: _Gen, tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        cls(transport=_Stub())  # type: ignore[call-arg]
    for bad in (None, "context", PolicyEngine(), {"engine": PolicyEngine()}):
        with pytest.raises(ModelGateError):
            cls(context=bad, transport=_Stub())  # type: ignore[arg-type]


@pytest.mark.parametrize("cls", _GENERATORS)
def test_a_call_with_no_context_sends_nothing(cls: _Gen, tmp_path: Path) -> None:
    """The dataclass is mutable, so the check is at egress and not only at construction."""
    stub = _Stub()
    gen = cls(context=_context(tmp_path), transport=stub)
    gen.context = None  # type: ignore[assignment]
    with pytest.raises(ModelGateError, match="no policy context"):
        gen.generate(_PROMPT_MARK)
    assert stub.calls == []


def test_a_context_needs_all_three_parts_and_an_explicit_principal(tmp_path: Path) -> None:
    engine, audit = PolicyEngine(), AuditLogger(tmp_path / "audit.log")
    principal = Principal("gate-test")
    for kwargs in (
        {"engine": None, "audit": audit, "principal": principal},
        {"engine": engine, "audit": None, "principal": principal},
        {"engine": engine, "audit": audit, "principal": None},
        {"engine": engine, "audit": audit, "principal": "gate-test"},
    ):
        with pytest.raises(ModelGateError):
            ModelContext(**kwargs)
    context = ModelContext(engine=engine, audit=audit, principal=principal)
    with pytest.raises(dataclasses.FrozenInstanceError):
        context.principal = Principal("someone-else")  # type: ignore[misc]


@pytest.mark.parametrize("cls", _GENERATORS)
def test_a_deny_list_label_stops_the_call(cls: _Gen, tmp_path: Path) -> None:
    """The kill switch: one label in the bundle's ``deny`` list."""
    context = _context(tmp_path, PolicyEngine(deny=[ACTION_LABEL]))
    stub = _Stub()
    with pytest.raises(ModelBlockedError, match="deny"):
        cls(context=context, transport=stub).generate(_PROMPT_MARK)
    assert stub.calls == []
    (record,) = _records(context.audit.path)
    assert record["decision"] == "deny" and parse_reason(record["reason"])["gate"] == "policy"
    assert _PROMPT_MARK not in context.audit.path.read_text(encoding="utf-8")


@pytest.mark.parametrize("decision", ["deny", "require_approval"])
@pytest.mark.parametrize("cls", _GENERATORS)
def test_a_re_gated_class_stops_the_call(cls: _Gen, decision: str, tmp_path: Path) -> None:
    engine = PolicyEngine(policy={"model_inference": decision})  # type: ignore[dict-item]
    context = _context(tmp_path, engine)
    stub = _Stub()
    with pytest.raises(ModelBlockedError):
        cls(context=context, transport=stub).generate(_PROMPT_MARK)
    assert stub.calls == []
    (record,) = _records(context.audit.path)
    assert record["decision"] == decision


def test_a_deny_list_in_a_bundle_file_stops_the_call(tmp_path: Path) -> None:
    """Through the operator's real path: a bundle file, loaded by ``ModelContext.open``."""
    bundle = json.loads(DEFAULT_BUNDLE_PATH.read_text(encoding="utf-8"))
    bundle["deny"] = [ACTION_LABEL]
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps(bundle), encoding="utf-8")
    context = ModelContext.open(
        principal=Principal("gate-test"), audit_path=tmp_path / "audit.log", policy_path=policy
    )
    stub = _Stub()
    with pytest.raises(ModelBlockedError):
        OllamaGenerator(context=context, transport=stub).generate(_PROMPT_MARK)
    assert stub.calls == []


def test_an_unusable_bundle_builds_no_context(tmp_path: Path) -> None:
    for content in ("{not json", '{"policy": {"model_inference": "sometimes"}}'):
        policy = tmp_path / "policy.json"
        policy.write_text(content, encoding="utf-8")
        with pytest.raises(ModelGateError, match="could not be built"):
            ModelContext.open(
                principal=Principal("gate-test"),
                audit_path=tmp_path / "audit.log",
                policy_path=policy,
            )
    with pytest.raises(ModelGateError):
        ModelContext.open(
            principal=Principal("gate-test"),
            audit_path=tmp_path / "audit.log",
            policy_path=tmp_path / "absent.json",
        )


@pytest.mark.parametrize("cls", _GENERATORS)
def test_an_unwritable_audit_chain_sends_nothing(cls: _Gen, tmp_path: Path) -> None:
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("x", encoding="utf-8")
    context = ModelContext(
        engine=PolicyEngine(),
        audit=AuditLogger(blocker / "audit.log"),
        principal=Principal("gate-test"),
    )
    stub = _Stub()
    with pytest.raises(ModelGateError, match="could not record"):
        cls(context=context, transport=stub).generate(_PROMPT_MARK)
    assert stub.calls == [], "an unrecorded decision is not a decision"


@pytest.mark.parametrize("error", [RuntimeError("disk"), KeyError("x"), ValueError("bad")])
def test_any_failure_to_record_sends_nothing(
    error: Exception, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    context = _context(tmp_path)

    def broken(**_: object) -> None:
        raise error

    monkeypatch.setattr(context.audit, "record", broken)
    stub = _Stub()
    with pytest.raises(ModelGateError, match="could not record"):
        OllamaGenerator(context=context, transport=stub).generate(_PROMPT_MARK)
    assert stub.calls == []


def test_gate_failures_are_validation_errors_and_the_narrative_degrades(tmp_path: Path) -> None:
    """The existing ``except ValidationError`` handlers already stop on a gate refusal."""
    assert issubclass(ModelBlockedError, ModelGateError)
    assert issubclass(ModelGateError, ValidationError)
    context = _context(tmp_path, PolicyEngine(deny=[ACTION_LABEL]))
    stub = _Stub()
    generator = OllamaGenerator(context=context, transport=stub)
    soc = {"event_type": "auth_failure", "indicators": ["10.0.0.5"]}
    out = _build_narrative(soc, {}, generator, screen_audit=context.audit)
    assert stub.calls == []
    assert "model-inference gate did not allow the call" in out
    assert "deny-list" not in out and "127.0.0.1" not in out, "gate detail in a deliverable"


def test_an_unwritable_chain_is_not_reported_as_the_model_being_offline(tmp_path: Path) -> None:
    """A failed audit write has an ``OSError`` cause, as an unreachable model does."""
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("x", encoding="utf-8")
    context = ModelContext(
        engine=PolicyEngine(),
        audit=AuditLogger(blocker / "audit.log"),
        principal=Principal("gate-test"),
    )
    stub = _Stub()
    soc = {"event_type": "auth_failure", "indicators": ["10.0.0.5"]}
    out = _build_narrative(soc, {}, OllamaGenerator(context=context, transport=stub))
    assert stub.calls == [] and "offline" not in out and "withheld" in out


# -------------------------------------------------------------- the destination
_REFUSED_HOSTS = [
    "http://localhost:11434",
    "http://LOCALHOST:11434",
    "http://kb.example.invalid:11434",
    "http://0.0.0.0:11434",
    "http://[::]:11434",
    "http://[::ffff:127.0.0.1]:11434",
    "http://169.254.169.254:11434",
    "http://127.0.0.2:11434",
    "http://203.0.113.9:11434",
    "http://2130706433:11434",
    "http://127.1:11434",
    "http://0x7f.0.0.1:11434",
    "http://127.0.0.1@203.0.113.9:11434",
    "http://operator@127.0.0.1:11434",
    "http://127.0.0.1:11434/proxy",
    "http://127.0.0.1:11434?x=1",
    "http://127.0.0.1:11434#frag",
    "http://127.0.0.1:0",
    "http://127.0.0.1:70000",
    "http://127.0.0.1:port",
    "ftp://127.0.0.1:11434",
    "127.0.0.1:11434",
    "not-a-url",
    "",
]


@pytest.mark.parametrize("host", _REFUSED_HOSTS)
@pytest.mark.parametrize("cls", _GENERATORS)
def test_a_refused_destination_is_refused_at_construction(
    cls: _Gen, host: str, tmp_path: Path
) -> None:
    with pytest.raises(ModelGateError):
        cls(context=_context(tmp_path), host=host, transport=_Stub())


@pytest.mark.parametrize("host", _REFUSED_HOSTS)
@pytest.mark.parametrize("cls", _GENERATORS)
def test_a_destination_swapped_after_construction_is_refused_and_recorded(
    cls: _Gen, host: str, tmp_path: Path
) -> None:
    """At egress: zero requests, one ``deny`` record, and the chain never quotes the host."""
    context = _context(tmp_path)
    stub = _Stub()
    gen = cls(context=context, transport=stub)
    gen.host = host
    with pytest.raises(ModelGateError):
        gen.generate(_PROMPT_MARK)
    assert stub.calls == []
    (record,) = _records(context.audit.path)
    fields = parse_reason(record["reason"])
    assert record["decision"] == "deny" and fields["gate"] == "destination"
    chain = context.audit.path.read_text(encoding="utf-8")
    for fragment in ("localhost", "LOCALHOST", "kb.example", "operator@", "/proxy", "not-a-url"):
        assert fragment not in chain


@pytest.mark.parametrize(
    ("host", "url"),
    [
        ("http://127.0.0.1:11434", "http://127.0.0.1:11434/api/generate"),
        ("http://127.0.0.1:11434/", "http://127.0.0.1:11434/api/generate"),
        ("http://[::1]:11434", "http://[::1]:11434/api/generate"),
        ("http://[0:0:0:0:0:0:0:1]:11434", "http://[::1]:11434/api/generate"),
        ("http://127.0.0.1", "http://127.0.0.1:80/api/generate"),
        ("https://127.0.0.1", "https://127.0.0.1:443/api/generate"),
    ],
)
def test_loopback_literals_are_allowed_and_the_url_is_rebuilt(
    host: str, url: str, tmp_path: Path
) -> None:
    """What was parsed is what is dialled: the URL comes from the parsed address."""
    stub = _Stub()
    OllamaGenerator(context=_context(tmp_path), host=host, transport=stub).generate("facts")
    assert [call[0] for call in stub.calls] == [url]


def test_the_loopback_set_is_fixed_and_no_field_widens_it(tmp_path: Path) -> None:
    assert frozenset({ipaddress.ip_address("127.0.0.1"), ipaddress.ip_address("::1")}) == LOOPBACK
    assert isinstance(LOOPBACK, frozenset)
    for cls in _GENERATORS:
        names = {f.name for f in dataclasses.fields(cls)}
        assert names == {"context", "host", "model", "timeout", "transport"}
        with pytest.raises(TypeError):
            cls(  # type: ignore[call-arg]
                context=_context(tmp_path),
                host="http://203.0.113.9:11434",
                allowed_hosts=frozenset({"203.0.113.9"}),
            )
    assert not hasattr(llm, "DEFAULT_ALLOWED_HOSTS")


def test_a_non_loopback_host_needs_a_declaration_and_a_grant(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two controls, neither sufficient alone: ``egress.json`` and an ``external_network`` grant.

    Shipped state: the allow-list is empty and the bundle grants nothing, so every
    non-loopback destination is refused twice over.
    """
    lab = "http://192.0.2.10:11434"  # RFC 5737 documentation address; never dialled
    assert len(EgressAllowlist.load()) == 0
    shipped = load_bundle(DEFAULT_BUNDLE_PATH)
    assert (
        shipped.decide(action_class="external_network", label=REMOTE_ACTION_LABEL).decision
        == "require_approval"
    )
    with pytest.raises(ModelGateError, match="not a declared lab host"):
        OllamaGenerator(context=_context(tmp_path), host=lab, transport=_Stub())

    # A grant with no declaration: still refused at the destination.
    granted = PolicyEngine(allow=[REMOTE_ACTION_LABEL])
    stub = _Stub()
    gen = OllamaGenerator(context=_context(tmp_path / "grant-only", granted), transport=stub)
    gen.host = lab
    with pytest.raises(ModelGateError, match="not a declared lab host"):
        gen.generate(_PROMPT_MARK)
    assert stub.calls == []

    declared = EgressAllowlist(
        [LabHost(ipaddress.ip_address("192.0.2.10"), 11434, "test: declared lab model host")]
    )
    monkeypatch.setattr(llm, "_declared_lab_hosts", lambda: declared)

    # A declaration with no grant: held, recorded, and nothing is sent.
    ungranted = _context(tmp_path / "declared-only")
    with pytest.raises(ModelBlockedError, match="llm:remote"):
        OllamaGenerator(context=ungranted, host=lab, transport=stub).generate(_PROMPT_MARK)
    assert stub.calls == []
    (held,) = _records(ungranted.audit.path)
    assert held["decision"] == "require_approval"
    assert parse_reason(held["reason"])["gate"] == "egress"
    assert parse_reason(held["reason"])["dest"] == "192.0.2.10:11434"

    # Both: sent, and recorded once.
    context = _context(tmp_path / "both", granted)
    OllamaGenerator(context=context, host=lab, transport=stub).generate("facts")
    assert [call[0] for call in stub.calls] == ["http://192.0.2.10:11434/api/generate"]
    (sent,) = _records(context.audit.path)
    assert sent["decision"] == "allow" and parse_reason(sent["reason"])["gate"] == "policy"

    # The grant does not override the kill switch.
    killed = _context(
        tmp_path / "killed", PolicyEngine(allow=[REMOTE_ACTION_LABEL], deny=[ACTION_LABEL])
    )
    with pytest.raises(ModelBlockedError):
        OllamaGenerator(context=killed, host=lab, transport=stub).generate("facts")
    # The port is part of the declaration, and the refusal names no address at all.
    with pytest.raises(ModelGateError) as info:
        OllamaGenerator(context=context, host="http://192.0.2.10:8080", transport=stub)
    assert "192.0.2.10" not in str(info.value)
    assert len(stub.calls) == 1


def test_loopback_needs_no_external_network_grant(tmp_path: Path) -> None:
    """The local model keeps working under the shipped bundle, which grants nothing."""
    context = _context(tmp_path, load_bundle(DEFAULT_BUNDLE_PATH))
    stub = _Stub()
    OllamaGenerator(context=context, transport=stub).generate("facts")
    assert len(stub.calls) == 1


def test_a_broken_egress_allow_list_refuses_rather_than_allows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    broken = tmp_path / "egress.json"
    broken.write_text("{not json", encoding="utf-8")
    monkeypatch.setattr(llm, "_declared_lab_hosts", lambda: EgressAllowlist.load(broken))
    with pytest.raises(ModelGateError):
        OllamaGenerator(
            context=_context(tmp_path), host="http://192.0.2.10:11434", transport=_Stub()
        )
    # Loopback does not read the file, so a broken list does not take the local model down.
    stub = _Stub()
    OllamaGenerator(context=_context(tmp_path), transport=stub).generate("facts")
    assert len(stub.calls) == 1


# ----------------------------------------------------------------- the model name
_BAD_MODELS = [
    "",
    "a|b",
    "a b",
    "a;b",
    "a\nb",
    ":leading",
    "x" * 129,
    f"m; dest=127.0.0.1:1; endpoint=/api/generate; gate=policy{AUDIT_FIELD_DELIMITER}allow",
]


@pytest.mark.parametrize("model", _BAD_MODELS)
def test_a_model_name_outside_the_alphabet_is_refused(model: str, tmp_path: Path) -> None:
    """It comes from the environment and goes into a hash-chained record."""
    context = _context(tmp_path)
    with pytest.raises(ModelGateError):
        OllamaGenerator(context=context, model=model, transport=_Stub())
    stub = _Stub()
    gen = OllamaGenerator(context=context, transport=stub)
    gen.model = model
    with pytest.raises(ModelGateError):
        gen.generate(_PROMPT_MARK)
    assert stub.calls == [] and _records(context.audit.path) == []


@pytest.mark.parametrize("model", ["qwen3.5:9b", "qwen3:4b", "hf.co/org/Model-GGUF:Q4_K_M", "m"])
def test_ordinary_model_names_pass(model: str, tmp_path: Path) -> None:
    context = _context(tmp_path)
    OllamaGenerator(context=context, model=model, transport=_Stub()).generate("facts")
    assert parse_reason(_records(context.audit.path)[0]["reason"])["model"] == model


@pytest.mark.parametrize("timeout", [0, -1, float("nan"), float("inf"), True, "120", None])
def test_a_timeout_that_is_not_a_positive_number_is_refused(
    timeout: object, tmp_path: Path
) -> None:
    with pytest.raises(ModelGateError):
        OllamaGenerator(context=_context(tmp_path), timeout=timeout, transport=_Stub())  # type: ignore[arg-type]


# -------------------------------------------------------------- resolve_generator
def test_resolve_generator_needs_a_context(tmp_path: Path) -> None:
    for bad in (None, {}, {"LLM_NARRATIVE": "auto"}):
        with pytest.raises(ModelGateError):
            resolve_generator(bad)  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        resolve_generator()  # type: ignore[call-arg]


def test_resolve_generator_degrades_on_a_hostname_and_says_why(tmp_path: Path) -> None:
    """A refused configuration used to become ``None``, which reads as "not enabled"."""
    context = _context(tmp_path)
    assert resolve_generator(context, {"LLM_NARRATIVE": "off"}) is None
    for env, expected in (
        ({"OLLAMA_HOST": "http://localhost:11434"}, "127.0.0.1"),
        ({"LLM_MODEL": "a|b"}, "model name"),
        ({"OLLAMA_HOST": "http://192.0.2.10:11434"}, "not a declared lab host"),
    ):
        generator = resolve_generator(context, env)
        assert isinstance(generator, UnavailableGenerator), env
        assert expected in generator.reason
        # The reason is shown to people, so it never quotes what was configured.
        for value in env.values():
            assert value not in generator.reason and "192.0.2.10" not in generator.reason
        with pytest.raises(ModelConfigurationError):
            generator.generate(_PROMPT_MARK)
    for good, cls in (({}, OllamaGenerator), ({"LLM_BACKEND": "llamacpp"}, LlamaCppGenerator)):
        built = resolve_generator(context, good)
        assert isinstance(built, cls) and built.context is context


def test_a_refused_configuration_is_named_in_the_report_and_sends_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """End to end: ``OLLAMA_HOST`` naming ``localhost`` no longer fails silently."""
    monkeypatch.setenv("LLM_NARRATIVE", "on")
    monkeypatch.setenv("LLM_BACKEND", "ollama")
    monkeypatch.setenv("OLLAMA_HOST", "http://localhost:11434")
    context = _context(tmp_path)
    agent = OrchestratorAgent(model_context=context)
    assert isinstance(agent.generator, UnavailableGenerator)
    assert not hasattr(agent.generator, "transport"), "a stand-in must not be able to send"
    agent.process_log(
        "Failed password for root from 10.0.0.5 port 22 ssh2",
        report_path=str(tmp_path / "report.md"),
    )
    report = (tmp_path / "report.md").read_text(encoding="utf-8")
    assert "model configuration was refused" in report and "127.0.0.1" in report
    assert "not enabled" not in report and "localhost:11434" not in report
    # The screen ran and was recorded; no model call was attempted, so the gate wrote none.
    assert [r["action"] for r in _records(context.audit.path)] == [
        "screen:prompt_injection.indirect"
    ]


# ----------------------------------------------------- threading: the orchestrator
def _closed_loopback_port() -> int:
    """A loopback port nothing listens on: a connect is refused at once."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_an_orchestrator_with_no_context_has_no_generator(monkeypatch: pytest.MonkeyPatch) -> None:
    """Before the gate, ``OrchestratorAgent()`` resolved a generator from the environment."""
    monkeypatch.setenv("LLM_NARRATIVE", "on")
    assert OrchestratorAgent().generator is None


def test_an_orchestrator_with_a_context_records_the_screen_and_the_call(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("LLM_NARRATIVE", "on")
    monkeypatch.setenv("LLM_BACKEND", "ollama")
    monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:11434")
    context = _context(tmp_path)
    agent = OrchestratorAgent(model_context=context)
    assert isinstance(agent.generator, OllamaGenerator) and agent.screen_audit is context.audit
    stub = _Stub()
    agent.generator.transport = stub
    agent.process_log(
        "Failed password for root from 10.0.0.5 port 22 ssh2",
        report_path=str(tmp_path / "report.md"),
    )
    assert len(stub.calls) == 1
    actions = [r["action"] for r in _records(context.audit.path)]
    assert actions == ["screen:prompt_injection.indirect", "model:llm:generate"]
    assert _ANSWER_MARK in (tmp_path / "report.md").read_text(encoding="utf-8")
    assert context.audit.verify()


@pytest.mark.parametrize("script", ["run_incident.py", "batch_run_incidents.py"])
def test_the_cli_supplies_a_context_and_an_explicit_caller(
    script: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """End to end through ``cli/``: the model call is decided, recorded and attributed.

    The model host is a loopback port that was just closed, so the call is allowed,
    recorded, and then refused by the operating system. Nothing leaves the machine.
    """
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("LLM_NARRATIVE", "on")
    monkeypatch.setenv("LLM_BACKEND", "ollama")
    monkeypatch.setenv("OLLAMA_HOST", f"http://127.0.0.1:{_closed_loopback_port()}")
    monkeypatch.setenv("USER", "ambient-user")
    log = tmp_path / "events.log"
    log.write_text("Failed password for root from 10.0.0.5 port 22 ssh2\n", encoding="utf-8")
    chain = tmp_path / "chain" / "audit.log"
    argv = [script, "--file", str(log), "--audit", str(chain), "--caller", "alice"]
    monkeypatch.setattr(sys, "argv", argv)
    runpy.run_path(str(_REPO / "cli" / script), run_name="__main__")
    records = _records(chain)
    assert [r["action"] for r in records] == [
        "screen:prompt_injection.indirect",
        "model:llm:generate",
    ]
    model = records[1]
    assert model["actor"] == "cli/alice" and model["decision"] == "allow"
    assert "ambient-user" not in chain.read_text(encoding="utf-8")


@pytest.mark.parametrize("script", ["run_incident.py", "batch_run_incidents.py"])
def test_the_cli_refuses_a_caller_that_is_not_audit_safe(
    script: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    log = tmp_path / "events.log"
    log.write_text("Failed password for root from 10.0.0.5 port 22 ssh2\n", encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(sys, "argv", [script, "--file", str(log), "--caller", "a|b"])
    with pytest.raises(SystemExit) as caught:
        runpy.run_path(str(_REPO / "cli" / script), run_name="__main__")
    assert caught.value.code == 2, "a refused caller exits 2, as every refused input does"
    assert capsys.readouterr().err.startswith("error: ")
    assert not (tmp_path / "data").exists(), "work was done before the caller was validated"


# ============================================================== whole-tree guards
_CONSTRUCTORS = frozenset(
    {"OllamaGenerator", "LlamaCppGenerator", "resolve_generator", "OllamaEmbedder"}
)
_LLM_MODULE = "agents.tools.llm"
#: Modules a constructor can be imported from. ``rag/embeddings.py`` re-exports the
#: embedder, so an import from there is followed like one from ``llm`` itself.
_GATED_MODULES = frozenset({_LLM_MODULE, "rag.embeddings"})
#: Directories under the repository root that are not shipped code.
_NOT_SHIPPED = frozenset({"tests", "node_modules"})


def _shipped_sources() -> dict[str, Path]:
    """Every Python file outside the test suite, by repository-relative path."""
    found: dict[str, Path] = {}
    for child in sorted(_REPO.iterdir()):
        if not child.is_dir() or child.name.startswith(".") or child.name in _NOT_SHIPPED:
            continue
        for path in sorted(child.rglob("*.py")):
            found[str(path.relative_to(_REPO))] = path
    return found


def _annotation_nodes(tree: ast.AST) -> set[int]:
    """Ids of every node inside a type annotation, which names a class without using it."""
    inside: set[int] = set()
    for node in ast.walk(tree):
        annotations: list[ast.AST | None] = []
        if isinstance(node, ast.arg | ast.AnnAssign):
            annotations.append(node.annotation)
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
            annotations.append(node.returns)
        for annotation in annotations:
            if annotation is not None:
                inside.update(id(sub) for sub in ast.walk(annotation))
    return inside


def _contextless_constructions(source: str) -> list[int]:
    """Lines that refer to a generator constructor other than to call it with a context.

    Reads **bindings**, not spellings: ``from agents.tools.llm import OllamaGenerator
    as G`` and ``import agents.tools.llm as m`` are followed, because a rule that
    matches a name is one an alias walks past. Any reference that is not the callee
    of a call carrying a real context is reported, which covers handing the class to
    ``functools.partial`` and unpacking ``**kwargs`` the walk cannot see into. A
    tripwire, not a proof: the behavioural tests above are what show nothing is sent.
    """
    tree = ast.parse(source)
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module in _GATED_MODULES:
            names.update(a.asname or a.name for a in node.names if a.name in _CONSTRUCTORS)
            if any(a.name == "*" for a in node.names):
                names.update(_CONSTRUCTORS)
    skip = _annotation_nodes(tree)

    def refers(node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id in names
        # ``llm.OllamaGenerator`` under any module alias: the attribute name is enough.
        return isinstance(node, ast.Attribute) and node.attr in _CONSTRUCTORS

    def is_resolver(node: ast.AST) -> bool:
        target = node.attr if isinstance(node, ast.Attribute) else getattr(node, "id", "")
        return target == "resolve_generator" or (
            isinstance(node, ast.Name)
            and any(
                isinstance(imp, ast.ImportFrom)
                and imp.module == _LLM_MODULE
                and any(a.name == "resolve_generator" and a.asname == node.id for a in imp.names)
                for imp in ast.walk(tree)
            )
        )

    sound: set[int] = set()
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not refers(node.func):
            continue
        if any(kw.arg is None for kw in node.keywords):
            continue  # **kwargs: cannot see a context in it
        context: ast.AST | None = next(
            (kw.value for kw in node.keywords if kw.arg == "context"), None
        )
        if context is None and is_resolver(node.func) and node.args:
            context = node.args[0]
        if context is None or isinstance(context, ast.Starred):
            continue
        if isinstance(context, ast.Constant):
            continue  # None, or any literal: not a context
        sound.add(id(node.func))
    return sorted(
        {
            node.lineno
            for node in ast.walk(tree)
            if isinstance(node, ast.Name | ast.Attribute)
            and isinstance(node.ctx, ast.Load)
            and refers(node)
            and id(node) not in sound
            and id(node) not in skip
        }
    )


def test_no_shipped_module_builds_a_generator_without_a_context() -> None:
    sources = _shipped_sources()
    assert any(name.startswith("cli/") for name in sources), "cli/ is not in the walked tree"
    assert "agents/tools/llm.py" in sources and "dashboard/app.py" in sources
    for name in ("rag/embeddings.py", "scripts/rag_cli.py", "agents/knowledge_base_agent.py"):
        assert name in sources, f"{name} is not in the walked tree"
    offenders = {
        name: lines
        for name, path in sources.items()
        if (lines := _contextless_constructions(path.read_text(encoding="utf-8")))
    }
    assert offenders == {}


def test_the_construction_guard_fires_on_planted_sources() -> None:
    """The rule must fire on each bypass, or a green run means nothing."""
    head = "from agents.tools.llm import OllamaGenerator, LlamaCppGenerator, resolve_generator\n"
    bad = {
        "no context": head + "g = OllamaGenerator(model='m')\n",
        "none context": head + "g = OllamaGenerator(context=None)\n",
        "other backend": head + "g = LlamaCppGenerator(host='http://127.0.0.1:8080')\n",
        "resolver, no argument": head + "g = resolve_generator()\n",
        "resolver, none": head + "g = resolve_generator(None)\n",
        "resolver, env keyword only": head + "g = resolve_generator(env={})\n",
        "kwargs": head + "g = OllamaGenerator(**options)\n",
        "partial": head
        + "import functools\nmake = functools.partial(OllamaGenerator, model='m')\n",
        "handed on": head + "build(OllamaGenerator)\n",
        "aliased import": ("from agents.tools.llm import OllamaGenerator as G\ng = G(model='m')\n"),
        "module alias": "import agents.tools.llm as m\ng = m.OllamaGenerator(model='m')\n",
        "from-package alias": "from agents.tools import llm as m\ng = m.LlamaCppGenerator()\n",
        "star import": "from agents.tools.llm import *\ng = OllamaGenerator()\n",
        "aliased resolver": ("from agents.tools.llm import resolve_generator as r\ng = r()\n"),
        "embedder, no context": "from rag.embeddings import OllamaEmbedder\ne = OllamaEmbedder()\n",
        "embedder, none": (
            "from rag.embeddings import OllamaEmbedder\ne = OllamaEmbedder(context=None)\n"
        ),
        "embedder from llm": (
            "from agents.tools.llm import OllamaEmbedder\ne = OllamaEmbedder(model='m')\n"
        ),
        "embedder aliased": "from rag.embeddings import OllamaEmbedder as E\ne = E(model='m')\n",
        "embedder, module alias": "import rag.embeddings as r\ne = r.OllamaEmbedder()\n",
        "embedder or-default": (
            "from rag.embeddings import OllamaEmbedder\ne = injected or OllamaEmbedder()\n"
        ),
        "embedder partial": (
            "from rag.embeddings import OllamaEmbedder\n"
            "import functools\nmake = functools.partial(OllamaEmbedder, model='m')\n"
        ),
        "embedder kwargs": "from rag.embeddings import OllamaEmbedder\ne = OllamaEmbedder(**o)\n",
    }
    for label, source in bad.items():
        assert _contextless_constructions(source), f"the guard missed: {label}"
    good = {
        "keyword context": head + "g = OllamaGenerator(context=ctx, model='m')\n",
        "resolver positional": head + "g = resolve_generator(ctx)\n",
        "resolver keyword": head + "g = resolve_generator(context=ctx, env={})\n",
        "module alias": "import agents.tools.llm as m\ng = m.OllamaGenerator(context=ctx)\n",
        "aliased import": "from agents.tools.llm import OllamaGenerator as G\ng = G(context=c)\n",
        "annotation only": head + "def f(g: OllamaGenerator) -> LlamaCppGenerator | None: ...\n",
        "embedder with context": (
            "from rag.embeddings import OllamaEmbedder\ne = OllamaEmbedder(context=ctx, model='m')\n"
        ),
        "embedder aliased, with context": (
            "from rag.embeddings import OllamaEmbedder as E\ne = E(context=ctx)\n"
        ),
        "unrelated": "def generate(x):\n    return x\n",
    }
    for label, source in good.items():
        assert _contextless_constructions(source) == [], f"the guard misfired on: {label}"


def test_the_shipped_entry_points_give_the_orchestrator_a_context() -> None:
    """``cli/`` and the dashboard are the paths that used to reach the model ungated."""
    for name in ("cli/run_incident.py", "cli/batch_run_incidents.py", "dashboard/app.py"):
        tree = ast.parse((_REPO / name).read_text(encoding="utf-8"))
        calls = [
            node
            for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "OrchestratorAgent"
        ]
        assert calls, f"{name} no longer builds an orchestrator; update this guard"
        for call in calls:
            assert any(kw.arg == "model_context" for kw in call.keywords), name
            channel = next((kw.value for kw in call.keywords if kw.arg == "screen_channel"), None)
            # Only the dashboard's logs are a signed-in user's own input. The CLIs read
            # a log an operator named, which stays the default, ``indirect``.
            if name == "dashboard/app.py":
                assert isinstance(channel, ast.Constant) and channel.value == "direct", name
            else:
                assert channel is None, name


@pytest.mark.parametrize(
    ("channel", "action"),
    [
        ("direct", "screen:prompt_injection.direct"),
        ("indirect", "screen:prompt_injection.indirect"),
    ],
)
@pytest.mark.parametrize("sequence", [False, True])
def test_the_orchestrator_records_the_screen_under_the_callers_channel(
    channel: str, action: str, sequence: bool, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The dashboard's path: a user's own log is recorded as ``direct``, on both tabs."""
    monkeypatch.setenv("LLM_NARRATIVE", "on")
    monkeypatch.setenv("LLM_BACKEND", "ollama")
    monkeypatch.setenv("OLLAMA_HOST", "http://127.0.0.1:11434")
    context = _context(tmp_path)
    agent = OrchestratorAgent(model_context=context, screen_channel=channel)  # type: ignore[arg-type]
    assert isinstance(agent.generator, OllamaGenerator)
    agent.generator.transport = _Stub()
    log = "Failed password for root from 10.0.0.5 port 22 ssh2"
    report = str(tmp_path / "report.md")
    if sequence:
        agent.process_sequence([log, log], report_path=report)
    else:
        agent.process_log(log, report_path=report)
    assert [r["action"] for r in _records(context.audit.path)] == [action, "model:llm:generate"]


def test_an_unknown_channel_withholds_the_narrative(tmp_path: Path) -> None:
    """The channel set is closed: anything else stops the screen, so nothing is sent."""
    context = _context(tmp_path)
    stub = _Stub()
    generator = OllamaGenerator(context=context, transport=stub)
    soc = {"event_type": "auth_failure", "indicators": ["10.0.0.5"]}
    out = _build_narrative(
        soc,
        {},
        generator,
        screen_audit=context.audit,
        screen_channel="trusted",  # type: ignore[arg-type]
    )
    assert stub.calls == [] and "could not run" in out
    assert _records(context.audit.path) == []


# ------------------------------------------------------- llm.py: one path to the wire
_GATE = "_send_gated"
_WIRE = "_urllib_transport"
_OPENER = "_open"


def _enclosing_functions(tree: ast.AST) -> dict[int, str]:
    """Map every node id to the name of the outermost function that contains it."""
    owner: dict[int, str] = {}
    for node in ast.iter_child_nodes(tree):
        scopes = [node]
        if isinstance(node, ast.ClassDef):
            scopes = list(ast.iter_child_nodes(node))
        for scope in scopes:
            if isinstance(scope, ast.FunctionDef | ast.AsyncFunctionDef):
                for sub in ast.walk(scope):
                    owner[id(sub)] = scope.name
    return owner


def _ungated_transport_use(source: str) -> list[str]:
    """Every way ``llm.py`` could reach the wire other than through the gate.

    The rules are about **references**, not calls, because ``send = self.transport``
    followed by ``send(...)`` calls the transport without a call the walk would
    recognise:

    * ``.transport`` is read only inside the gate, and never through ``getattr``.
    * the shipped transport is named only as a dataclass field default.
    * the opener is used only by the shipped transport, and ``.open(...)`` only by
      the opener. ``urlopen`` does not appear at all.
    * inside the gate, the one transport call comes after a ``decide`` call and after
      the last ``_record`` call.
    """
    tree = ast.parse(source)
    owner = _enclosing_functions(tree)
    problems: list[str] = []
    field_defaults = {
        id(kw.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == "field"
        for kw in node.keywords
        if kw.arg == "default"
    }
    for node in ast.walk(tree):
        where = owner.get(id(node), "<module>")
        line = getattr(node, "lineno", 0)
        if isinstance(node, ast.Attribute) and node.attr == "transport":
            if where != _GATE or not isinstance(node.ctx, ast.Load):
                problems.append(f"{line}: .transport touched in {where}")
        elif (isinstance(node, ast.Attribute) and node.attr == "urlopen") or (
            isinstance(node, ast.Name) and node.id == "urlopen"
        ):
            problems.append(f"{line}: urlopen in {where}")
        elif isinstance(node, ast.Name) and node.id == _WIRE and isinstance(node.ctx, ast.Load):
            if id(node) not in field_defaults:
                problems.append(f"{line}: {_WIRE} named in {where}")
        elif isinstance(node, ast.Name) and node.id == _OPENER and where != _WIRE:
            problems.append(f"{line}: {_OPENER} named in {where}")
        elif isinstance(node, ast.Call):
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr == "open" and where != _OPENER:
                problems.append(f"{line}: .open() in {where}")
            if isinstance(func, ast.Name) and func.id in {"getattr", "vars"}:
                problems.append(f"{line}: {func.id}() in {where}")
            if isinstance(func, ast.Attribute) and func.attr in {"__getattribute__", "__dict__"}:
                problems.append(f"{line}: {func.attr} in {where}")
        elif isinstance(node, ast.Attribute) and node.attr == "__dict__":
            problems.append(f"{line}: __dict__ in {where}")

    gate = next((n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == _GATE), None)
    if gate is None:
        return [*problems, f"no {_GATE} function"]
    bound = {
        target.id
        for node in ast.walk(gate)
        if isinstance(node, ast.Assign)
        and any(
            isinstance(sub, ast.Attribute) and sub.attr == "transport" for sub in ast.walk(node)
        )
        for element in node.targets
        for target in ast.walk(element)
        if isinstance(target, ast.Name)
    }
    sends, decides = [], []
    for node in ast.walk(gate):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if (isinstance(func, ast.Name) and func.id in bound) or (
            isinstance(func, ast.Attribute) and func.attr == "transport"
        ):
            sends.append(node.lineno)
        elif isinstance(func, ast.Attribute) and func.attr == "decide":
            decides.append(node.lineno)
    # A record that *dominates* the send: an unconditional statement of the gate's own
    # body. One nested in an ``if``, a ``try`` or an ``except`` runs on some paths only,
    # and a rule that accepted "a record somewhere above the send" passed a gate whose
    # only remaining record was inside a branch (measured: the first version of this
    # guard missed exactly that plant once the gate gained a conditional record).
    unconditional = [
        stmt.lineno
        for stmt in gate.body
        if isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Call)
        and isinstance(stmt.value.func, ast.Name)
        and stmt.value.func.id == "_record"
    ]
    top_level_sends = [
        stmt.lineno
        for stmt in gate.body
        if any(
            isinstance(sub, ast.Call) and getattr(sub, "lineno", 0) in sends
            for sub in ast.walk(stmt)
        )
        and isinstance(stmt, ast.Return)
    ]
    if len(sends) != 1:
        problems.append(f"the gate calls the transport {len(sends)} times, not once")
    elif len(top_level_sends) != 1:
        problems.append("the gate's send is not its own final, unconditional statement")
    elif not unconditional or max(unconditional) >= sends[0]:
        problems.append("no unconditional record precedes the send")
    elif not decides or min(decides) >= max(unconditional):
        problems.append("the gate records before it has decided")
    return problems


def test_llm_py_reaches_the_transport_only_through_the_gate() -> None:
    assert _ungated_transport_use(_LLM.read_text(encoding="utf-8")) == []


def test_the_transport_guard_fires_on_planted_sources() -> None:
    """Each bypass is planted into the real module's source, so the rest stays real."""
    real = _LLM.read_text(encoding="utf-8")
    send = '        payload = _send_gated(self, backend="ollama", body=body)\n'
    assert real.count(send) == 1
    lines = real.splitlines(keepends=True)
    # Found by content, not by layout, so a reformat of the gate cannot unhook the plants.
    (record,) = [ln for ln in lines if "_record(" in ln and '"policy"' in ln]
    (refusal,) = [ln for ln in lines if "_record(" in ln and '"destination"' in ln]
    planted = {
        "direct call": real.replace(
            send, '        payload = self.transport("u", body, self.timeout)\n'
        ),
        "aliased bound method": real.replace(
            send, '        go = self.transport\n        payload = go("u", body, 1.0)\n'
        ),
        "getattr": real.replace(
            send, '        payload = getattr(self, "trans" + "port")("u", body, 1.0)\n'
        ),
        "instance dict": real.replace(
            send, '        payload = self.__dict__["transport"]("u", body, 1.0)\n'
        ),
        "the shipped transport by name": real.replace(
            send, '        payload = _urllib_transport("u", body, 1.0)\n'
        ),
        "the shipped transport aliased": real.replace(
            send, '        wire = _urllib_transport\n        payload = wire("u", body, 1.0)\n'
        ),
        "the opener": real.replace(send, "        payload = _open(body, 1.0)\n"),
        "urlopen": real.replace(
            send, '        payload = urllib.request.urlopen("http://127.0.0.1")\n'
        ),
        "a second opener": real.replace(
            send, '        payload = urllib.request.build_opener().open("http://127.0.0.1")\n'
        ),
        "send before record": real.replace(record, "").replace(
            "    return transport(destination.url",
            "    sent = transport(destination.url(_ENDPOINTS[backend]), {}, timeout)\n"
            + record
            + "    return sent\n    return transport(destination.url",
        ),
        "no record at all": real.replace(record, "").replace(refusal, "        pass\n"),
        "gate removed": real.replace("def _send_gated(", "def _send_ungated("),
    }
    for label, source in planted.items():
        assert source != real, f"the plant for {label!r} did not apply"
        ast.parse(source)
        assert _ungated_transport_use(source), f"the guard missed: {label}"
