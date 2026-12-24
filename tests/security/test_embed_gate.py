# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""The embedder and the dashboard's Ollama probe, held to the model gate's posture.

``OllamaEmbedder`` is defined in ``agents/tools/llm.py`` and sends every request
through ``_send_gated`` under its own label, ``llm:embed`` (AGENTS.md §5, model
inference; DESIGN.md §11, 2026-12-23). ``tests/security/test_model_gate.py`` already
guards that module's transport and every construction site; this file adds what is
specific to embeddings:

* **Nothing is sent without a decision and a record.** No context, a policy that does
  not allow, an audit chain that cannot be written, a hostname, an undeclared or
  ungranted non-loopback address: a stub transport receives zero requests on each.
* **The record holds no embedding input.** Not the text, a digest of it, a vector, a
  length or a count: a batch of one and a batch of eight write the same reason.
* **One record per request, and requests are batched.** Twenty texts are three
  requests and three records, each written before its request.
* **The shipped transport goes direct.** Against loopback stubs, an environment proxy
  receives nothing and a redirect target receives nothing.
* **``rag/embeddings.py`` has no transport of its own**, by AST, proven on planted
  source.
* **The dashboard probe** dials a literal loopback address directly, sends and reads
  no body, follows no redirect, and its module starts exactly one process.

The only sockets opened are loopback: stub servers this file starts, and connects to
a port it has just closed.
"""

from __future__ import annotations

import ast
import dataclasses
import hashlib
import http.server
import ipaddress
import json
import socket
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any, ClassVar

import pytest

import agents.knowledge_base_agent as kba
import agents.tools.llm as llm
import rag.embeddings as embeddings
from agents.knowledge_base_agent import KnowledgeBaseAgent
from agents.policies.approval import PolicyEngine
from agents.policies.audit import AUDIT_FIELD_DELIMITER, AuditLogger
from agents.policies.bundle import DEFAULT_BUNDLE_PATH, load_bundle
from agents.policies.egress import EgressAllowlist, LabHost
from agents.policies.principal import Principal
from agents.tools.llm import (
    ACTION_CLASS,
    ACTION_LABEL,
    AUDIT_ACTION,
    EMBED_ACTION_LABEL,
    EMBED_AUDIT_ACTION,
    EMBED_REMOTE_ACTION_LABEL,
    MAX_EMBED_BATCH,
    MAX_EMBED_DIMENSIONS,
    MAX_EMBED_TEXT_CHARS,
    MAX_RESPONSE_BYTES,
    MODEL_PREFIX,
    REMOTE_ACTION_LABEL,
    ModelBlockedError,
    ModelContext,
    ModelGateError,
    OllamaEmbedder,
    OllamaGenerator,
    parse_reason,
)
from agents.tools.validation import ValidationError
from dashboard import ollama_service as svc
from scripts import rag_cli

pytestmark = pytest.mark.security

_REPO = Path(__file__).resolve().parents[2]
_EMBEDDINGS = _REPO / "rag" / "embeddings.py"
_PROBE = _REPO / "dashboard" / "ollama_service.py"

#: Planted in the embedding inputs. Neither they, nor a digest of them, may appear
#: anywhere in the audit chain.
_TEXT_MARK = "EMBED-MARKER-3b9d corpus passage about alice"
_QUERY_MARK = "QUERY-MARKER-c41e who signed in"


class _Stub:
    """A transport that counts what reaches it and answers the batch endpoint's shape."""

    def __init__(self, chain: Path | None = None, vector: list[Any] | None = None) -> None:
        self.calls: list[tuple[str, dict[str, Any], float]] = []
        self.records_at_send: list[int] = []
        self._chain = chain
        self._vector = vector if vector is not None else [0.25, -0.5, 1.0]

    def __call__(self, url: str, body: dict[str, object], timeout: float) -> dict[str, object]:
        self.calls.append((url, dict(body), timeout))
        if self._chain is not None:
            self.records_at_send.append(len(_records(self._chain)))
        inputs = body["input"]
        assert isinstance(inputs, list)
        # Each vector carries its text's position, so order can be checked end to end.
        return {
            "embeddings": [
                [float(len(self.calls)), float(i), *self._vector] for i in range(len(inputs))
            ]
        }


def _answer(payload: dict[str, object]) -> llm.Transport:
    def transport(url: str, body: dict[str, object], timeout: float) -> dict[str, object]:
        return payload

    return transport


class _Positional:
    """Answers one vector per input, whatever the inputs are."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any], float]] = []

    def __call__(self, url: str, body: dict[str, object], timeout: float) -> dict[str, object]:
        self.calls.append((url, dict(body), timeout))
        inputs = body["input"]
        assert isinstance(inputs, list)
        return {"embeddings": [[1.0, 2.0, 3.0] for _ in inputs]}


def _records(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]


def _context(tmp_path: Path, engine: PolicyEngine | None = None) -> ModelContext:
    return ModelContext(
        engine=engine if engine is not None else PolicyEngine(),
        audit=AuditLogger(tmp_path / "audit.log"),
        principal=Principal("embed-test", "alice"),
    )


# ------------------------------------------------------------------- the label
def test_embeddings_have_their_own_label_under_the_same_class() -> None:
    """Separately deniable and separately counted; one class, so one re-gate stops both."""
    assert EMBED_ACTION_LABEL == "llm:embed"
    assert len({EMBED_ACTION_LABEL, ACTION_LABEL}) == 2
    assert EMBED_AUDIT_ACTION == "model:llm:embed" == f"{MODEL_PREFIX}{EMBED_ACTION_LABEL}"
    assert EMBED_AUDIT_ACTION != AUDIT_ACTION
    assert EMBED_REMOTE_ACTION_LABEL == "llm:embed-remote"
    assert len({EMBED_REMOTE_ACTION_LABEL, REMOTE_ACTION_LABEL}) == 2
    assert AUDIT_FIELD_DELIMITER not in EMBED_AUDIT_ACTION
    shipped = load_bundle(DEFAULT_BUNDLE_PATH)
    assert shipped.decide(action_class=ACTION_CLASS, label=EMBED_ACTION_LABEL).decision == "allow"
    assert (
        shipped.decide(action_class="external_network", label=EMBED_REMOTE_ACTION_LABEL).decision
        == "require_approval"
    )
    bundle = json.loads(DEFAULT_BUNDLE_PATH.read_text(encoding="utf-8"))
    assert bundle["allow"] == [] and bundle["deny"] == []


def test_the_gate_refuses_an_operation_it_does_not_know(tmp_path: Path) -> None:
    """A caller cannot mint a label no deny-list entry names."""
    stub = _Positional()
    embedder = OllamaEmbedder(context=_context(tmp_path), transport=stub)
    forged = llm._Operation("llm:other", "llm:other-remote", {"ollama": "/api/embed"})
    with pytest.raises(ModelGateError, match="unknown model operation"):
        llm._send_gated(embedder, backend="ollama", body={"input": ["x"]}, operation=forged)
    # Equal by value is not enough: the two shipped operations are matched by identity.
    twin = llm._Operation(EMBED_ACTION_LABEL, EMBED_REMOTE_ACTION_LABEL, {"ollama": "/api/pull"})
    with pytest.raises(ModelGateError, match="unknown model operation"):
        llm._send_gated(embedder, backend="ollama", body={"input": ["x"]}, operation=twin)
    with pytest.raises(ModelGateError, match="unknown model backend"):
        llm._send_gated(embedder, backend="llamacpp", body={"input": ["x"]}, operation=llm._EMBED)
    assert stub.calls == []


# -------------------------------------------------- behaviour: the allowed request
def test_an_allowed_request_is_recorded_before_it_is_sent(tmp_path: Path) -> None:
    context = _context(tmp_path)
    stub = _Stub(context.audit.path)
    out = OllamaEmbedder(context=context, transport=stub).embed([_TEXT_MARK, _QUERY_MARK])
    assert [vector[1:] for vector in out] == [[0.0, 0.25, -0.5, 1.0], [1.0, 0.25, -0.5, 1.0]]
    assert len(stub.calls) == 1
    assert stub.records_at_send == [1], "the request left before its record was written"
    url, body, _ = stub.calls[0]
    assert url == "http://127.0.0.1:11434/api/embed"
    assert body == {"model": "nomic-embed-text", "input": [_TEXT_MARK, _QUERY_MARK]}
    (record,) = _records(context.audit.path)
    assert record["actor"] == "embed-test/alice"
    assert record["action"] == "model:llm:embed"
    assert record["action_class"] == "model_inference"
    assert record["decision"] == "allow"
    fields = parse_reason(record["reason"])
    assert fields == {
        "backend": "ollama",
        "model": "nomic-embed-text",
        "dest": "127.0.0.1:11434",
        "endpoint": "/api/embed",
        "gate": "policy",
    }
    assert context.audit.verify()


def test_requests_are_batched_and_each_has_its_own_record(tmp_path: Path) -> None:
    """Twenty texts: three requests, three records, order preserved, nothing dropped."""
    context = _context(tmp_path)
    stub = _Stub(context.audit.path)
    texts = [f"text {i}" for i in range(20)]
    out = OllamaEmbedder(context=context, transport=stub).embed(texts)
    assert MAX_EMBED_BATCH == 8
    assert [len(call[1]["input"]) for call in stub.calls] == [8, 8, 4]
    assert [text for call in stub.calls for text in call[1]["input"]] == texts
    assert stub.records_at_send == [1, 2, 3], "a request left before its own record"
    assert [(vector[0], vector[1]) for vector in out] == [
        (float(batch + 1), float(i)) for batch, size in enumerate([8, 8, 4]) for i in range(size)
    ]
    records = _records(context.audit.path)
    assert [r["action"] for r in records] == ["model:llm:embed"] * 3
    assert [r["decision"] for r in records] == ["allow"] * 3


def test_no_texts_send_nothing_and_record_nothing(tmp_path: Path) -> None:
    context = _context(tmp_path)
    stub = _Stub()
    assert OllamaEmbedder(context=context, transport=stub).embed([]) == []
    assert stub.calls == [] and _records(context.audit.path) == []


def test_the_record_holds_no_input_no_vector_and_no_count(tmp_path: Path) -> None:
    """Not the text, not a digest of it, not a vector, not a length, not a count."""
    one, eight = _context(tmp_path / "one"), _context(tmp_path / "eight")
    OllamaEmbedder(context=one, transport=_Stub()).embed([_TEXT_MARK])
    OllamaEmbedder(context=eight, transport=_Stub()).embed([_TEXT_MARK, _QUERY_MARK] * 4)
    for context in (one, eight):
        chain = context.audit.path.read_text(encoding="utf-8")
        for text in (_TEXT_MARK, _QUERY_MARK):
            assert text not in chain
            assert text.split()[0] not in chain
            for digest in (hashlib.sha256, hashlib.sha1, hashlib.md5):
                assert digest(text.encode()).hexdigest() not in chain
        assert "0.25" not in chain and "-0.5" not in chain, "a vector element in the chain"
    (single,), (batch,) = _records(one.audit.path), _records(eight.audit.path)
    assert single["reason"] == batch["reason"], "the record depends on how many texts were sent"
    assert set(parse_reason(single["reason"])) == {"backend", "model", "dest", "endpoint", "gate"}


# ------------------------------------------- behaviour: nothing sent, fail closed
def test_an_embedder_cannot_be_built_without_a_context(tmp_path: Path) -> None:
    with pytest.raises(TypeError):
        OllamaEmbedder(transport=_Stub())  # type: ignore[call-arg]
    with pytest.raises(TypeError):
        OllamaEmbedder(_context(tmp_path))  # type: ignore[call-arg]
    for bad in (None, "context", PolicyEngine(), {"engine": PolicyEngine()}):
        with pytest.raises(ModelGateError):
            OllamaEmbedder(context=bad, transport=_Stub())  # type: ignore[arg-type]


def test_a_request_with_no_context_sends_nothing(tmp_path: Path) -> None:
    """The dataclass is mutable, so the check is at egress and not only at construction."""
    stub = _Stub()
    embedder = OllamaEmbedder(context=_context(tmp_path), transport=stub)
    embedder.context = None  # type: ignore[assignment]
    with pytest.raises(ModelGateError, match="no policy context"):
        embedder.embed([_TEXT_MARK])
    assert stub.calls == []


def test_the_embed_label_is_its_own_kill_switch(tmp_path: Path) -> None:
    """Deny ``llm:embed``: embeddings stop, recorded, and text generation still runs."""
    context = _context(tmp_path, PolicyEngine(deny=[EMBED_ACTION_LABEL]))
    stub = _Stub()
    with pytest.raises(ModelBlockedError, match="deny"):
        OllamaEmbedder(context=context, transport=stub).embed([_TEXT_MARK])
    assert stub.calls == []
    (record,) = _records(context.audit.path)
    assert record["action"] == "model:llm:embed" and record["decision"] == "deny"
    assert parse_reason(record["reason"])["gate"] == "policy"
    assert _TEXT_MARK not in context.audit.path.read_text(encoding="utf-8")
    sent: list[str] = []

    def generation(url: str, body: dict[str, object], timeout: float) -> dict[str, object]:
        sent.append(url)
        return {"response": "ok"}

    OllamaGenerator(context=context, transport=generation).generate("facts")
    assert sent == ["http://127.0.0.1:11434/api/generate"]


def test_denying_text_generation_does_not_stop_embeddings(tmp_path: Path) -> None:
    """The other direction: the labels are separate, so the counts are too."""
    context = _context(tmp_path, PolicyEngine(deny=[ACTION_LABEL]))
    stub = _Stub()
    OllamaEmbedder(context=context, transport=stub).embed([_TEXT_MARK])
    assert len(stub.calls) == 1
    with pytest.raises(ModelBlockedError):
        OllamaGenerator(context=context, transport=_Positional()).generate("facts")
    assert [(r["action"], r["decision"]) for r in _records(context.audit.path)] == [
        ("model:llm:embed", "allow"),
        ("model:llm:generate", "deny"),
    ]


@pytest.mark.parametrize("decision", ["deny", "require_approval"])
def test_a_re_gated_class_stops_embeddings_too(decision: str, tmp_path: Path) -> None:
    engine = PolicyEngine(policy={"model_inference": decision})  # type: ignore[dict-item]
    context = _context(tmp_path, engine)
    stub = _Stub()
    with pytest.raises(ModelBlockedError):
        OllamaEmbedder(context=context, transport=stub).embed([_TEXT_MARK])
    assert stub.calls == []
    (record,) = _records(context.audit.path)
    assert record["decision"] == decision and record["action"] == "model:llm:embed"


def test_a_deny_list_in_a_bundle_file_stops_the_whole_run(tmp_path: Path) -> None:
    """Through the operator's real path: twenty texts, zero requests, one record."""
    bundle = json.loads(DEFAULT_BUNDLE_PATH.read_text(encoding="utf-8"))
    bundle["deny"] = [EMBED_ACTION_LABEL]
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps(bundle), encoding="utf-8")
    context = ModelContext.open(
        principal=Principal("embed-test"), audit_path=tmp_path / "audit.log", policy_path=policy
    )
    stub = _Stub()
    with pytest.raises(ModelBlockedError):
        OllamaEmbedder(context=context, transport=stub).embed(["a"] * 20)
    assert stub.calls == []
    assert len(_records(context.audit.path)) == 1, "the run stopped at the first refusal"


def test_an_unwritable_audit_chain_sends_nothing(tmp_path: Path) -> None:
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("x", encoding="utf-8")
    context = ModelContext(
        engine=PolicyEngine(),
        audit=AuditLogger(blocker / "audit.log"),
        principal=Principal("embed-test"),
    )
    stub = _Stub()
    with pytest.raises(ModelGateError, match="could not record"):
        OllamaEmbedder(context=context, transport=stub).embed([_TEXT_MARK])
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
        OllamaEmbedder(context=context, transport=stub).embed([_TEXT_MARK])
    assert stub.calls == []


def test_a_chain_that_fails_mid_run_stops_the_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The second batch's record fails: one request was sent, the second never is."""
    context = _context(tmp_path)
    real, seen = context.audit.record, []

    def flaky(**kwargs: Any) -> Any:
        seen.append(kwargs["action"])
        if len(seen) > 1:
            raise OSError("disk full")
        return real(**kwargs)

    monkeypatch.setattr(context.audit, "record", flaky)
    stub = _Stub()
    with pytest.raises(ModelGateError, match="could not record"):
        OllamaEmbedder(context=context, transport=stub).embed(["a"] * 20)
    assert len(stub.calls) == 1 and len(seen) == 2


# -------------------------------------------------------------- the destination
_REFUSED_HOSTS = [
    "http://localhost:11434",
    "http://LOCALHOST:11434",
    "http://kb.example.invalid:11434",
    "http://evil.example.com:11434",
    "http://0.0.0.0:11434",
    "http://[::]:11434",
    "http://[::ffff:127.0.0.1]:11434",
    "http://169.254.169.254:11434",
    "http://127.0.0.2:11434",
    "http://203.0.113.9:11434",
    "http://2130706433:11434",
    "http://127.1:11434",
    "http://127.0.0.1@203.0.113.9:11434",
    "http://operator@127.0.0.1:11434",
    "http://127.0.0.1:11434/proxy",
    "http://127.0.0.1:11434?x=1",
    "http://127.0.0.1:0",
    "http://127.0.0.1:70000",
    "ftp://127.0.0.1:11434",
    "127.0.0.1:11434",
    "",
]


@pytest.mark.parametrize("host", _REFUSED_HOSTS)
def test_a_refused_destination_is_refused_at_construction(host: str, tmp_path: Path) -> None:
    with pytest.raises(ModelGateError):
        OllamaEmbedder(context=_context(tmp_path), host=host, transport=_Stub())


@pytest.mark.parametrize("host", _REFUSED_HOSTS)
def test_a_destination_swapped_after_construction_is_refused_and_recorded(
    host: str, tmp_path: Path
) -> None:
    """The old check ran in ``__post_init__`` only. Now: zero requests, one ``deny`` record."""
    context = _context(tmp_path)
    stub = _Stub()
    embedder = OllamaEmbedder(context=context, transport=stub)
    embedder.host = host
    with pytest.raises(ModelGateError):
        embedder.embed([_TEXT_MARK])
    assert stub.calls == []
    (record,) = _records(context.audit.path)
    fields = parse_reason(record["reason"])
    assert record["action"] == "model:llm:embed"
    assert record["decision"] == "deny" and fields["gate"] == "destination"
    chain = context.audit.path.read_text(encoding="utf-8")
    for fragment in ("localhost", "LOCALHOST", "example", "operator@", "/proxy"):
        assert fragment not in chain


@pytest.mark.parametrize(
    ("host", "url"),
    [
        ("http://127.0.0.1:11434", "http://127.0.0.1:11434/api/embed"),
        ("http://127.0.0.1:11434/", "http://127.0.0.1:11434/api/embed"),
        ("http://[::1]:11434", "http://[::1]:11434/api/embed"),
        ("http://[0:0:0:0:0:0:0:1]:11434", "http://[::1]:11434/api/embed"),
    ],
)
def test_loopback_literals_are_allowed_and_the_url_is_rebuilt(
    host: str, url: str, tmp_path: Path
) -> None:
    stub = _Stub()
    OllamaEmbedder(context=_context(tmp_path), host=host, transport=stub).embed(["x"])
    assert [call[0] for call in stub.calls] == [url]


def test_no_field_widens_the_destination_and_localhost_is_gone(tmp_path: Path) -> None:
    """``allowed_hosts`` was a caller-supplied field whose default named ``localhost``."""
    names = {f.name for f in dataclasses.fields(OllamaEmbedder)}
    assert names == {"context", "host", "model", "timeout", "transport"}
    with pytest.raises(TypeError):
        OllamaEmbedder(  # type: ignore[call-arg]
            context=_context(tmp_path),
            host="http://203.0.113.9:11434",
            allowed_hosts=frozenset({"203.0.113.9"}),
        )
    for module in (embeddings, llm):
        assert not hasattr(module, "DEFAULT_ALLOWED_HOSTS")
    assert embeddings.OllamaEmbedder is llm.OllamaEmbedder, "a second embedder class"
    # The default host is a literal, not an environment read: no variable moves it.
    assert OllamaEmbedder(context=_context(tmp_path), transport=_Stub()).host == llm.DEFAULT_HOST


def test_the_host_default_ignores_the_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OLLAMA_HOST", "http://203.0.113.9:11434")
    stub = _Stub()
    OllamaEmbedder(context=_context(tmp_path), transport=stub).embed(["x"])
    assert [call[0] for call in stub.calls] == ["http://127.0.0.1:11434/api/embed"]


def test_a_non_loopback_host_needs_a_declaration_and_its_own_grant(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two controls, neither sufficient alone, and generation's grant is not this one."""
    lab = "http://192.0.2.10:11434"  # RFC 5737 documentation address; never dialled
    assert len(EgressAllowlist.load()) == 0
    with pytest.raises(ModelGateError, match="not a declared lab host"):
        OllamaEmbedder(context=_context(tmp_path), host=lab, transport=_Stub())

    # A grant with no declaration: still refused at the destination.
    granted = PolicyEngine(allow=[EMBED_REMOTE_ACTION_LABEL])
    stub = _Stub()
    embedder = OllamaEmbedder(context=_context(tmp_path / "grant-only", granted), transport=stub)
    embedder.host = lab
    with pytest.raises(ModelGateError, match="not a declared lab host"):
        embedder.embed([_TEXT_MARK])
    assert stub.calls == []

    declared = EgressAllowlist(
        [LabHost(ipaddress.ip_address("192.0.2.10"), 11434, "test: declared lab model host")]
    )
    monkeypatch.setattr(llm, "_declared_lab_hosts", lambda: declared)

    # A declaration with no grant: held, recorded, and nothing is sent.
    ungranted = _context(tmp_path / "declared-only")
    with pytest.raises(ModelBlockedError, match="llm:embed-remote"):
        OllamaEmbedder(context=ungranted, host=lab, transport=stub).embed([_TEXT_MARK])
    assert stub.calls == []
    (held,) = _records(ungranted.audit.path)
    assert held["decision"] == "require_approval" and held["action"] == "model:llm:embed"
    assert parse_reason(held["reason"])["gate"] == "egress"
    assert parse_reason(held["reason"])["dest"] == "192.0.2.10:11434"

    # The grant written for remote text generation does not send corpus text off the node.
    generation_only = _context(tmp_path / "wrong-grant", PolicyEngine(allow=[REMOTE_ACTION_LABEL]))
    with pytest.raises(ModelBlockedError, match="llm:embed-remote"):
        OllamaEmbedder(context=generation_only, host=lab, transport=stub).embed([_TEXT_MARK])
    assert stub.calls == []

    # Both: sent, and recorded once.
    context = _context(tmp_path / "both", granted)
    OllamaEmbedder(context=context, host=lab, transport=stub).embed(["x"])
    assert [call[0] for call in stub.calls] == ["http://192.0.2.10:11434/api/embed"]
    (sent,) = _records(context.audit.path)
    assert sent["decision"] == "allow" and parse_reason(sent["reason"])["gate"] == "policy"

    # The grant does not override the kill switch.
    killed = _context(
        tmp_path / "killed",
        PolicyEngine(allow=[EMBED_REMOTE_ACTION_LABEL], deny=[EMBED_ACTION_LABEL]),
    )
    with pytest.raises(ModelBlockedError):
        OllamaEmbedder(context=killed, host=lab, transport=stub).embed(["x"])
    assert len(stub.calls) == 1


@pytest.mark.parametrize("model", ["", "a|b", "a b", "a;b", "a\nb", "x" * 129])
def test_a_model_name_outside_the_alphabet_is_refused(model: str, tmp_path: Path) -> None:
    context = _context(tmp_path)
    with pytest.raises(ModelGateError):
        OllamaEmbedder(context=context, model=model, transport=_Stub())
    stub = _Stub()
    embedder = OllamaEmbedder(context=context, transport=stub)
    embedder.model = model
    with pytest.raises(ModelGateError):
        embedder.embed([_TEXT_MARK])
    assert stub.calls == [] and _records(context.audit.path) == []


@pytest.mark.parametrize("timeout", [0, -1, float("nan"), float("inf"), True, "30", None])
def test_a_timeout_that_is_not_a_positive_number_is_refused(
    timeout: object, tmp_path: Path
) -> None:
    with pytest.raises(ModelGateError):
        OllamaEmbedder(context=_context(tmp_path), timeout=timeout, transport=_Stub())  # type: ignore[arg-type]


# ------------------------------------------------------ inputs and the response
def test_every_input_is_validated_before_the_first_request(tmp_path: Path) -> None:
    """A bad text in the third batch must not leave two batches already sent."""
    context = _context(tmp_path)
    stub = _Stub()
    embedder = OllamaEmbedder(context=context, transport=stub)
    for bad in (
        ["ok"] * 17 + [7],
        ["ok"] * 17 + [None],
        ["ok"] * 17 + ["x" * (MAX_EMBED_TEXT_CHARS + 1)],
        "one string, not a sequence of them",
    ):
        with pytest.raises(ValidationError):
            embedder.embed(bad)  # type: ignore[arg-type]
    assert stub.calls == [] and _records(context.audit.path) == []
    embedder.embed(["x" * MAX_EMBED_TEXT_CHARS])
    assert len(stub.calls) == 1


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"embeddings": None},
        {"embeddings": []},
        {"embeddings": [[1.0, 2.0]]},  # one vector for two inputs
        {"embeddings": [[1.0], [1.0], [1.0]]},  # three for two
        {"embeddings": [[1.0, 2.0], []]},
        {"embeddings": [[1.0, 2.0], [1.0]]},  # ragged
        {"embeddings": [[1.0, 2.0], "ab"]},
        {"embeddings": [[1.0, 2.0], [1.0, "2"]]},
        {"embeddings": [[1.0, 2.0], [1.0, True]]},
        {"embeddings": [[1.0, 2.0], [1.0, None]]},
        {"embeddings": [[1.0, 2.0], [1.0, float("nan")]]},
        {"embeddings": [[1.0, 2.0], [1.0, float("inf")]]},
        {"embeddings": [[0.0] * (MAX_EMBED_DIMENSIONS + 1)] * 2},
        {"embedding": [1.0, 2.0]},  # the single-input endpoint's shape
    ],
)
def test_a_malformed_response_fails_closed(payload: dict[str, object], tmp_path: Path) -> None:
    """Never a partial result and never a zero vector."""
    embedder = OllamaEmbedder(context=_context(tmp_path), transport=_answer(payload))
    with pytest.raises(ValidationError):
        embedder.embed(["a", "b"])


def test_dimensions_must_agree_across_batches(tmp_path: Path) -> None:
    sizes = iter([3, 4])

    def transport(url: str, body: dict[str, object], timeout: float) -> dict[str, object]:
        width = next(sizes)
        inputs = body["input"]
        assert isinstance(inputs, list)
        return {"embeddings": [[1.0] * width for _ in inputs]}

    embedder = OllamaEmbedder(context=_context(tmp_path), transport=transport)
    with pytest.raises(ValidationError, match="differing dimensions"):
        embedder.embed(["x"] * (MAX_EMBED_BATCH + 1))


def test_integers_are_accepted_as_vector_elements(tmp_path: Path) -> None:
    embedder = OllamaEmbedder(
        context=_context(tmp_path), transport=_answer({"embeddings": [[1, 0, -2]]})
    )
    assert embedder.embed(["x"]) == [[1.0, 0.0, -2.0]]


# ------------------------------------- the shipped transport, against loopback stubs
class _Server(http.server.BaseHTTPRequestHandler):
    """A loopback stand-in for a model server, a proxy, or a redirect target."""

    hits: ClassVar[dict[int, list[tuple[str, str, bytes]]]] = {}
    answers: ClassVar[dict[int, tuple[int, dict[str, str], bytes]]] = {}

    def _handle(self) -> None:
        port = int(self.connection.getsockname()[1])
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.hits.setdefault(port, []).append((self.command, self.path, body))
        status, headers, payload = self.answers.get(port, (200, {}, b"{}"))
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        if "Content-Length" not in headers:
            self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST = _handle

    def log_message(self, format: str, *args: object) -> None:
        """Quiet: the default writes every request to stderr."""


@pytest.fixture
def servers() -> Iterator[list[http.server.ThreadingHTTPServer]]:
    """Two loopback listeners on ports the kernel chose. Shut down after the test."""
    started = []
    for _ in range(2):
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Server)
        # A short poll, so shutdown() returns at once instead of after the default 0.5 s.
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        started.append(server)
    yield started
    for server in started:
        server.shutdown()
        server.server_close()
        _Server.hits.pop(server.server_port, None)
        _Server.answers.pop(server.server_port, None)


def _hits(server: http.server.ThreadingHTTPServer) -> list[tuple[str, str, bytes]]:
    return _Server.hits.get(server.server_port, [])


def _embeddings_body(count: int) -> bytes:
    return json.dumps({"embeddings": [[0.5, 0.25]] * count}).encode()


def test_the_shipped_transport_reaches_the_model_and_nothing_else(
    servers: list[http.server.ThreadingHTTPServer],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The control for the two tests below: the stubs do receive what is sent to them."""
    model, other = servers
    _Server.answers[model.server_port] = (200, {}, _embeddings_body(2))
    for name in ("http_proxy", "HTTP_PROXY", "https_proxy", "ALL_PROXY", "no_proxy", "NO_PROXY"):
        monkeypatch.delenv(name, raising=False)
    context = _context(tmp_path)
    embedder = OllamaEmbedder(context=context, host=f"http://127.0.0.1:{model.server_port}")
    assert embedder.embed(["a", "b"]) == [[0.5, 0.25], [0.5, 0.25]]
    ((method, path, body),) = _hits(model)
    assert (method, path) == ("POST", "/api/embed")
    assert json.loads(body) == {"model": "nomic-embed-text", "input": ["a", "b"]}
    assert _hits(other) == []
    assert len(_records(context.audit.path)) == 1


def test_an_environment_proxy_receives_nothing(
    servers: list[http.server.ThreadingHTTPServer],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``urlopen`` would have sent the corpus text to ``http_proxy`` (measured for generation)."""
    model, proxy = servers
    _Server.answers[model.server_port] = (200, {}, _embeddings_body(1))
    for name in ("http_proxy", "HTTP_PROXY", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(name, f"http://127.0.0.1:{proxy.server_port}")
    monkeypatch.setenv("no_proxy", "")  # an empty lowercase value overrides NO_PROXY
    monkeypatch.setenv("NO_PROXY", "")
    embedder = OllamaEmbedder(
        context=_context(tmp_path), host=f"http://127.0.0.1:{model.server_port}"
    )
    assert embedder.embed([_TEXT_MARK]) == [[0.5, 0.25]]
    assert _hits(proxy) == [], "the embedding input went to the environment's proxy"
    ((_, path, _),) = _hits(model)
    assert path == "/api/embed", "an absolute-form target means the request was proxied"


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_a_redirect_is_refused_and_its_target_receives_nothing(
    status: int,
    servers: list[http.server.ThreadingHTTPServer],
    tmp_path: Path,
) -> None:
    """The one request is to the checked address; the place it points at gets none."""
    model, target = servers
    location = f"http://127.0.0.1:{target.server_port}/api/embed"
    _Server.answers[model.server_port] = (status, {"Location": location}, _embeddings_body(1))
    _Server.answers[target.server_port] = (200, {}, _embeddings_body(1))
    embedder = OllamaEmbedder(
        context=_context(tmp_path), host=f"http://127.0.0.1:{model.server_port}"
    )
    with pytest.raises(ValidationError, match=f"refusing HTTP {status} redirect"):
        embedder.embed([_TEXT_MARK])
    assert len(_hits(model)) == 1
    assert _hits(target) == [], "the redirect was followed"


def test_a_response_over_the_bound_is_refused(
    servers: list[http.server.ThreadingHTTPServer], tmp_path: Path
) -> None:
    model, _ = servers
    oversized = b'{"embeddings": [[' + b"0," * MAX_RESPONSE_BYTES + b"0]]}"
    _Server.answers[model.server_port] = (200, {}, oversized)
    embedder = OllamaEmbedder(
        context=_context(tmp_path), host=f"http://127.0.0.1:{model.server_port}"
    )
    with pytest.raises(ValidationError, match="exceeds"):
        embedder.embed(["x"])


def test_a_truncated_response_is_refused(
    servers: list[http.server.ThreadingHTTPServer], tmp_path: Path
) -> None:
    model, _ = servers
    body = _embeddings_body(1)
    _Server.answers[model.server_port] = (200, {"Content-Length": str(len(body) + 50)}, body)
    embedder = OllamaEmbedder(
        context=_context(tmp_path),
        host=f"http://127.0.0.1:{model.server_port}",
        timeout=0.5,
    )
    with pytest.raises(ValidationError):
        embedder.embed(["x"])


def _closed_loopback_port() -> int:
    """A loopback port nothing listens on: a connect is refused at once."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def test_an_unreachable_server_fails_closed_after_the_record(tmp_path: Path) -> None:
    context = _context(tmp_path)
    embedder = OllamaEmbedder(
        context=context, host=f"http://127.0.0.1:{_closed_loopback_port()}", timeout=2.0
    )
    with pytest.raises(ValidationError, match="model request failed"):
        embedder.embed(["x"])
    # The record says the request was decided, not that the server answered.
    assert [r["decision"] for r in _records(context.audit.path)] == ["allow"]


# ----------------------------------------------------------------- the callers
def _corpus(tmp_path: Path) -> Path:
    corpus = tmp_path / "corpus"
    corpus.mkdir()
    (corpus / "zt.md").write_text(f"zero trust segmentation {_TEXT_MARK}", encoding="utf-8")
    (corpus / "ids.md").write_text("suricata ids tuning for the lab", encoding="utf-8")
    return corpus


def _cli_transport(monkeypatch: pytest.MonkeyPatch, transport: llm.Transport) -> None:
    """Give the CLI's embedder a stub transport. Everything else is the shipped path."""
    real = rag_cli.OllamaEmbedder
    monkeypatch.setattr(
        rag_cli, "OllamaEmbedder", lambda **kwargs: real(transport=transport, **kwargs)
    )


def test_the_rag_cli_supplies_a_context_and_an_explicit_caller(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("USER", "ambient-user")
    monkeypatch.setenv("LOGNAME", "ambient-user")
    stub = _Positional()
    _cli_transport(monkeypatch, stub)
    chain = tmp_path / "chain" / "audit.log"
    code = rag_cli.main(
        [
            "--corpus",
            str(_corpus(tmp_path)),
            "--query",
            _QUERY_MARK,
            "--audit",
            str(chain),
            "--caller",
            "alice",
        ]
    )
    assert code == 0 and "zt.md" in capsys.readouterr().out
    records = _records(chain)
    # One request for the two chunks, one for the query.
    assert [(r["actor"], r["action"], r["decision"]) for r in records] == [
        ("rag-cli/alice", "model:llm:embed", "allow")
    ] * 2
    assert [call[1]["input"] for call in stub.calls][1] == [_QUERY_MARK]
    text = chain.read_text(encoding="utf-8")
    for leaked in ("ambient-user", _TEXT_MARK, _QUERY_MARK, "zero trust", "zt.md"):
        assert leaked not in text


def test_the_rag_cli_with_no_caller_records_the_component_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("USER", "ambient-user")
    _cli_transport(monkeypatch, _Positional())
    chain = tmp_path / "audit.log"
    assert (
        rag_cli.main(["--corpus", str(_corpus(tmp_path)), "--query", "q", "--audit", str(chain)])
        == 0
    )
    assert {r["actor"] for r in _records(chain)} == {"rag-cli"}


def test_the_rag_cli_refuses_a_caller_that_is_not_audit_safe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    stub = _Positional()
    _cli_transport(monkeypatch, stub)
    chain = tmp_path / "audit.log"
    code = rag_cli.main(
        [
            *("--corpus", str(_corpus(tmp_path)), "--query", "q"),
            *("--audit", str(chain), "--caller", "a|b"),
        ]
    )
    assert code == 2 and "error" in capsys.readouterr().err
    assert stub.calls == [] and not chain.exists()


def test_the_rag_cli_stops_on_a_denied_policy_and_records_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    bundle = json.loads(DEFAULT_BUNDLE_PATH.read_text(encoding="utf-8"))
    bundle["deny"] = [EMBED_ACTION_LABEL]
    policy = tmp_path / "policy.json"
    policy.write_text(json.dumps(bundle), encoding="utf-8")
    stub = _Positional()
    _cli_transport(monkeypatch, stub)
    chain = tmp_path / "audit.log"
    code = rag_cli.main(
        [
            *("--corpus", str(_corpus(tmp_path)), "--query", "q"),
            *("--audit", str(chain), "--policy", str(policy)),
        ]
    )
    assert code == 2 and "blocked by policy" in capsys.readouterr().err
    assert stub.calls == []
    assert [r["decision"] for r in _records(chain)] == ["deny"]


def test_the_rag_cli_stops_when_the_bundle_or_the_chain_is_unusable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stub = _Positional()
    _cli_transport(monkeypatch, stub)
    corpus = str(_corpus(tmp_path))
    absent = ["--policy", str(tmp_path / "absent.json")]
    assert rag_cli.main(["--corpus", corpus, "--query", "q", *absent]) == 2
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("x", encoding="utf-8")
    unwritable = ["--audit", str(blocker / "audit.log")]
    assert rag_cli.main(["--corpus", corpus, "--query", "q", *unwritable]) == 2
    assert stub.calls == []


def test_the_rag_cli_offline_builds_no_context_and_writes_no_chain(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No model is called, so there is nothing to decide or record."""
    monkeypatch.setattr(rag_cli, "DEFAULT_AUDIT", tmp_path / "default" / "audit.log")
    monkeypatch.setattr(rag_cli, "OllamaEmbedder", None)  # would raise if it were built
    code = rag_cli.main(["--corpus", str(_corpus(tmp_path)), "--query", "q", "--offline"])
    assert code == 0 and not (tmp_path / "default").exists()


def test_build_index_without_a_context_sends_nothing(tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="needs a model context"):
        rag_cli.build_index(_corpus(tmp_path), offline=False, model="nomic-embed-text")


def _kb(tmp_path: Path) -> Path:
    root = tmp_path / "kb"
    root.mkdir()
    (root / "mitre.md").write_text("mitre attack credential access brute force", encoding="utf-8")
    (root / "owasp.md").write_text("owasp injection and broken access control", encoding="utf-8")
    return root


def _kb_transport(monkeypatch: pytest.MonkeyPatch, transport: llm.Transport) -> None:
    real = kba.OllamaEmbedder
    monkeypatch.setattr(kba, "OllamaEmbedder", lambda **kwargs: real(transport=transport, **kwargs))


def test_a_semantic_agent_needs_an_embedder_or_a_context(tmp_path: Path) -> None:
    """It used to build ``OllamaEmbedder()`` with no policy, no record and no caller."""
    with pytest.raises(ValidationError, match="model_context"):
        KnowledgeBaseAgent(_kb(tmp_path), mode="semantic")
    with pytest.raises(ValidationError):
        KnowledgeBaseAgent(tmp_path, mode="semantic", model_context="ctx")  # type: ignore[arg-type]
    # Lexical mode calls no model and needs none.
    assert KnowledgeBaseAgent(tmp_path).model_context is None


@pytest.mark.parametrize("method", ["retrieve", "cite"])
def test_a_semantic_agent_records_under_the_callers_context(
    method: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def transport(url: str, body: dict[str, object], timeout: float) -> dict[str, object]:
        inputs = body["input"]
        assert isinstance(inputs, list)
        return {"embeddings": [[float(t.count("mitre")), 1.0] for t in inputs]}

    _kb_transport(monkeypatch, transport)
    context = _context(tmp_path)
    agent = KnowledgeBaseAgent(_kb(tmp_path), mode="semantic", model_context=context)
    assert getattr(agent, method)("mitre brute force", k=1)
    records = _records(context.audit.path)
    assert [(r["actor"], r["action"], r["decision"]) for r in records] == [
        ("embed-test/alice", "model:llm:embed", "allow")
    ]
    assert "brute force" not in context.audit.path.read_text(encoding="utf-8")


@pytest.mark.parametrize("method", ["retrieve", "cite"])
def test_a_denied_semantic_agent_falls_back_to_lexical_and_sends_nothing(
    method: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stub = _Positional()
    _kb_transport(monkeypatch, stub)
    context = _context(tmp_path, PolicyEngine(deny=[EMBED_ACTION_LABEL]))
    agent = KnowledgeBaseAgent(_kb(tmp_path), mode="semantic", model_context=context)
    found = getattr(agent, method)("mitre brute force", k=1)
    assert found and found[0].source == "mitre.md", "the lexical fallback did not answer"
    assert stub.calls == []
    assert [r["decision"] for r in _records(context.audit.path)] == ["deny"]


def test_a_semantic_agent_whose_context_was_removed_sends_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    stub = _Positional()
    _kb_transport(monkeypatch, stub)
    agent = KnowledgeBaseAgent(_kb(tmp_path), mode="semantic", model_context=_context(tmp_path))
    agent.model_context = None
    assert agent.retrieve("mitre brute force", k=1)[0].source == "mitre.md"
    assert stub.calls == []


# ------------------------------------------- rag/embeddings.py: no transport of its own
_WIRE_MODULES = frozenset({"urllib", "http", "socket", "ssl", "requests", "httpx", "subprocess"})
_LLM_MODULE = "agents.tools.llm"


def _own_transport(source: str) -> list[str]:
    """Everything that would give ``rag/embeddings.py`` a way to the wire of its own.

    The module is a re-export. Any import but ``__future__`` and ``agents.tools.llm``,
    any function or class definition, any call, and any attribute access is reported:
    a module that defines nothing and calls nothing cannot send.
    """
    tree = ast.parse(source)
    problems: list[str] = []
    for node in ast.walk(tree):
        line = getattr(node, "lineno", 0)
        if isinstance(node, ast.Import):
            problems.extend(f"{line}: import {alias.name}" for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            if node.level or node.module not in {"__future__", _LLM_MODULE}:
                problems.append(f"{line}: from {node.module} import ...")
            if node.module != "__future__" and any(
                alias.name == "*" or alias.name.startswith("_") for alias in node.names
            ):
                problems.append(f"{line}: imports a private or starred name")
        elif isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef | ast.ClassDef | ast.Lambda):
            problems.append(f"{line}: defines {getattr(node, 'name', 'a lambda')}")
        elif isinstance(node, ast.Call | ast.Attribute):
            problems.append(f"{line}: {type(node).__name__.lower()}")
    return problems


def test_rag_embeddings_has_no_transport_of_its_own() -> None:
    assert _own_transport(_EMBEDDINGS.read_text(encoding="utf-8")) == []


def test_the_embeddings_guard_fires_on_planted_sources() -> None:
    """The previous module, and each smaller way back to it, must be caught."""
    real = _EMBEDDINGS.read_text(encoding="utf-8")
    assert _own_transport(real) == []
    planted = {
        "urllib": real + "import urllib.request\n",
        "urlopen by name": real + "from urllib.request import urlopen\n",
        "http.client": real + "import http.client\n",
        "a subclass": real + "class Wide(OllamaEmbedder):\n    allowed_hosts = None\n",
        "a transport function": real
        + "def _urllib_transport(url, body, timeout):\n    return {}\n",
        "a prebuilt embedder": real + "DEFAULT = OllamaEmbedder(context=None)\n",
        "the private gate": real + "from agents.tools.llm import _send_gated\n",
        "the private wire": real + "from agents.tools.llm import _urllib_transport\n",
        "a star import": real + "from agents.tools.llm import *\n",
        "attribute reach": real + "import agents.tools.llm\nwire = agents.tools.llm.Transport\n",
        "a lambda": real + "send = lambda url: None\n",
    }
    for label, source in planted.items():
        ast.parse(source)
        assert _own_transport(source), f"the guard missed: {label}"
    for module in _WIRE_MODULES:
        assert _own_transport(real + f"import {module}\n"), module


# ---------------------------------------------------------- the dashboard's probe
def test_the_probe_destination_is_a_loopback_literal() -> None:
    """``localhost`` is a name, resolved at connect time. The probe names an address."""
    assert svc.OLLAMA_PROBE_ADDRESS == "127.0.0.1"
    assert ipaddress.ip_address(svc.OLLAMA_PROBE_ADDRESS) in llm.LOOPBACK
    assert svc.OLLAMA_PROBE_PORT == 11434 and svc.OLLAMA_PROBE_PATH == "/api/tags"
    assert not hasattr(svc, "OLLAMA_URL")
    assert "localhost" not in ast.dump(
        ast.Module(
            body=[
                node
                for node in ast.parse(_PROBE.read_text(encoding="utf-8")).body
                if not (isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant))
            ],
            type_ignores=[],
        )
    ), "the name is back in the code (the docstring may mention it)"


@pytest.fixture
def probe(
    servers: list[http.server.ThreadingHTTPServer], monkeypatch: pytest.MonkeyPatch
) -> list[http.server.ThreadingHTTPServer]:
    """Point the probe's port at the first loopback stub. The address stays the literal."""
    monkeypatch.setattr(svc, "OLLAMA_PROBE_PORT", servers[0].server_port)
    return servers


def test_the_probe_sends_one_get_with_no_body(
    probe: list[http.server.ThreadingHTTPServer],
) -> None:
    assert svc.is_ollama_running() is True
    assert _hits(probe[0]) == [("GET", "/api/tags", b"")]


def test_the_probe_ignores_an_environment_proxy(
    probe: list[http.server.ThreadingHTTPServer], monkeypatch: pytest.MonkeyPatch
) -> None:
    """``urlopen`` dialled ``http_proxy`` for a request addressed to ``localhost``."""
    daemon, proxy = probe
    for name in ("http_proxy", "HTTP_PROXY", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(name, f"http://127.0.0.1:{proxy.server_port}")
    monkeypatch.setenv("no_proxy", "")
    monkeypatch.setenv("NO_PROXY", "")
    assert svc.is_ollama_running() is True
    assert _hits(proxy) == []
    assert _hits(daemon) == [("GET", "/api/tags", b"")]


@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_the_probe_follows_no_redirect(
    status: int, probe: list[http.server.ThreadingHTTPServer]
) -> None:
    daemon, target = probe
    location = f"http://127.0.0.1:{target.server_port}/api/tags"
    _Server.answers[daemon.server_port] = (status, {"Location": location}, b"")
    assert svc.is_ollama_running() is False
    assert len(_hits(daemon)) == 1 and _hits(target) == []


@pytest.mark.parametrize("status", [204, 401, 404, 500])
def test_the_probe_treats_any_other_status_as_not_running(
    status: int, probe: list[http.server.ThreadingHTTPServer]
) -> None:
    _Server.answers[probe[0].server_port] = (status, {}, b"")
    assert svc.is_ollama_running() is False


def test_the_probe_reads_no_body(probe: list[http.server.ThreadingHTTPServer]) -> None:
    """A body that never arrives does not hold the sidebar: nothing waits for it."""
    _Server.answers[probe[0].server_port] = (200, {"Content-Length": str(1 << 30)}, b"")
    assert svc.is_ollama_running() is True


def test_the_probe_fails_soft_on_a_closed_port(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(svc, "OLLAMA_PROBE_PORT", _closed_loopback_port())
    assert svc.is_ollama_running() is False


def test_the_probe_fails_soft_on_a_garbage_answer(monkeypatch: pytest.MonkeyPatch) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        monkeypatch.setattr(svc, "OLLAMA_PROBE_PORT", listener.getsockname()[1])

        def answer() -> None:
            conn, _ = listener.accept()
            with conn:
                conn.recv(4096)
                conn.sendall(b"not http at all\r\n\r\n")

        thread = threading.Thread(target=answer, daemon=True)
        thread.start()
        assert svc.is_ollama_running() is False
        thread.join(timeout=5)


def _probe_module_problems(source: str) -> list[str]:
    """What must not appear in the probe module, read from its AST.

    * no ``urllib`` (its default opener honours proxies and follows redirects), no
      third-party HTTP client, and no ``os``/``environ`` read, so nothing configures
      the destination;
    * the connection is built from the three probe constants and nothing else;
    * exactly one process start, ``subprocess.Popen`` with a literal ``["ollama",
      "serve"]`` and no ``shell``; no other ``subprocess`` or ``os`` call.
    """
    tree = ast.parse(source)
    problems: list[str] = []
    spawns = 0
    for node in ast.walk(tree):
        line = getattr(node, "lineno", 0)
        names: list[str] = []
        if isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            names = [node.module or ""]
        for name in names:
            if name.split(".")[0] in {"urllib", "requests", "httpx", "os", "socket", "ssl"}:
                problems.append(f"{line}: imports {name}")
        if isinstance(node, ast.Attribute) and node.attr in {"environ", "getenv", "urlopen"}:
            problems.append(f"{line}: .{node.attr}")
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if not isinstance(func, ast.Attribute):
            continue
        owner = func.value.id if isinstance(func.value, ast.Name) else ""
        if owner == "subprocess":
            spawns += 1
            argv = node.args[0] if node.args else None
            literal = (
                isinstance(argv, ast.List)
                and [getattr(e, "value", None) for e in argv.elts] == ["ollama", "serve"]
                and all(isinstance(e, ast.Constant) for e in argv.elts)
            )
            if func.attr != "Popen" or not literal or len(node.args) != 1:
                problems.append(f"{line}: subprocess call is not Popen(['ollama', 'serve'])")
            if any(kw.arg in {"shell", "env", "cwd", "executable"} for kw in node.keywords):
                problems.append(f"{line}: subprocess call widens its environment")
        if func.attr == "HTTPConnection":
            given = [getattr(arg, "id", None) for arg in node.args]
            if given != ["OLLAMA_PROBE_ADDRESS", "OLLAMA_PROBE_PORT"]:
                problems.append(f"{line}: the connection is not built from the probe constants")
        if func.attr == "request":
            call = [getattr(arg, "value", getattr(arg, "id", None)) for arg in node.args]
            if call != ["GET", "OLLAMA_PROBE_PATH"] or node.keywords:
                problems.append(f"{line}: the probe sends something other than a bare GET")
        if func.attr in {"read", "readline", "readinto"}:
            problems.append(f"{line}: the probe reads a body")
    if spawns != 1:
        problems.append(f"{spawns} subprocess calls, not one")
    return problems


def test_the_probe_module_keeps_one_spawn_and_one_destination() -> None:
    assert _probe_module_problems(_PROBE.read_text(encoding="utf-8")) == []


def test_the_probe_guard_fires_on_planted_sources() -> None:
    real = _PROBE.read_text(encoding="utf-8")
    request = '        connection.request("GET", OLLAMA_PROBE_PATH)\n'
    connect = "        OLLAMA_PROBE_ADDRESS, OLLAMA_PROBE_PORT, timeout=PROBE_TIMEOUT_SECONDS\n"
    status = "        return connection.getresponse().status == 200\n"
    assert real.count(request) == 1 and real.count(connect) == 1 and real.count(status) == 1
    planted = {
        "urlopen again": real + "from urllib.request import urlopen\n",
        "urllib": real + "import urllib.request\n",
        "an environment host": real.replace(
            connect, '        os.environ["OLLAMA_HOST"], OLLAMA_PROBE_PORT, timeout=2\n'
        ).replace("import shutil\n", "import os\nimport shutil\n"),
        "a hostname": real.replace(connect, '        "localhost", OLLAMA_PROBE_PORT, timeout=2\n'),
        "a parameter": real.replace(connect, "        host, OLLAMA_PROBE_PORT, timeout=2\n"),
        "a body sent": real.replace(
            request, '        connection.request("POST", OLLAMA_PROBE_PATH, body=b"x")\n'
        ),
        "another path": real.replace(request, '        connection.request("GET", path)\n'),
        "a body read": real.replace(
            status, "        return bool(connection.getresponse().read())\n"
        ),
        "a second spawn": real + 'subprocess.Popen(["ollama", "serve"])\n',
        "another command": real.replace('["ollama", "serve"]', '["ollama", "pull", name]'),
        "check_output": real + 'subprocess.check_output(["ollama", "list"])\n',
        "a shell": real.replace(
            "        start_new_session=True,\n", "        start_new_session=True, shell=True,\n"
        ),
        "no spawn guard left": real.replace("subprocess.Popen(", "launch("),
    }
    for label, source in planted.items():
        assert source != real, f"the plant for {label!r} did not apply"
        ast.parse(source)
        assert _probe_module_problems(source), f"the guard missed: {label}"
