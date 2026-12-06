# SPDX-FileCopyrightText: 2026 Ivan Rozenblad
# SPDX-License-Identifier: Apache-2.0

"""Tests for the local LLM generation client (no network — injected transport)."""

from collections.abc import Callable

import pytest

from agents.tools.llm import DEFAULT_MODEL, ModelContext, OllamaGenerator
from agents.tools.validation import ValidationError

Transport = Callable[[str, dict, float], dict]


def _ok_transport(response: str) -> Transport:
    def _t(url: str, body: dict, timeout: float) -> dict:
        return {"response": response}

    return _t


@pytest.mark.unit
def test_generates_text(model_context: ModelContext) -> None:
    gen = OllamaGenerator(context=model_context, transport=_ok_transport("hello world"))
    assert gen.generate("summarize this") == "hello world"


@pytest.mark.unit
def test_default_model_is_configured_choice(model_context: ModelContext) -> None:
    assert DEFAULT_MODEL == "qwen3.5:9b"
    assert (
        OllamaGenerator(context=model_context, transport=_ok_transport("x")).model == "qwen3.5:9b"
    )


@pytest.mark.unit
def test_sends_model_and_prompt(model_context: ModelContext) -> None:
    captured: dict = {}

    def _t(url: str, body: dict, timeout: float) -> dict:
        captured.update(body)
        captured["url"] = url
        return {"response": "ok"}

    OllamaGenerator(context=model_context, model="qwen3.5:9b", transport=_t).generate(
        "the facts", system="be terse"
    )
    assert captured["model"] == "qwen3.5:9b"
    assert captured["prompt"] == "the facts"
    assert captured["system"] == "be terse"
    assert captured["stream"] is False
    assert captured["url"].endswith("/api/generate")


@pytest.mark.unit
@pytest.mark.parametrize("bad", ["", "   "])
def test_empty_prompt_raises(bad: str, model_context: ModelContext) -> None:
    with pytest.raises(ValidationError):
        OllamaGenerator(context=model_context, transport=_ok_transport("x")).generate(bad)


@pytest.mark.unit
def test_empty_response_fails_closed(model_context: ModelContext) -> None:
    with pytest.raises(ValidationError):
        OllamaGenerator(context=model_context, transport=_ok_transport("")).generate("x")


@pytest.mark.security
def test_non_loopback_host_is_blocked(model_context: ModelContext) -> None:
    with pytest.raises(ValidationError):
        OllamaGenerator(context=model_context, host="http://evil.example:11434")


@pytest.mark.security
def test_invalid_host_is_blocked(model_context: ModelContext) -> None:
    with pytest.raises(ValidationError):
        OllamaGenerator(context=model_context, host="not-a-url")


@pytest.mark.unit
def test_non_positive_timeout_raises(model_context: ModelContext) -> None:
    with pytest.raises(ValidationError):
        OllamaGenerator(context=model_context, timeout=0)


# --- llama.cpp backend -------------------------------------------------------


@pytest.mark.unit
def test_llamacpp_generates_via_chat_endpoint(model_context: ModelContext) -> None:
    from agents.tools.llm import LlamaCppGenerator

    captured: dict = {}

    def _t(url: str, body: dict, timeout: float) -> dict:
        captured["url"] = url
        captured["messages"] = body["messages"]
        return {"choices": [{"message": {"content": "incident summary"}}]}

    out = LlamaCppGenerator(context=model_context, transport=_t).generate(
        "facts", system="be terse"
    )
    assert out == "incident summary"
    assert captured["url"].endswith("/v1/chat/completions")
    assert captured["messages"][0]["role"] == "system"
    assert captured["messages"][-1]["content"] == "facts"


@pytest.mark.unit
def test_llamacpp_malformed_response_fails_closed(model_context: ModelContext) -> None:
    from agents.tools.llm import LlamaCppGenerator

    def _t(url: str, body: dict, timeout: float) -> dict:
        return {"unexpected": True}

    with pytest.raises(ValidationError):
        LlamaCppGenerator(context=model_context, transport=_t).generate("x")


@pytest.mark.security
def test_llamacpp_non_loopback_host_blocked(model_context: ModelContext) -> None:
    from agents.tools.llm import LlamaCppGenerator

    with pytest.raises(ValidationError):
        LlamaCppGenerator(context=model_context, host="http://evil.example:8080")


# --- resolve_generator -------------------------------------------------------


@pytest.mark.unit
def test_resolve_off_returns_none(model_context: ModelContext) -> None:
    from agents.tools.llm import resolve_generator

    assert resolve_generator(model_context, {"LLM_NARRATIVE": "off"}) is None


@pytest.mark.unit
def test_resolve_default_is_ollama(model_context: ModelContext) -> None:
    from agents.tools.llm import OllamaGenerator, resolve_generator

    assert isinstance(resolve_generator(model_context, {}), OllamaGenerator)


@pytest.mark.unit
def test_resolve_llamacpp_backend(model_context: ModelContext) -> None:
    from agents.tools.llm import LlamaCppGenerator, resolve_generator

    assert isinstance(
        resolve_generator(model_context, {"LLM_BACKEND": "llamacpp"}), LlamaCppGenerator
    )


@pytest.mark.unit
def test_resolve_bad_host_degrades_and_says_why(model_context: ModelContext) -> None:
    """It used to degrade to ``None``, which a report rendered as "not enabled"."""
    from agents.tools.llm import UnavailableGenerator, resolve_generator

    generator = resolve_generator(model_context, {"OLLAMA_HOST": "http://evil.example:11434"})
    assert isinstance(generator, UnavailableGenerator)
    assert "IP literal" in generator.reason and "evil.example" not in generator.reason
    with pytest.raises(ValidationError):
        generator.generate("facts")


# --- GBNF grammar-constrained JSON (llama.cpp) -------------------------------


@pytest.mark.unit
def test_grammar_is_sent_in_body(model_context: ModelContext) -> None:
    from agents.tools.llm import NARRATIVE_GRAMMAR, LlamaCppGenerator

    captured: dict = {}

    def _t(url: str, body: dict, timeout: float) -> dict:
        captured.update(body)
        return {"choices": [{"message": {"content": "ok"}}]}

    LlamaCppGenerator(context=model_context, transport=_t).generate(
        "facts", grammar=NARRATIVE_GRAMMAR
    )
    assert "grammar" in captured
    assert "root ::=" in captured["grammar"]


@pytest.mark.unit
def test_generate_json_parses_object(model_context: ModelContext) -> None:
    from agents.tools.llm import LlamaCppGenerator

    payload = '{"summary": "s", "assessment": "a", "recommended_next_step": "n"}'

    def _t(url: str, body: dict, timeout: float) -> dict:
        return {"choices": [{"message": {"content": payload}}]}

    data = LlamaCppGenerator(context=model_context, transport=_t).generate_json("facts")
    assert data == {"summary": "s", "assessment": "a", "recommended_next_step": "n"}


@pytest.mark.unit
def test_generate_json_invalid_json_fails_closed(model_context: ModelContext) -> None:
    from agents.tools.llm import LlamaCppGenerator

    def _t(url: str, body: dict, timeout: float) -> dict:
        return {"choices": [{"message": {"content": "not json"}}]}

    with pytest.raises(ValidationError):
        LlamaCppGenerator(context=model_context, transport=_t).generate_json("facts")


@pytest.mark.unit
def test_generate_json_non_object_fails_closed(model_context: ModelContext) -> None:
    from agents.tools.llm import LlamaCppGenerator

    def _t(url: str, body: dict, timeout: float) -> dict:
        return {"choices": [{"message": {"content": "[1, 2, 3]"}}]}

    with pytest.raises(ValidationError):
        LlamaCppGenerator(context=model_context, transport=_t).generate_json("facts")


# --- the allow-list is enforced where the request leaves ----------------------


@pytest.mark.security
def test_host_mutated_after_construction_is_blocked_at_egress(model_context: ModelContext) -> None:
    """The dataclass is mutable; construction-time validation alone was bypassed (measured)."""
    calls: list[str] = []

    def _t(url: str, body: dict, timeout: float) -> dict:
        calls.append(url)
        return {"response": "x"}

    gen = OllamaGenerator(context=model_context, transport=_t)
    gen.host = "http://203.0.113.9:11434"  # RFC 5737 documentation address
    with pytest.raises(ValidationError, match="not a declared lab host"):
        gen.generate("prompt")
    assert calls == []


@pytest.mark.security
def test_llamacpp_host_mutated_after_construction_is_blocked_at_egress(
    model_context: ModelContext,
) -> None:
    from agents.tools.llm import LlamaCppGenerator

    calls: list[str] = []

    def _t(url: str, body: dict, timeout: float) -> dict:
        calls.append(url)
        return {"choices": [{"message": {"content": "x"}}]}

    gen = LlamaCppGenerator(context=model_context, transport=_t)
    gen.host = "http://203.0.113.9:8080"
    with pytest.raises(ValidationError, match="not a declared lab host"):
        gen.generate("prompt")
    assert calls == []


@pytest.mark.unit
@pytest.mark.parametrize("payload", [[], "text", None, 42])
def test_non_object_payload_fails_closed_as_validation_error(
    payload: object, model_context: ModelContext
) -> None:
    """Measured before the fix: AttributeError escaped the caller's `except ValidationError`."""

    def _t(url: str, body: dict, timeout: float) -> dict:
        return payload  # type: ignore[return-value]

    with pytest.raises(ValidationError, match="non-object"):
        OllamaGenerator(context=model_context, transport=_t).generate("x")
