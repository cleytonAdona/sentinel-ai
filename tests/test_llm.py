
from unittest.mock import Mock

from sentinel.llm import LLMEngine


def test_llm_engine_returns_analysis():
    client = Mock()

    client.responses.create.return_value.output_text = (
        "Hardcoded credentials are a security risk."
    )

    engine = LLMEngine(
        client=client,
        model="test-model",
    )

    result = engine.analyze_demo()

    assert result == (
        "Hardcoded credentials are a security risk."
    )


def test_llm_engine_calls_provider():
    client = Mock()

    engine = LLMEngine(
        client=client,
        model="test-model",
    )

    engine.analyze_demo()

    client.responses.create.assert_called_once()


def test_llm_engine_uses_configured_model():
    client = Mock()

    engine = LLMEngine(
        client=client,
        model="test-model",
    )

    engine.analyze_demo()

    arguments = client.responses.create.call_args.kwargs

    assert arguments["model"] == "test-model"


def test_llm_engine_disables_response_storage():
    client = Mock()

    engine = LLMEngine(
        client=client,
        model="test-model",
    )

    engine.analyze_demo()

    arguments = client.responses.create.call_args.kwargs

    assert arguments["store"] is False
