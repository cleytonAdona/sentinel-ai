
import pytest

from openai import OpenAIError
from sentinel.models import SecurityAnalysis
from sentinel.llm import LLMAnalysisError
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

def create_mock_analysis():
    return SecurityAnalysis(
        title="Hardcoded password",
        severity="HIGH",
        confidence="MEDIUM",
        explanation="A password is stored in source code.",
        impact="Credentials may be exposed.",
        recommendation="Use environment variables.",
        secure_code_example='os.getenv("PASSWORD")',
    )


def test_llm_returns_structured_analysis():
    client = Mock()

    client.responses.parse.return_value.output_parsed = (
        create_mock_analysis()
    )

    engine = LLMEngine(client=client, model="test-model")

    result = engine.analyze_structured_demo()

    assert isinstance(result, SecurityAnalysis)
    assert result.severity == "HIGH"


def test_llm_uses_pydantic_schema():
    client = Mock()

    client.responses.parse.return_value.output_parsed = (
        create_mock_analysis()
    )

    engine = LLMEngine(client=client, model="test-model")

    engine.analyze_structured_demo()

    arguments = client.responses.parse.call_args.kwargs

    assert arguments["text_format"] is SecurityAnalysis


def test_llm_handles_missing_structured_output():
    client = Mock()

    client.responses.parse.return_value.output_parsed = None

    engine = LLMEngine(client=client, model="test-model")

    with pytest.raises(LLMAnalysisError):
        engine.analyze_structured_demo()


def test_llm_handles_provider_error():
    client = Mock()

    client.responses.parse.side_effect = OpenAIError(
        "Provider unavailable"
    )

    engine = LLMEngine(client=client, model="test-model")

    with pytest.raises(LLMAnalysisError):
        engine.analyze_structured_demo()


def test_structured_analysis_disables_storage():
    client = Mock()

    client.responses.parse.return_value.output_parsed = (
        create_mock_analysis()
    )

    engine = LLMEngine(client=client, model="test-model")

    engine.analyze_structured_demo()

    arguments = client.responses.parse.call_args.kwargs

    assert arguments["store"] is False

def test_llm_sends_only_safe_metadata():

    client = Mock()

    client.responses.parse.return_value.output_parsed = (
        create_mock_analysis()
    )

    engine = LLMEngine(
        client=client,
        model="test-model",
    )

    finding = {
        "rule_id": "S001",
        "code": 'PASSWORD = "private_value"',
        "variable": "PASSWORD",
        "file": "/private/app.py",
    }

    engine.analyze_finding(finding)

    arguments = client.responses.parse.call_args.kwargs

    payload = arguments["input"]

    assert "S001" in payload
    assert "private_value" not in payload
    assert "PASSWORD" not in payload
    assert "/private/app.py" not in payload 

def test_llm_applies_output_guardrails():

    client = Mock()

    analysis = create_mock_analysis()

    analysis.secure_code_example = "print(api_key)"

    client.responses.parse.return_value.output_parsed = (
        analysis
    )

    engine = LLMEngine(
        client=client,
        model="test-model",
    )

    result = engine.analyze_finding({
        "rule_id": "S001"
    })

    assert "print(api_key)" not in result.secure_code_example

    assert "os.getenv" in result.secure_code_example