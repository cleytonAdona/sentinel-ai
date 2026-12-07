import pytest

from sentinel.guardrails import apply_output_guardrails
from sentinel.models import SecurityAnalysis


def create_unsafe_analysis():

    return SecurityAnalysis(
        title="Hardcoded secret",
        severity="HIGH",
        confidence="MEDIUM",
        explanation="A secret is stored in source code.",
        impact="Credentials may be exposed.",
        recommendation="Use environment variables.",
        secure_code_example="print(api_key)",
    )


def test_guardrails_replaces_unsafe_code():

    analysis = create_unsafe_analysis()

    result = apply_output_guardrails(
        analysis,
        "S001",
    )

    assert "print(api_key)" not in result.secure_code_example
    assert "os.getenv" in result.secure_code_example


def test_guardrails_preserves_original_analysis():

    analysis = create_unsafe_analysis()

    result = apply_output_guardrails(
        analysis,
        "S001",
    )

    assert result.title == analysis.title
    assert result.severity == analysis.severity
    assert result.recommendation == analysis.recommendation


def test_guardrails_does_not_modify_original():

    analysis = create_unsafe_analysis()

    apply_output_guardrails(
        analysis,
        "S001",
    )

    assert analysis.secure_code_example == "print(api_key)"


def test_guardrails_rejects_unknown_rule():

    with pytest.raises(ValueError):

        apply_output_guardrails(
            create_unsafe_analysis(),
            "UNKNOWN",
        )