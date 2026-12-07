import pytest

from pydantic import ValidationError
from sentinel.models import SecurityAnalysis


def valid_analysis_data():
    return {
        "title": "Hardcoded password",
        "severity": "HIGH",
        "confidence": "MEDIUM",
        "explanation": "A password is stored in source code.",
        "impact": "Credentials may be exposed.",
        "recommendation": "Use environment variables.",
        "secure_code_example": 'os.getenv("PASSWORD")',
    }


def test_security_analysis_accepts_valid_data():
    analysis = SecurityAnalysis(**valid_analysis_data())

    assert analysis.severity == "HIGH"
    assert analysis.confidence == "MEDIUM"


def test_security_analysis_rejects_invalid_severity():
    data = valid_analysis_data()
    data["severity"] = "INVALID"

    with pytest.raises(ValidationError):
        SecurityAnalysis(**data)


def test_security_analysis_rejects_invalid_confidence():
    data = valid_analysis_data()
    data["confidence"] = "INVALID"

    with pytest.raises(ValidationError):
        SecurityAnalysis(**data)


def test_security_analysis_requires_title():
    data = valid_analysis_data()
    del data["title"]

    with pytest.raises(ValidationError):
        SecurityAnalysis(**data)


def test_security_analysis_rejects_extra_fields():
    data = valid_analysis_data()
    data["unexpected_field"] = "unexpected"

    with pytest.raises(ValidationError):
        SecurityAnalysis(**data)


def test_security_analysis_can_be_serialized():
    analysis = SecurityAnalysis(**valid_analysis_data())

    result = analysis.model_dump()

    assert result == valid_analysis_data()