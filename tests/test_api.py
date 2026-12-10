from unittest.mock import Mock

from fastapi.testclient import TestClient

from sentinel.api import app
from sentinel.models import SecurityAnalysis


client = TestClient(app)


def test_api_root():

    response = client.get("/")

    assert response.status_code == 200
    assert response.json()["name"] == "SentinelAI"


def test_api_health():

    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_api_lists_security_rules():

    response = client.get("/rules")

    assert response.status_code == 200
    assert len(response.json()) == 7


def test_api_scans_python_code():

    response = client.post(
        "/scan",
        json={
            "code": 'password = "synthetic_password"',
        },
    )

    assert response.status_code == 200

    result = response.json()

    assert result["total_findings"] == 1
    assert result["findings"][0]["rule_id"] == "S001"


def test_api_disables_ai_by_default():

    response = client.post(
        "/scan",
        json={
            "code": "eval(user_input)",
        },
    )

    result = response.json()

    assert result["ai_enabled"] is False

    assert (
        result["findings"][0]["ai_status"]
        == "disabled"
    )


def test_api_excludes_raw_source_code():

    response = client.post(
        "/scan",
        json={
            "code": 'password = "synthetic_password"',
        },
    )

    assert response.status_code == 200
    assert "synthetic_password" not in response.text

    assert (
        "code"
        not in response.json()["findings"][0]
    )


def test_api_returns_empty_findings():

    response = client.post(
        "/scan",
        json={
            "code": "result = 10 + 20",
        },
    )

    assert response.status_code == 200
    assert response.json()["total_findings"] == 0


def test_api_rejects_empty_code():

    response = client.post(
        "/scan",
        json={"code": ""},
    )

    assert response.status_code == 422


def test_api_rejects_invalid_python():

    response = client.post(
        "/scan",
        json={"code": "def broken("},
    )

    assert response.status_code == 400


def test_api_rejects_oversized_code():

    response = client.post(
        "/scan",
        json={"code": "x" * 100_001},
    )

    assert response.status_code == 422


def test_api_rejects_file_path_input():

    response = client.post(
        "/scan",
        json={"target": "/private/file.py"},
    )

    assert response.status_code == 422


def test_api_supports_ai_analysis(monkeypatch):

    llm = Mock()

    llm.analyze_finding.return_value = SecurityAnalysis(
        title="Hardcoded secret",
        severity="HIGH",
        confidence="MEDIUM",
        explanation="A potential hardcoded secret.",
        impact="Possible credential exposure.",
        recommendation="Use environment variables.",
        secure_code_example='os.getenv("API_KEY")',
    )

    monkeypatch.setattr(
        "sentinel.engine.LLMEngine",
        lambda: llm,
    )

    response = client.post(
        "/scan",
        json={
            "code": 'api_key = "synthetic_key"',
            "use_ai": True,
        },
    )

    assert response.status_code == 200

    result = response.json()

    assert result["ai_enabled"] is True

    assert (
        result["findings"][0]["ai_status"]
        == "completed"
    )

    llm.analyze_finding.assert_called_once()