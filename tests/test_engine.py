from unittest.mock import Mock

from sentinel.engine import HybridAnalysisEngine
from sentinel.llm import LLMAnalysisError
from sentinel.models import SecurityAnalysis


def create_mock_analysis():

    return SecurityAnalysis(
        title="Hardcoded secret",
        severity="HIGH",
        confidence="MEDIUM",
        explanation="A secret is stored in source code.",
        impact="Credentials may be exposed.",
        recommendation="Use environment variables.",
        secure_code_example='os.getenv("PASSWORD")',
    )


def test_engine_returns_static_findings():

    engine = HybridAnalysisEngine()

    results = engine.scan("vulnerable_app")

    assert len(results) == 2
    assert results[0]["rule_id"] == "S001"


def test_engine_does_not_call_ai_by_default():

    llm = Mock()

    engine = HybridAnalysisEngine(llm_engine=llm)

    results = engine.scan("vulnerable_app")

    llm.analyze_finding.assert_not_called()

    assert results[0]["ai_analysis"] is None
    assert results[0]["ai_status"] == "disabled"


def test_engine_returns_hybrid_analysis():

    llm = Mock()

    llm.analyze_finding.return_value = (
        create_mock_analysis()
    )

    engine = HybridAnalysisEngine(llm_engine=llm)

    results = engine.scan(
        "vulnerable_app",
        use_ai=True,
    )

    assert len(results) == 2
    assert results[0]["ai_analysis"]["severity"] == "HIGH"
    assert results[0]["ai_status"] == "completed"


def test_engine_caches_analysis_by_rule():

    llm = Mock()

    llm.analyze_finding.return_value = (
        create_mock_analysis()
    )

    engine = HybridAnalysisEngine(llm_engine=llm)

    engine.scan(
        "vulnerable_app",
        use_ai=True,
    )

    llm.analyze_finding.assert_called_once()


def test_engine_preserves_findings_when_ai_fails():

    llm = Mock()

    llm.analyze_finding.side_effect = LLMAnalysisError(
        "Provider unavailable"
    )

    engine = HybridAnalysisEngine(llm_engine=llm)

    results = engine.scan(
        "vulnerable_app",
        use_ai=True,
    )

    assert len(results) == 2
    assert results[0]["rule_id"] == "S001"
    assert results[0]["ai_analysis"] is None
    assert results[0]["ai_status"] == "unavailable"


def test_engine_excludes_raw_source_code():

    engine = HybridAnalysisEngine()

    results = engine.scan("vulnerable_app")

    assert all(
        "code" not in finding
        for finding in results
    )