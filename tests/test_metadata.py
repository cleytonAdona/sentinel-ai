import pytest

from sentinel.metadata import build_safe_metadata


def test_build_safe_metadata():

    result = build_safe_metadata({
        "rule_id": "S001"
    })

    assert result["rule_id"] == "S001"
    assert result["vulnerability"] == "Hardcoded secret"


def test_metadata_excludes_sensitive_information():

    finding = {
        "rule_id": "S001",
        "code": 'PASSWORD = "private_value"',
        "variable": "PASSWORD",
        "file": "/private/app.py",
        "severity": "untrusted_value",
    }

    result = build_safe_metadata(finding)

    assert "code" not in result
    assert "variable" not in result
    assert "file" not in result
    assert result["static_severity"] == "HIGH"
    assert "private_value" not in str(result)


def test_metadata_rejects_unknown_rule():

    with pytest.raises(ValueError):
        build_safe_metadata({
            "rule_id": "UNKNOWN"
        })


def test_metadata_returns_independent_copy():

    first = build_safe_metadata({
        "rule_id": "S001"
    })

    first["language"] = "Modified"

    second = build_safe_metadata({
        "rule_id": "S001"
    })

    assert second["language"] == "Python"