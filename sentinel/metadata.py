SAFE_RULE_METADATA = {
    "S001": {
        "rule_id": "S001",
        "vulnerability": "Hardcoded secret",
        "language": "Python",
        "static_severity": "HIGH",
        "static_confidence": "MEDIUM",
    }
}


def build_safe_metadata(finding: dict) -> dict:

    rule_id = finding.get("rule_id")

    if rule_id not in SAFE_RULE_METADATA:
        raise ValueError("Unsupported security rule")

    return SAFE_RULE_METADATA[rule_id].copy()