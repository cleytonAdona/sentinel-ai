from sentinel.rules import RULES


def build_safe_metadata(finding: dict) -> dict:

    rule_id = finding.get("rule_id")

    if rule_id not in RULES:
        raise ValueError("Unsupported security rule")

    rule = RULES[rule_id]

    return {
        "rule_id": rule.rule_id,
        "vulnerability": rule.title,
        "language": "Python",
        "static_severity": rule.severity,
        "static_confidence": rule.confidence,
    }