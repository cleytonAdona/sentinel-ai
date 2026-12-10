from sentinel.models import SecurityAnalysis
from sentinel.rules import RULES


def apply_output_guardrails(
    analysis: SecurityAnalysis,
    rule_id: str,
) -> SecurityAnalysis:

    if rule_id not in RULES:
        raise ValueError("Unsupported security rule")

    rule = RULES[rule_id]

    return analysis.model_copy(
        update={
            "secure_code_example": (
                rule.secure_code_example
            )
        }
    )