from sentinel.models import SecurityAnalysis


SAFE_CODE_EXAMPLES = {
    "S001": (
        "import os\n\n"
        'api_key = os.getenv("API_KEY")\n\n'
        "if not api_key:\n"
        '    raise ValueError("API_KEY is not configured")\n\n'
        "# Use the credential without printing or logging it."
    )
}


def apply_output_guardrails(
    analysis: SecurityAnalysis,
    rule_id: str,
) -> SecurityAnalysis:

    safe_example = SAFE_CODE_EXAMPLES.get(rule_id)

    if safe_example is None:
        raise ValueError("Unsupported security rule")

    return analysis.model_copy(
        update={
            "secure_code_example": safe_example
        }
    )