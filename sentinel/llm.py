from openai import OpenAI, OpenAIError
from pydantic import ValidationError
from sentinel.config import get_api_key, get_model
from sentinel.models import SecurityAnalysis
from sentinel.prompts import (
    SECURITY_ANALYST_PROMPT,
    DEMO_FINDING,
)

class LLMAnalysisError(RuntimeError):
    pass


class LLMEngine:

    def __init__(self, client=None, model=None):
        self.client = (
            client
            if client is not None
            else OpenAI(api_key=get_api_key())
        )

        self.model = model or get_model()

    def analyze_demo(self) -> str:

        response = self.client.responses.create(
            model=self.model,
            instructions=(
                "You are a cybersecurity analyst. "
                "Explain the security risk and recommend "
                "a secure solution."
            ),
            input=(
                "Analyze this synthetic security finding: "
                "A Python application contains a hardcoded "
                "database password. The value has been redacted."
            ),
            max_output_tokens=500,
            store=False,
        )

        return response.output_text

    def analyze_structured_demo(self) -> SecurityAnalysis:

        try:
            response = self.client.responses.parse(
                model=self.model,
                instructions=SECURITY_ANALYST_PROMPT,
                input=DEMO_FINDING,
                text_format=SecurityAnalysis,
                max_output_tokens=1000,
                store=False,
            )

        except (OpenAIError, ValidationError):
            raise LLMAnalysisError(
                "Unable to complete AI security analysis"
            ) from None

        analysis = response.output_parsed

        if not isinstance(analysis, SecurityAnalysis):
            raise LLMAnalysisError(
                "No valid structured analysis returned"
            )

        return analysis