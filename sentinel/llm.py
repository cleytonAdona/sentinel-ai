
from openai import OpenAI

from sentinel.config import get_api_key, get_model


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
