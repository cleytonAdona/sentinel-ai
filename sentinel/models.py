from typing import Literal

from pydantic import BaseModel, ConfigDict


class SecurityAnalysis(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str
    severity: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    confidence: Literal["LOW", "MEDIUM", "HIGH"]
    explanation: str
    impact: str
    recommendation: str
    secure_code_example: str
