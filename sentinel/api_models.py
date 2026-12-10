from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from sentinel.models import SecurityAnalysis


class ScanRequest(BaseModel):

    model_config = ConfigDict(extra="forbid")

    code: str = Field(
        min_length=1,
        max_length=100_000,
    )

    use_ai: bool = False


class FindingResponse(BaseModel):

    rule_id: str
    variable: str
    line: int
    file: str

    severity: Literal[
        "LOW",
        "MEDIUM",
        "HIGH",
        "CRITICAL",
    ]

    confidence: Literal[
        "LOW",
        "MEDIUM",
        "HIGH",
    ]

    ai_analysis: SecurityAnalysis | None

    ai_status: Literal[
        "disabled",
        "completed",
        "unavailable",
    ]


class ScanResponse(BaseModel):

    total_findings: int
    ai_enabled: bool
    findings: list[FindingResponse]