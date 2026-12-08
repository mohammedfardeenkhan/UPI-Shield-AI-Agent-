from typing import Literal
from pydantic import BaseModel, Field, field_validator

InputType = Literal["auto", "sms", "upi_request", "url"]
RiskLevel = Literal["Low", "Medium", "High", "Critical"]
AnalysisSource = Literal["gemini", "rule_based_fallback"]

AI_ASSESSMENT_DISCLAIMER = (
    "AI-assisted assessment only — not a verified fraud finding. "
    "Always confirm payment requests directly inside your official bank or UPI app."
)


class AnalyzeRequest(BaseModel):
    """Incoming payload for UPI scam analysis."""

    content: str = Field(
        ...,
        min_length=1,
        max_length=4000,
        description="Suspicious SMS text, UPI payment request, or URL to analyze.",
    )
    input_type: InputType = Field(
        default="auto",
        description="Optional hint specifying whether content is SMS, UPI request, URL, or auto.",
    )

    @field_validator("content")
    @classmethod
    def strip_and_validate_content(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("Please enter an SMS message, UPI request, or URL to analyze.")
        return cleaned


class GeminiAnalysisPayload(BaseModel):
    """Structured JSON schema expected from Gemini and the rule-based fallback."""

    risk_level: RiskLevel
    risk_score: int = Field(..., ge=0, le=100)
    detected_scam_patterns: list[str] = Field(default_factory=list)
    explanation: str
    recommended_actions: list[str] = Field(default_factory=list)


class AnalyzeResponse(GeminiAnalysisPayload):
    """API response returned to the React dashboard."""

    analysis_source: AnalysisSource
    fallback_reason: str | None = None
    disclaimer: str = AI_ASSESSMENT_DISCLAIMER

