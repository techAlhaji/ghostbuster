"""Pydantic v2 schemas for GhostBuster agent verdicts and tool outputs."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class VerdictResponse(BaseModel):
    """Final structured scam verification verdict returned to the UI."""

    trust_score: int = Field(
        ...,
        ge=0,
        le=100,
        description=(
            "Overall trust score from 0 (confirmed scam/fake) to 100 (verified safe). "
            "High Risk < 40, Suspicious 40-74, Likely Safe >= 75."
        ),
    )
    risk_level: Literal["High Risk", "Suspicious", "Likely Safe"] = Field(
        ...,
        description="Categorical risk rating aligned with trust_score.",
    )
    input_type: Literal["bank_alert_image", "sms_or_chat", "mixed"] = Field(
        ...,
        description="Detected input modality analyzed by the agent.",
    )
    red_flags: list[str] = Field(
        ...,
        min_length=1,
        max_length=5,
        description=(
            "3 to 5 specific, evidence-based red flags (or safety observations if Likely Safe)."
        ),
    )
    summary_english: str = Field(
        ...,
        description="Concise plain-English explanation of the verdict and evidence.",
    )
    summary_pidgin: str = Field(
        ...,
        description="Natural, clear Nigerian Pidgin explanation of the verdict and evidence.",
    )
    next_steps: list[str] = Field(
        ...,
        min_length=1,
        max_length=5,
        description="Concrete, actionable steps the user should take right now.",
    )
    suggested_reply: str = Field(
        ...,
        description="A polite, firm copy-paste reply to stall or push back safely.",
    )


class ReceiptForensicsResult(BaseModel):
    """Structured output from visual forensic analysis of a bank alert screenshot."""

    is_bank_receipt_or_alert: bool = Field(
        ...,
        description="Whether the image appears to be a bank/fintech transfer receipt or alert.",
    )
    bank_or_app_name: str = Field(
        default="Unknown",
        description="Detected bank or fintech app (e.g., OPay, PalmPay, GTBank, Access Bank).",
    )
    sender_name: str = Field(
        default="Not visible",
        description="Extracted sender name if visible.",
    )
    amount: str = Field(
        default="Not visible",
        description="Extracted transaction amount and currency if visible.",
    )
    timestamp: str = Field(
        default="Not visible",
        description="Extracted date and time if visible.",
    )
    reference_number: str = Field(
        default="Not visible",
        description="Extracted session ID or transaction reference if visible.",
    )
    extracted_text: str = Field(
        default="",
        description="Full OCR text extracted from the screenshot for downstream checks.",
    )
    visual_anomalies: list[str] = Field(
        default_factory=list,
        description=(
            "Specific visual/layout anomalies: mismatched fonts, blurry logos, "
            "misaligned text, edited digits, missing phone status-bar cues, etc."
        ),
    )
    forensic_risk_assessment: Literal["High Risk", "Suspicious", "Clean"] = Field(
        default="Suspicious",
        description="Forensic visual authenticity assessment.",
    )


class UrlFinding(BaseModel):
    """Risk analysis for a single URL extracted from text."""

    url: str
    domain: str
    is_shortener: bool = False
    has_suspicious_tld: bool = False
    typosquat_target: str | None = None
    uses_ip_address: bool = False
    is_insecure_http: bool = False
    flags: list[str] = Field(default_factory=list)
    risk_score: int = Field(default=0, ge=0, le=100)


class UrlInspectionResult(BaseModel):
    """Aggregated URL inspection result."""

    urls_found: int
    findings: list[UrlFinding] = Field(default_factory=list)
    highest_risk_score: int = Field(default=0, ge=0, le=100)
    summary: str


class PlaybookMatch(BaseModel):
    """Single matched Lagos/Nigerian scam pattern from the local playbook."""

    pattern_id: str
    name: str
    category: str
    risk_weight: int
    matched_keywords: list[str]
    tactics: list[str]
    explanation: str


class PlaybookMatchResult(BaseModel):
    """Aggregated result from querying data/scam_playbook.json."""

    matches_found: int
    total_risk_weight: int
    matches: list[PlaybookMatch] = Field(default_factory=list)
    summary: str
