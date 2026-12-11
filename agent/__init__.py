"""GhostBuster AI scam & fake-alert verification agent package."""

from agent.core import GhostBusterAgent, MODEL_NAME
from agent.schemas import (
    PlaybookMatch,
    PlaybookMatchResult,
    ReceiptForensicsResult,
    UrlFinding,
    UrlInspectionResult,
    VerdictResponse,
)

__all__ = [
    "GhostBusterAgent",
    "MODEL_NAME",
    "PlaybookMatch",
    "PlaybookMatchResult",
    "ReceiptForensicsResult",
    "UrlFinding",
    "UrlInspectionResult",
    "VerdictResponse",
]
