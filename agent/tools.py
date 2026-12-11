"""Verification tools used by the GhostBuster engine.

Tools:
1. analyze_receipt_forensics — Multimodal vision inspection of payment receipts/alerts.
2. inspect_urls — Extracts URLs and flags spoofing patterns, risky TLDs, and shorteners.
3. match_scam_playbook — Matches text against behavioral fraud patterns in local JSON.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from google import genai
from google.genai import types

from agent.schemas import (
    PlaybookMatch,
    PlaybookMatchResult,
    ReceiptForensicsResult,
    UrlFinding,
    UrlInspectionResult,
)

PLAYBOOK_PATH = Path(__file__).resolve().parent.parent / "data" / "scam_playbook.json"

URL_SHORTENERS: set[str] = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "rb.gy",
    "is.gd",
    "cutt.ly",
    "shorturl.at",
    "ow.ly",
    "rebrand.ly",
    "tiny.cc",
    "lnkd.in",
    "s.id",
}

SUSPICIOUS_TLDS: set[str] = {
    ".xyz",
    ".top",
    ".click",
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".vip",
    ".site",
    ".online",
    ".info",
    ".buzz",
    ".live",
    ".icu",
    ".work",
    ".cc",
    ".pw",
    ".ru",
}

PHISHING_DOMAIN_TOKENS: tuple[str, ...] = (
    "verify",
    "reverify",
    "secure",
    "update",
    "account",
    "alert",
    "support",
    "suspend",
    "login",
    "confirm",
    "bvn",
    "nin",
    "otp",
    "grant",
    "wallet",
    "banking",
)

URL_REGEX = re.compile(
    r"(?:https?://|www\.)[^\s<>\"'\)\]]+"
    r"|\b(?:[a-zA-Z0-9-]+\.)+(?:com|ng|org|net|xyz|top|click|tk|ml|ly|co|io|site|online|info|vip|gov|edu)(?:/[^\s<>\"'\)\]]*)?",
    re.IGNORECASE,
)

IPV4_REGEX = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")

FORENSICS_PROMPT = """You are a forensic document and payment-receipt analyst.
Inspect the attached image carefully for authenticity.
Extract:
- Whether this is a financial transfer receipt or payment alert screenshot
- Financial institution or payment app name (as displayed on the image)
- Sender name, amount, timestamp, and transaction reference / session ID
- All visible text (extracted_text)

Then scrutinize for visual, structural, and layout anomalies typical of forged receipts:
1. Mismatched font families, inconsistent font weights, or compression artifacts around the amount, recipient, or timestamp.
2. Blurry, stretched, outdated, or off-color logos and status icons.
3. Alignment glitches, uneven margins, inconsistent currency symbols, or malformed decimals.
4. Missing or inconsistent device status-bar details, or screenshot-of-a-screenshot degradation.
5. Impossible or contradictory fields (e.g., invalid time/date, contradictory "Successful" vs "Pending" status, dummy account numbers, or missing/malformed session references).

Be specific and evidence-based. Do not invent anomalies that are not visible."""


def analyze_receipt_forensics(
    client: genai.Client,
    model_name: str,
    image_bytes: bytes | None,
    image_mime_type: str | None = None,
    focus_notes: str = "",
) -> dict[str, Any]:
    """Run multimodal vision forensic analysis on an uploaded payment receipt."""
    if not image_bytes:
        return ReceiptForensicsResult(
            is_bank_receipt_or_alert=False,
            visual_anomalies=["No image was uploaded for visual forensics."],
            forensic_risk_assessment="Clean",
        ).model_dump()

    mime = image_mime_type or "image/png"
    prompt = FORENSICS_PROMPT
    if focus_notes.strip():
        prompt += f"\n\nAdditional focus: {focus_notes.strip()}"

    response = client.models.generate_content(
        model=model_name,
        contents=[
            types.Part.from_bytes(data=image_bytes, mime_type=mime),
            prompt,
        ],
        config=types.GenerateContentConfig(
            response_mime_type="application/json",
            response_schema=ReceiptForensicsResult,
            temperature=0.1,
        ),
    )

    result = ReceiptForensicsResult.model_validate_json(response.text)
    return result.model_dump()


def _normalize_url(raw_url: str) -> str:
    cleaned = raw_url.rstrip(".,;:!?)\"'")
    if not cleaned.lower().startswith(("http://", "https://")):
        return f"https://{cleaned}"
    return cleaned


def _detect_spoofing_structure(domain: str) -> str | None:
    """Detect structural domain spoofing patterns (hyphenated credential/brand lures)."""
    host = domain.lower().removeprefix("www.")
    primary_label = host.split(".")[0]
    tokens = [t for t in PHISHING_DOMAIN_TOKENS if t in primary_label]
    if "-" in primary_label and len(tokens) >= 2:
        return f"hyphenated credential-lure domain ({', '.join(tokens[:3])})"
    if len(tokens) >= 2:
        return f"multi-keyword verification domain ({', '.join(tokens[:3])})"
    return None


def inspect_urls(text: str) -> dict[str, Any]:
    """Extract URLs from text and check for spoofing structure, risky TLDs, and shorteners."""
    if not text or not text.strip():
        return UrlInspectionResult(
            urls_found=0,
            findings=[],
            highest_risk_score=0,
            summary="No text provided for URL inspection.",
        ).model_dump()

    raw_matches = URL_REGEX.findall(text)
    seen: set[str] = set()
    findings: list[UrlFinding] = []

    for raw in raw_matches:
        normalized = _normalize_url(raw)
        if normalized.lower() in seen:
            continue
        seen.add(normalized.lower())

        parsed = urlparse(normalized)
        domain = (parsed.hostname or "").lower()
        if not domain or "." not in domain:
            continue

        flags: list[str] = []
        score = 0

        is_shortener = domain in URL_SHORTENERS or any(
            domain.endswith(f".{short}") for short in URL_SHORTENERS
        )
        if is_shortener:
            flags.append(
                f"Uses a URL shortener ({domain}) that masks the final destination."
            )
            score += 35

        has_suspicious_tld = any(domain.endswith(tld) for tld in SUSPICIOUS_TLDS)
        if has_suspicious_tld:
            flags.append(
                f"Uses a high-risk top-level domain frequently abused in phishing ({domain})."
            )
            score += 35

        spoof_reason = _detect_spoofing_structure(domain)
        if spoof_reason:
            flags.append(
                f"Domain structure resembles a credential-harvesting lure: {spoof_reason}."
            )
            score += 45

        uses_ip = bool(IPV4_REGEX.match(domain))
        if uses_ip:
            flags.append("Uses a raw IP address instead of a registered domain name.")
            score += 45

        is_insecure_http = raw.lower().startswith("http://")
        if is_insecure_http:
            flags.append("Uses unencrypted HTTP instead of HTTPS.")
            score += 15

        lower_full = normalized.lower()
        phish_terms = [
            term for term in PHISHING_DOMAIN_TOKENS if term in lower_full
        ]
        if phish_terms and not is_shortener:
            flags.append(
                f"Contains sensitive account/verification terms in URL: {', '.join(phish_terms[:4])}."
            )
            score += 20

        score = min(score, 100)
        findings.append(
            UrlFinding(
                url=raw.rstrip(".,;:!?)\"'"),
                domain=domain,
                is_shortener=is_shortener,
                has_suspicious_tld=has_suspicious_tld,
                typosquat_target=spoof_reason,
                uses_ip_address=uses_ip,
                is_insecure_http=is_insecure_http,
                flags=flags,
                risk_score=score,
            )
        )

    highest = max((item.risk_score for item in findings), default=0)
    if not findings:
        summary = "No URLs detected in the submitted text."
    elif highest >= 60:
        summary = f"Detected {len(findings)} URL(s) with high phishing risk (peak {highest}/100)."
    elif highest >= 30:
        summary = f"Detected {len(findings)} URL(s) with suspicious characteristics (peak {highest}/100)."
    else:
        summary = f"Detected {len(findings)} URL(s) with no obvious structural spoofing signals."

    return UrlInspectionResult(
        urls_found=len(findings),
        findings=findings,
        highest_risk_score=highest,
        summary=summary,
    ).model_dump()


def match_scam_playbook(text: str) -> dict[str, Any]:
    """Match input text against behavioral fraud patterns in local JSON."""
    if not text or not text.strip():
        return PlaybookMatchResult(
            matches_found=0,
            total_risk_weight=0,
            matches=[],
            summary="No text provided to match against the fraud playbook.",
        ).model_dump()

    with PLAYBOOK_PATH.open("r", encoding="utf-8") as handle:
        playbook = json.load(handle)

    lowered = text.lower()
    matches: list[PlaybookMatch] = []

    for pattern in playbook.get("patterns", []):
        matched_keywords = [
            kw for kw in pattern.get("keywords", []) if kw.lower() in lowered
        ]
        has_strong_phrase = any(" " in kw for kw in matched_keywords)
        if len(matched_keywords) >= 2 or (len(matched_keywords) == 1 and has_strong_phrase):
            matches.append(
                PlaybookMatch(
                    pattern_id=pattern["id"],
                    name=pattern["name"],
                    category=pattern["category"],
                    risk_weight=int(pattern["risk_weight"]),
                    matched_keywords=matched_keywords,
                    tactics=pattern.get("tactics", []),
                    explanation=pattern.get("explanation", ""),
                )
            )

    matches.sort(key=lambda m: (len(m.matched_keywords), m.risk_weight), reverse=True)
    total_weight = min(sum(m.risk_weight for m in matches), 100)

    if not matches:
        summary = "No strong matches found in the behavioral fraud playbook."
    else:
        names = ", ".join(m.name for m in matches[:3])
        summary = f"Matched {len(matches)} behavioral fraud pattern(s): {names}."

    return PlaybookMatchResult(
        matches_found=len(matches),
        total_risk_weight=total_weight,
        matches=matches,
        summary=summary,
    ).model_dump()
