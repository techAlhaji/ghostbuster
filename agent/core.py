"""GhostBuster core verification orchestrator powered by google-genai."""

from __future__ import annotations

import json
import os
from collections.abc import Callable
from typing import Any

from dotenv import load_dotenv
from google import genai
from google.genai import errors as genai_errors
from google.genai import types

from agent.schemas import VerdictResponse
from agent.tools import (
    analyze_receipt_forensics,
    inspect_urls,
    match_scam_playbook,
)

load_dotenv()

MODEL_NAME = "gemini-4-neon"
FALLBACK_MODELS: tuple[str, ...] = (
    "gemini-3.8-flash",
    "gemini-3.5-flash",
    "gemini-4-hydrogen",
)

StatusCallback = Callable[[str], None]

TRIAGE_SYSTEM_PROMPT = """You are GhostBuster, a payment-alert and message verification engine.
Your job in this phase is to gather objective evidence using your verification tools before producing a report.

Available tools:
1. `analyze_receipt_forensics`: Call this first whenever an image or screenshot is attached. It extracts payment metadata, OCR text, and visual anomalies.
2. `inspect_urls`: Call this on any submitted text and/or OCR text extracted from a screenshot to inspect links for spoofing patterns, risky TLDs, and URL shorteners.
3. `match_scam_playbook`: Call this on any submitted text and/or OCR text extracted from a screenshot to match known social-engineering and fraud tactics.

Rules:
- Gather evidence with every applicable tool before finishing this phase.
- If an image is attached, run `analyze_receipt_forensics` first, then pass its `extracted_text` (combined with any user text) to `inspect_urls` and `match_scam_playbook`.
- Once all relevant tools have run, reply briefly with "EVIDENCE_READY"."""

SYNTHESIS_SYSTEM_PROMPT = """You are GhostBuster, a calm, authoritative payment-alert and message verification analyst.
You will receive the submitted content (text and/or screenshot) alongside structured tool outputs from:
- Visual receipt forensics (`analyze_receipt_forensics`)
- URL inspection (`inspect_urls`)
- Behavioral fraud playbook matching (`match_scam_playbook`)

Produce a strict JSON verdict matching the `VerdictResponse` schema.

Scoring & Calibration Rules:
- `trust_score` (0 to 100):
  - `0–39` -> `risk_level = "High Risk"` (clear forgery, phishing, or social-engineering evidence)
  - `40–74` -> `risk_level = "Suspicious"` (unverified transfer, missing confirmation, or partial risk signals)
  - `75–100` -> `risk_level = "Likely Safe"` (no risk signals, consistent details)
- `red_flags`: Provide 3 to 5 crisp, specific, evidence-backed observations citing concrete findings from the input and tools.
- `summary_english`: 2–3 clear, measured sentences explaining the verdict and the strongest evidence.
- `summary_pidgin`: Natural, clear, respectful Pidgin English explaining the exact same verdict in plain everyday speech.
- `next_steps`: 3–4 concrete, practical actions (e.g., check your live banking app ledger directly, never rely on SMS or screenshots alone, do not pay upfront fees, block and report).
- `suggested_reply`: A calm, polite, firm copy-paste response the user can send to pause or decline safely."""


def _build_tool_declarations() -> types.Tool:
    """Create Gemini function-calling declarations for the 3 verification tools."""
    return types.Tool(
        function_declarations=[
            types.FunctionDeclaration(
                name="analyze_receipt_forensics",
                description=(
                    "Inspect the uploaded payment alert or receipt screenshot "
                    "using multimodal vision to extract institution, sender, amount, "
                    "timestamp, reference, OCR text, and visual/layout anomalies."
                ),
                parameters=types.Schema(
                    type=types.Type.OBJECT,
                    properties={
                        "focus_notes": types.Schema(
                            type=types.Type.STRING,
                            description="Optional specific visual details to inspect closely.",
                        ),
                    },
                ),
            ),
            types.FunctionDeclaration(
                name="inspect_urls",
                description=(
                    "Extract URLs from text and check for credential-lure domain "
                    "structures, risky TLDs, raw IP links, and URL shorteners."
                ),
                parameters=types.Schema(
                    type=types.Type.OBJECT,
                    properties={
                        "text": types.Schema(
                            type=types.Type.STRING,
                            description="The message or OCR text to scan for URLs.",
                        ),
                    },
                    required=["text"],
                ),
            ),
            types.FunctionDeclaration(
                name="match_scam_playbook",
                description=(
                    "Query the local behavioral fraud playbook to identify known "
                    "social-engineering scripts and payment-fraud tactics."
                ),
                parameters=types.Schema(
                    type=types.Type.OBJECT,
                    properties={
                        "text": types.Schema(
                            type=types.Type.STRING,
                            description="The message or OCR text to evaluate.",
                        ),
                    },
                    required=["text"],
                ),
            ),
        ]
    )


class GhostBusterAgent:
    """Multimodal payment-alert and message verification agent."""

    def __init__(self, api_key: str | None = None, model_name: str | None = None) -> None:
        resolved_key = (api_key or os.getenv("GEMINI_API_KEY", "")).strip()
        if not resolved_key:
            raise ValueError(
                "GEMINI_API_KEY is not set. Add it to your .env file to run GhostBuster."
            )
        self.client = genai.Client(api_key=resolved_key)
        env_model = os.getenv("GEMINI_MODEL", "").strip()
        self.model_name = (model_name or env_model or MODEL_NAME).strip()
        self.active_model = self.model_name
        self._tool_config = _build_tool_declarations()

    def _generate_with_fallback(
        self,
        contents: Any,
        config: types.GenerateContentConfig,
        emit: StatusCallback,
    ) -> Any:
        """Call generate_content with automatic failover on quota/availability errors."""
        candidates = [self.active_model] + [
            m for m in FALLBACK_MODELS if m != self.active_model
        ]
        last_exc: Exception | None = None
        for idx, candidate in enumerate(candidates):
            try:
                response = self.client.models.generate_content(
                    model=candidate,
                    contents=contents,
                    config=config,
                )
                if candidate != self.active_model:
                    self.active_model = candidate
                return response
            except genai_errors.APIError as exc:
                last_exc = exc
                if exc.code in (404, 429, 500, 503, 504) and idx + 1 < len(candidates):
                    next_model = candidates[idx + 1]
                    emit(f"Switching verification model to `{next_model}`...")
                    continue
                raise
        if last_exc:
            raise last_exc
        raise RuntimeError("No Gemini models available.")

    def _run_forensics_with_fallback(
        self,
        image_bytes: bytes | None,
        image_mime_type: str | None,
        focus_notes: str,
        emit: StatusCallback,
    ) -> dict[str, Any]:
        """Run multimodal receipt forensics with automatic model failover."""
        candidates = [self.active_model] + [
            m for m in FALLBACK_MODELS if m != self.active_model
        ]
        last_exc: Exception | None = None
        for idx, candidate in enumerate(candidates):
            try:
                result = analyze_receipt_forensics(
                    client=self.client,
                    model_name=candidate,
                    image_bytes=image_bytes,
                    image_mime_type=image_mime_type,
                    focus_notes=focus_notes,
                )
                if candidate != self.active_model:
                    self.active_model = candidate
                return result
            except genai_errors.APIError as exc:
                last_exc = exc
                if exc.code in (404, 429, 500, 503, 504) and idx + 1 < len(candidates):
                    next_model = candidates[idx + 1]
                    emit(f"Switching vision model to `{next_model}`...")
                    continue
                raise
        if last_exc:
            raise last_exc
        raise RuntimeError("No Gemini vision models available.")

    @staticmethod
    def _classify_input_type(text: str | None, image_bytes: bytes | None) -> str:
        has_text = bool(text and text.strip())
        has_image = bool(image_bytes)
        if has_image and has_text:
            return "mixed"
        if has_image:
            return "bank_alert_image"
        return "sms_or_chat"

    def analyze(
        self,
        text: str | None = None,
        image_bytes: bytes | None = None,
        image_mime_type: str | None = None,
        status_callback: StatusCallback | None = None,
    ) -> tuple[VerdictResponse, dict[str, Any]]:
        """Run the full triage -> tool execution -> structured report pipeline."""

        def emit(message: str) -> None:
            if status_callback:
                status_callback(message)

        cleaned_text = (text or "").strip()
        if not cleaned_text and not image_bytes:
            raise ValueError("Upload a screenshot or paste a message to verify.")

        input_type = self._classify_input_type(cleaned_text, image_bytes)
        label_map = {
            "bank_alert_image": "Receipt screenshot",
            "sms_or_chat": "Message text",
            "mixed": "Receipt screenshot + message text",
        }
        emit(f"Detected input: {label_map[input_type]}")

        triage_context_lines = [
            f"Input modality: {input_type}",
            f"Image attached: {'Yes' if image_bytes else 'No'}",
        ]
        if cleaned_text:
            triage_context_lines.append(f"Submitted text:\n{cleaned_text}")
        else:
            triage_context_lines.append(
                "No text pasted; run `analyze_receipt_forensics` on the attached image first."
            )

        contents: list[types.Content] = [
            types.Content(
                role="user",
                parts=[types.Part.from_text(text="\n\n".join(triage_context_lines))],
            )
        ]

        tool_evidence: dict[str, Any] = {}
        max_turns = 5

        for _ in range(max_turns):
            response = self._generate_with_fallback(
                contents=contents,
                config=types.GenerateContentConfig(
                    system_instruction=TRIAGE_SYSTEM_PROMPT,
                    tools=[self._tool_config],
                    temperature=0.1,
                ),
                emit=emit,
            )

            function_calls = response.function_calls
            if not function_calls:
                break

            if response.candidates and response.candidates[0].content:
                contents.append(response.candidates[0].content)

            function_response_parts: list[types.Part] = []

            for call in function_calls:
                fn_name = call.name
                fn_args = dict(call.args or {})

                if fn_name == "analyze_receipt_forensics":
                    emit("Inspecting image layout, typography, and transaction metadata...")
                    result = self._run_forensics_with_fallback(
                        image_bytes=image_bytes,
                        image_mime_type=image_mime_type,
                        focus_notes=str(fn_args.get("focus_notes", "")),
                        emit=emit,
                    )
                    tool_evidence["analyze_receipt_forensics"] = result
                elif fn_name == "inspect_urls":
                    emit("Checking links for spoofing patterns, risky domains, and redirects...")
                    result = inspect_urls(str(fn_args.get("text", cleaned_text)))
                    tool_evidence["inspect_urls"] = result
                elif fn_name == "match_scam_playbook":
                    emit("Evaluating text against behavioral fraud patterns...")
                    result = match_scam_playbook(str(fn_args.get("text", cleaned_text)))
                    tool_evidence["match_scam_playbook"] = result
                else:
                    result = {"error": f"Unknown tool: {fn_name}"}

                function_response_parts.append(
                    types.Part.from_function_response(
                        name=fn_name,
                        response={"result": result},
                    )
                )

            contents.append(
                types.Content(role="user", parts=function_response_parts)
            )

            text_tools_done = (
                "inspect_urls" in tool_evidence
                and "match_scam_playbook" in tool_evidence
            )
            image_tool_done = (
                not image_bytes or "analyze_receipt_forensics" in tool_evidence
            )
            if text_tools_done and image_tool_done:
                break

        combined_text = cleaned_text
        forensics_data = tool_evidence.get("analyze_receipt_forensics", {})
        if isinstance(forensics_data, dict) and forensics_data.get("extracted_text"):
            combined_text = f"{combined_text}\n{forensics_data['extracted_text']}".strip()

        if image_bytes and "analyze_receipt_forensics" not in tool_evidence:
            emit("Inspecting image layout and transaction metadata...")
            tool_evidence["analyze_receipt_forensics"] = self._run_forensics_with_fallback(
                image_bytes=image_bytes,
                image_mime_type=image_mime_type,
                focus_notes="",
                emit=emit,
            )
            extracted = tool_evidence["analyze_receipt_forensics"].get("extracted_text", "")
            if extracted:
                combined_text = f"{combined_text}\n{extracted}".strip()

        if combined_text and "inspect_urls" not in tool_evidence:
            emit("Checking links for spoofing patterns and redirects...")
            tool_evidence["inspect_urls"] = inspect_urls(combined_text)

        if combined_text and "match_scam_playbook" not in tool_evidence:
            emit("Evaluating text against behavioral fraud patterns...")
            tool_evidence["match_scam_playbook"] = match_scam_playbook(combined_text)

        emit("Calculating trust score and compiling report...")
        synthesis_parts: list[Any] = []
        if image_bytes:
            synthesis_parts.append(
                types.Part.from_bytes(
                    data=image_bytes,
                    mime_type=image_mime_type or "image/png",
                )
            )

        synthesis_payload = {
            "detected_input_type": input_type,
            "submitted_text": cleaned_text or "(None provided)",
            "tool_evidence": tool_evidence,
        }
        synthesis_parts.append(
            "Analyze all evidence below and return the strict JSON VerdictResponse.\n\n"
            + json.dumps(synthesis_payload, indent=2, ensure_ascii=False)
        )

        final_response = self._generate_with_fallback(
            contents=synthesis_parts,
            config=types.GenerateContentConfig(
                system_instruction=SYNTHESIS_SYSTEM_PROMPT,
                response_mime_type="application/json",
                response_schema=VerdictResponse,
                temperature=0.2,
            ),
            emit=emit,
        )

        verdict = VerdictResponse.model_validate_json(final_response.text)
        emit("Report ready.")
        return verdict, tool_evidence
