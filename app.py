"""GhostBuster — Payment Alert & Message Verification Web App."""

from __future__ import annotations

import html
import os
from typing import Any

import streamlit as st
from dotenv import load_dotenv

from agent.core import GhostBusterAgent
from agent.schemas import VerdictResponse
from data.demo_cases import DEMO_CASES

load_dotenv()

st.set_page_config(
    page_title="GhostBuster — Payment & Message Verification",
    page_icon="G",
    layout="centered",
    initial_sidebar_state="collapsed",
)

CUSTOM_CSS = """
<style>
    @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');

    html, body, [class*="css"], .stApp {
        font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
        background-color: #f8fafc;
        color: #0f172a;
    }

    /* Hide default Streamlit chrome for a clean standalone product feel */
    #MainMenu, footer, [data-testid="stHeader"], [data-testid="stDecoration"] {
        display: none !important;
    }

    .block-container {
        max-width: 920px;
        padding-top: 1.5rem;
        padding-bottom: 4rem;
        padding-left: 1.5rem;
        padding-right: 1.5rem;
    }

    /* Minimal top navigation bar */
    .gb-nav {
        display: flex;
        align-items: center;
        justify-content: space-between;
        padding-bottom: 1.15rem;
        margin-bottom: 2rem;
        border-bottom: 1px solid #e2e8f0;
    }
    .gb-brand {
        display: flex;
        align-items: center;
        gap: 0.6rem;
        font-size: 1.02rem;
        font-weight: 700;
        letter-spacing: -0.02em;
        color: #0f172a;
    }
    .gb-status-dot {
        display: inline-flex;
        align-items: center;
        gap: 0.45rem;
        font-size: 0.8rem;
        font-weight: 500;
        color: #475569;
        background: #ffffff;
        border: 1px solid #e2e8f0;
        border-radius: 999px;
        padding: 0.25rem 0.7rem;
    }
    .gb-dot {
        width: 7px;
        height: 7px;
        border-radius: 50%;
        background: #10b981;
        display: inline-block;
    }

    /* Page heading */
    .gb-heading {
        margin-bottom: 1.5rem;
    }
    .gb-heading h1 {
        font-size: 1.75rem;
        font-weight: 700;
        letter-spacing: -0.025em;
        color: #0f172a;
        margin: 0 0 0.4rem 0;
        line-height: 1.25;
    }
    .gb-heading p {
        font-size: 0.95rem;
        color: #64748b;
        margin: 0;
        line-height: 1.55;
    }

    /* Micro-labels */
    .gb-label {
        font-size: 0.75rem;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.05em;
        color: #64748b;
        margin-bottom: 0.5rem;
    }

    /* Refine Streamlit inputs & containers */
    [data-testid="stVerticalBlockBorderWrapper"] {
        background: #ffffff !important;
        border: 1px solid #e2e8f0 !important;
        border-radius: 12px !important;
        box-shadow: 0 1px 3px rgba(15, 23, 42, 0.03) !important;
        padding: 1.25rem !important;
    }

    .stTextArea textarea {
        background-color: #ffffff !important;
        border: 1px solid #cbd5e1 !important;
        border-radius: 8px !important;
        font-size: 0.92rem !important;
        color: #0f172a !important;
        line-height: 1.55 !important;
    }
    .stTextArea textarea:focus {
        border-color: #0f172a !important;
        box-shadow: 0 0 0 2px rgba(15, 23, 42, 0.08) !important;
    }

    [data-testid="stFileUploaderDropzone"] {
        background-color: #f8fafc !important;
        border: 1px dashed #cbd5e1 !important;
        border-radius: 8px !important;
        padding: 1.25rem 1rem !important;
    }

    /* Buttons */
    .stButton > button {
        border-radius: 8px !important;
        font-weight: 500 !important;
        font-size: 0.875rem !important;
        padding: 0.5rem 0.95rem !important;
        transition: all 0.15s ease !important;
    }
    .stButton > button[kind="primary"] {
        background-color: #0f172a !important;
        border: 1px solid #0f172a !important;
        color: #ffffff !important;
    }
    .stButton > button[kind="primary"]:hover {
        background-color: #1e293b !important;
        border-color: #1e293b !important;
    }
    .stButton > button[kind="secondary"] {
        background-color: #ffffff !important;
        border: 1px solid #e2e8f0 !important;
        color: #334155 !important;
    }
    .stButton > button[kind="secondary"]:hover {
        background-color: #f1f5f9 !important;
        border-color: #cbd5e1 !important;
        color: #0f172a !important;
    }

    /* Verdict summary card */
    .gb-report-header {
        background: #ffffff;
        border: 1px solid #e2e8f0;
        border-radius: 12px;
        padding: 1.4rem 1.5rem;
        margin-top: 1.25rem;
        margin-bottom: 1rem;
        box-shadow: 0 1px 3px rgba(15, 23, 42, 0.03);
    }
    .gb-report-top {
        display: flex;
        align-items: flex-start;
        justify-content: space-between;
        gap: 1.5rem;
        flex-wrap: wrap;
    }
    .gb-badge {
        display: inline-flex;
        align-items: center;
        gap: 0.4rem;
        padding: 0.24rem 0.65rem;
        border-radius: 999px;
        font-size: 0.78rem;
        font-weight: 600;
    }
    .gb-badge-red { background: #fee2e2; color: #991b1b; }
    .gb-badge-amber { background: #fef3c7; color: #92400e; }
    .gb-badge-green { background: #dcfce7; color: #166534; }
    .gb-badge-muted {
        background: #f1f5f9;
        color: #475569;
        margin-left: 0.4rem;
    }

    .gb-score-block {
        text-align: right;
        min-width: 120px;
    }
    .gb-score-value {
        font-size: 2rem;
        font-weight: 700;
        letter-spacing: -0.03em;
        line-height: 1;
        color: #0f172a;
    }
    .gb-score-denom {
        font-size: 0.95rem;
        font-weight: 500;
        color: #94a3b8;
    }
    .gb-score-caption {
        font-size: 0.75rem;
        color: #64748b;
        margin-top: 0.2rem;
    }

    .gb-meter-track {
        width: 100%;
        height: 6px;
        background: #f1f5f9;
        border-radius: 999px;
        margin-top: 1.15rem;
        overflow: hidden;
    }
    .gb-meter-fill {
        height: 100%;
        border-radius: 999px;
    }

    /* Clean report list items */
    .gb-card {
        background: #ffffff;
        border: 1px solid #e2e8f0;
        border-radius: 12px;
        padding: 1.25rem 1.4rem;
        margin-bottom: 1rem;
    }
    .gb-summary-text {
        font-size: 0.96rem;
        line-height: 1.65;
        color: #1e293b;
        margin: 0;
    }
    .gb-list {
        list-style: none;
        padding: 0;
        margin: 0;
    }
    .gb-list li {
        display: flex;
        align-items: flex-start;
        gap: 0.75rem;
        padding: 0.7rem 0;
        border-bottom: 1px solid #f1f5f9;
        font-size: 0.92rem;
        line-height: 1.55;
        color: #334155;
    }
    .gb-list li:last-child {
        border-bottom: none;
        padding-bottom: 0;
    }
    .gb-list li:first-child {
        padding-top: 0.2rem;
    }
    .gb-bullet {
        width: 6px;
        height: 6px;
        border-radius: 50%;
        margin-top: 0.52rem;
        flex-shrink: 0;
    }
    .gb-step-num {
        font-size: 0.78rem;
        font-weight: 600;
        color: #475569;
        background: #f1f5f9;
        border-radius: 6px;
        min-width: 22px;
        height: 22px;
        display: inline-flex;
        align-items: center;
        justify-content: center;
        margin-top: 0.1rem;
        flex-shrink: 0;
    }

    /* Tabs styling */
    .stTabs [data-baseweb="tab-list"] {
        gap: 1.25rem;
        border-bottom: 1px solid #e2e8f0;
    }
    .stTabs [data-baseweb="tab"] {
        font-size: 0.88rem;
        font-weight: 500;
        color: #64748b;
        padding: 0.55rem 0.1rem;
    }
    .stTabs [aria-selected="true"] {
        color: #0f172a !important;
        font-weight: 600 !important;
    }

    .gb-meta-grid {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
        gap: 0.75rem;
        margin-top: 0.5rem;
    }
    .gb-meta-cell {
        background: #f8fafc;
        border: 1px solid #e2e8f0;
        border-radius: 8px;
        padding: 0.65rem 0.8rem;
    }
    .gb-meta-key {
        font-size: 0.72rem;
        color: #64748b;
        text-transform: uppercase;
        letter-spacing: 0.04em;
        margin-bottom: 0.2rem;
    }
    .gb-meta-val {
        font-size: 0.88rem;
        font-weight: 600;
        color: #0f172a;
        word-break: break-word;
    }
</style>
"""

st.markdown(CUSTOM_CSS, unsafe_allow_html=True)

BRAND_SVG = """
<svg width="22" height="22" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">
  <rect width="24" height="24" rx="6" fill="#0F172A"/>
  <path d="M12 5.5L17.5 8V12.2C17.5 15.55 15.15 18.45 12 19.3C8.85 18.45 6.5 15.55 6.5 12.2V8L12 5.5Z"
        stroke="#FFFFFF" stroke-width="1.6" stroke-linejoin="round"/>
  <path d="M9.7 12.2L11.2 13.7L14.5 10.4" stroke="#10B981" stroke-width="1.7"
        stroke-linecap="round" stroke-linejoin="round"/>
</svg>
"""


def _init_session_state() -> None:
    defaults: dict[str, Any] = {
        "input_text": "",
        "verdict": None,
        "tool_evidence": None,
        "trace_steps": [],
        "language_mode": "English",
        "auto_run_sample": False,
    }
    for key, value in defaults.items():
        if key not in st.session_state:
            st.session_state[key] = value


def _score_tokens(trust_score: int) -> tuple[str, str, str]:
    """Return (badge_class, bar_hex, bullet_hex) from Trust Score thresholds."""
    if trust_score < 40:
        return "gb-badge-red", "#dc2626", "#dc2626"
    if trust_score < 75:
        return "gb-badge-amber", "#d97706", "#d97706"
    return "gb-badge-green", "#059669", "#059669"


def _render_evidence_tab(tool_evidence: dict[str, Any] | None) -> None:
    if not tool_evidence:
        st.caption("No supplementary evidence recorded.")
        return

    forensics = tool_evidence.get("analyze_receipt_forensics")
    if isinstance(forensics, dict) and forensics.get("is_bank_receipt_or_alert"):
        st.markdown('<div class="gb-label">Extracted Receipt Details</div>', unsafe_allow_html=True)
        fields = [
            ("Institution", forensics.get("bank_or_app_name", "Unknown")),
            ("Sender", forensics.get("sender_name", "Not visible")),
            ("Amount", forensics.get("amount", "Not visible")),
            ("Timestamp", forensics.get("timestamp", "Not visible")),
            ("Reference", forensics.get("reference_number", "Not visible")),
            ("Visual Assessment", forensics.get("forensic_risk_assessment", "Unknown")),
        ]
        cells = "".join(
            f'<div class="gb-meta-cell">'
            f'<div class="gb-meta-key">{html.escape(k)}</div>'
            f'<div class="gb-meta-val">{html.escape(str(v))}</div>'
            f"</div>"
            for k, v in fields
        )
        st.markdown(f'<div class="gb-meta-grid">{cells}</div>', unsafe_allow_html=True)
        st.markdown("")

    url_data = tool_evidence.get("inspect_urls")
    if isinstance(url_data, dict):
        st.markdown('<div class="gb-label">Link Inspection</div>', unsafe_allow_html=True)
        findings = url_data.get("findings") or []
        if not findings:
            st.caption("No URLs found in the submitted content.")
        else:
            for item in findings:
                domain = html.escape(str(item.get("domain", "")))
                risk = int(item.get("risk_score", 0))
                flags = item.get("flags") or []
                flag_lines = "".join(
                    f"<li><span class='gb-bullet' style='background:#64748b'></span><span>{html.escape(str(f))}</span></li>"
                    for f in flags
                )
                st.markdown(
                    f"""
                    <div class="gb-card">
                        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:0.5rem;">
                            <span style="font-weight:600;font-size:0.9rem;color:#0f172a;">{domain}</span>
                            <span class="gb-badge gb-badge-muted">Risk {risk}/100</span>
                        </div>
                        <ul class="gb-list">{flag_lines}</ul>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

    playbook = tool_evidence.get("match_scam_playbook")
    if isinstance(playbook, dict):
        st.markdown('<div class="gb-label">Matched Behavioral Patterns</div>', unsafe_allow_html=True)
        matches = playbook.get("matches") or []
        if not matches:
            st.caption("No known behavioral fraud scripts matched.")
        else:
            for match in matches:
                name = html.escape(str(match.get("name", "")))
                explanation = html.escape(str(match.get("explanation", "")))
                kws = ", ".join(str(k) for k in match.get("matched_keywords", [])[:6])
                st.markdown(
                    f"""
                    <div class="gb-card">
                        <div style="font-weight:600;font-size:0.92rem;color:#0f172a;margin-bottom:0.25rem;">
                            {name}
                        </div>
                        <p style="font-size:0.87rem;color:#475569;margin:0 0 0.45rem 0;line-height:1.5;">
                            {explanation}
                        </p>
                        <div style="font-size:0.78rem;color:#64748b;">
                            Signals: {html.escape(kws)}
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

    with st.expander("Raw JSON Output", expanded=False):
        st.json(tool_evidence)


def _render_report(
    verdict: VerdictResponse,
    tool_evidence: dict[str, Any] | None,
) -> None:
    badge_cls, bar_hex, bullet_hex = _score_tokens(verdict.trust_score)
    modality_label = {
        "bank_alert_image": "Receipt Screenshot",
        "sms_or_chat": "Message Text",
        "mixed": "Screenshot + Text",
    }.get(verdict.input_type, verdict.input_type)

    fill_pct = max(4, min(100, verdict.trust_score))

    st.markdown(
        f"""
        <div class="gb-report-header">
            <div class="gb-report-top">
                <div>
                    <div style="margin-bottom: 0.55rem;">
                        <span class="gb-badge {badge_cls}">{html.escape(verdict.risk_level)}</span>
                        <span class="gb-badge gb-badge-muted">{html.escape(modality_label)}</span>
                    </div>
                    <div style="font-size: 1.12rem; font-weight: 600; color: #0f172a; letter-spacing: -0.015em;">
                        Verification Report
                    </div>
                    <div style="font-size: 0.85rem; color: #64748b; margin-top: 0.15rem;">
                        Assessed across visual forensics, link structure, and behavioral signals.
                    </div>
                </div>
                <div class="gb-score-block">
                    <div class="gb-score-value">
                        {verdict.trust_score}<span class="gb-score-denom"> / 100</span>
                    </div>
                    <div class="gb-score-caption">Trust Score</div>
                </div>
            </div>
            <div class="gb-meter-track">
                <div class="gb-meter-fill" style="width: {fill_pct}%; background: {bar_hex};"></div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    tab_summary, tab_actions, tab_evidence = st.tabs(
        ["Summary & Findings", "Next Steps & Reply", "Evidence Log"]
    )

    with tab_summary:
        lang = st.radio(
            "Language",
            options=["English", "Pidgin"],
            horizontal=True,
            key="language_mode",
            label_visibility="collapsed",
        )
        summary_body = (
            verdict.summary_english if lang == "English" else verdict.summary_pidgin
        )
        st.markdown(
            f"""
            <div class="gb-card">
                <div class="gb-label">Assessment</div>
                <p class="gb-summary-text">{html.escape(summary_body)}</p>
            </div>
            """,
            unsafe_allow_html=True,
        )

        findings_title = (
            "Verification Notes" if verdict.trust_score >= 75 else "Key Findings"
        )
        findings_html = "".join(
            f"<li><span class='gb-bullet' style='background:{bullet_hex};'></span>"
            f"<span>{html.escape(item)}</span></li>"
            for item in verdict.red_flags
        )
        st.markdown(
            f"""
            <div class="gb-card">
                <div class="gb-label">{findings_title}</div>
                <ul class="gb-list">{findings_html}</ul>
            </div>
            """,
            unsafe_allow_html=True,
        )

    with tab_actions:
        steps_html = "".join(
            f"<li><span class='gb-step-num'>{idx}</span>"
            f"<span>{html.escape(step)}</span></li>"
            for idx, step in enumerate(verdict.next_steps, start=1)
        )
        st.markdown(
            f"""
            <div class="gb-card">
                <div class="gb-label">Recommended Actions</div>
                <ul class="gb-list">{steps_html}</ul>
            </div>
            """,
            unsafe_allow_html=True,
        )

        st.markdown('<div class="gb-label">Suggested Reply</div>', unsafe_allow_html=True)
        st.code(verdict.suggested_reply, language=None)

    with tab_evidence:
        _render_evidence_tab(tool_evidence)


def _run_verification(
    text: str,
    image_bytes: bytes | None,
    image_mime_type: str | None,
) -> None:
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key:
        st.error(
            "API key not configured. Add `GEMINI_API_KEY` to your `.env` file and restart."
        )
        return

    trace_steps: list[str] = []
    with st.status("Running verification checks...", expanded=True) as status:
        def on_step(message: str) -> None:
            trace_steps.append(message)
            status.update(label=message)
            st.write(message)

        try:
            agent = GhostBusterAgent(api_key=api_key)
            verdict, evidence = agent.analyze(
                text=text,
                image_bytes=image_bytes,
                image_mime_type=image_mime_type,
                status_callback=on_step,
            )
            st.session_state["verdict"] = verdict
            st.session_state["tool_evidence"] = evidence
            st.session_state["trace_steps"] = trace_steps
            status.update(
                label=f"Verification complete — {verdict.risk_level} ({verdict.trust_score}/100)",
                state="complete",
                expanded=False,
            )
        except Exception as exc:  # noqa: BLE001
            status.update(label="Verification could not be completed", state="error")
            st.error(f"Error: {exc}")


def main() -> None:
    _init_session_state()

    # Clean minimal navigation bar
    st.markdown(
        f"""
        <div class="gb-nav">
            <div class="gb-brand">{BRAND_SVG}<span>GhostBuster</span></div>
            <div class="gb-status-dot"><span class="gb-dot"></span>Ready</div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Editorial page header
    st.markdown(
        """
        <div class="gb-heading">
            <h1>Verify a payment alert or message</h1>
            <p>
                Upload a transfer receipt, paste a suspicious message, or submit both
                to inspect visual authenticity, links, and social-engineering patterns.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Single-surface white input card
    with st.container(border=True):
        col_upload, col_text = st.columns([1, 1.35], gap="large")

        with col_upload:
            st.markdown('<div class="gb-label">Receipt or Alert Screenshot</div>', unsafe_allow_html=True)
            uploaded_file = st.file_uploader(
                "Upload screenshot",
                type=["png", "jpg", "jpeg"],
                label_visibility="collapsed",
            )
            if uploaded_file is not None:
                st.image(uploaded_file, use_container_width=True)

        with col_text:
            st.markdown('<div class="gb-label">Message or SMS Content</div>', unsafe_allow_html=True)
            suspicious_text = st.text_area(
                "Message content",
                key="input_text",
                height=165,
                label_visibility="collapsed",
                placeholder="Paste the SMS, chat message, link, or transfer claim you want to check...",
            )

        st.markdown('<div class="gb-label" style="margin-top:0.5rem;">Try a Sample</div>', unsafe_allow_html=True)
        sample_cols = st.columns(len(DEMO_CASES), gap="small")
        for col, case in zip(sample_cols, DEMO_CASES):
            with col:
                if st.button(
                    case.label,
                    help=case.description,
                    use_container_width=True,
                    key=f"sample_{case.id}",
                ):
                    st.session_state["input_text"] = case.sample_text
                    st.session_state["auto_run_sample"] = True
                    st.rerun()

        st.markdown("<div style='height:0.65rem;'></div>", unsafe_allow_html=True)
        btn_verify, btn_clear = st.columns([4, 1], gap="small")
        with btn_verify:
            verify_clicked = st.button(
                "Run Verification",
                type="primary",
                use_container_width=True,
            )
        with btn_clear:
            if st.button("Clear", use_container_width=True):
                st.session_state["input_text"] = ""
                st.session_state["verdict"] = None
                st.session_state["tool_evidence"] = None
                st.session_state["trace_steps"] = []
                st.session_state["auto_run_sample"] = False
                st.rerun()

    should_run = verify_clicked or st.session_state.pop("auto_run_sample", False)

    if should_run:
        image_bytes = uploaded_file.getvalue() if uploaded_file is not None else None
        image_mime = uploaded_file.type if uploaded_file is not None else None
        if not suspicious_text.strip() and not image_bytes:
            st.warning("Upload a screenshot or paste a message before running verification.")
        else:
            _run_verification(suspicious_text, image_bytes, image_mime)

    if st.session_state["verdict"] is not None:
        if not should_run and st.session_state["trace_steps"]:
            with st.expander("Verification Steps", expanded=False):
                for step in st.session_state["trace_steps"]:
                    st.write(f"- {step}")

        _render_report(
            st.session_state["verdict"],
            st.session_state["tool_evidence"],
        )


if __name__ == "__main__":
    main()
