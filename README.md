# GhostBuster

GhostBuster is a payment-alert and message verification tool that inspects transfer screenshots, links, and suspicious messages for signs of forgery, phishing, and social engineering.

## Capabilities
- **Receipt & Alert Forensics**: Extracts key transaction details from uploaded screenshots and flags typography, layout, metadata, and status inconsistencies.
- **URL Inspection**: Detects credential-lure domain structures, high-risk top-level domains, raw IP links, unencrypted endpoints, and URL shorteners.
- **Behavioral Fraud Analysis**: Evaluates messages against common social-engineering tactics including account suspension threats, advance-fee offers, overpayment reversal tricks, and OTP hijacks.
- **Clear, Actionable Reports**: Calibrated Trust Score (`0–100`), Plain English and Pidgin explanations, concrete next steps, and a copyable reply.

## Local Setup

1. **Create and activate a virtual environment**
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   ```

2. **Install dependencies**
   ```powershell
   pip install -r requirements.txt
   ```

3. **Configure environment variables**
   ```powershell
   Copy-Item .env.example .env
   ```
   Set `GEMINI_API_KEY` inside `.env`.

4. **Run the application**
   ```powershell
   streamlit run app.py
   ```
