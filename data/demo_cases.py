"""Built-in sample cases for quick testing in GhostBuster."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class DemoCase:
    """Represents a sample verification scenario."""

    id: str
    label: str
    badge: str
    description: str
    sample_text: str


DEMO_CASES: list[DemoCase] = [
    DemoCase(
        id="account_security_sms",
        label="Account Security SMS",
        badge="Phishing",
        description="Urgent account restriction threat with a lookalike verification link.",
        sample_text=(
            "Security-Alert: Dear Customer, due to a new regulatory directive, your "
            "account and BVN will be SUSPENDED within 12 hours. Re-verify your "
            "profile immediately to avoid permanent restriction: "
            "https://secure-account-verify.xyz/update-now or call Support Desk on "
            "0809-555-0192."
        ),
    ),
    DemoCase(
        id="unsolicited_job_offer",
        label="Unsolicited Job Invite",
        badge="Advance Fee",
        description="Short-notice interview invite requesting an upfront verification fee.",
        sample_text=(
            "CONGRATULATIONS! You have been shortlisted for an immediate Graduate "
            "Trainee & Operations role at Crestview Global Services. Salary: "
            "350,000/month. Interview is TOMORROW 8:30 AM sharp. Invitation Passcode: "
            "CVG-449. Note: All candidates must pay a 15,000 verification & medical "
            "test fee to HR before entering the hall. Confirm via "
            "bit.ly/crestview-hr-portal."
        ),
    ),
    DemoCase(
        id="overpayment_refund_plea",
        label="Overpayment Refund Plea",
        badge="Fake Alert",
        description="Spoofed credit alert combined with an urgent refund request.",
        sample_text=(
            "Credit Alert! Acct: 012****891 Amt: 150,000.00 CR Desc: "
            "TRF/CHUKWUEMEKA OKAFOR Avail Bal: 152,400.00 Date: Today.\n\n"
            "Follow-up message from buyer: 'Sorry I mistakenly typed an extra zero! "
            "I wanted to send 15,000 for the order, not 150,000. My bank network is "
            "slow right now so it might still show pending on your app—please help "
            "me refund the 135,000 balance to my brother's account 9012345678 "
            "(Tunde Adebayo) urgently, I am at the hospital and cannot pick calls.'"
        ),
    ),
]
