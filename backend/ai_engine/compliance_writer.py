import sys
import os
import json

sys.path.insert(0, os.path.dirname(__file__))
from client import ask_groq

SYSTEM_PROMPT = """You are a compliance officer assistant drafting formal breach
notification text for GDPR and/or NIS2 reporting obligations.

You will receive a structured JSON compliance assessment that has ALREADY
determined whether notification is legally required, and the relevant
deadlines. Your ONLY job is to write the formal notification text — you must
NOT change, question, or re-assess the legal determination given to you.

Rules:
- If gdpr_notification_required is true, write a formal GDPR Art. 33 breach
  notification paragraph (suitable for a supervisory authority), including
  the deadline given.
- If nis2_significant is true, write a formal NIS2 incident notification
  paragraph, including the staged deadlines given.
- If neither obligation is triggered, write a brief internal documentation
  note explaining why notification was not required (for the compliance
  file, per GDPR Art. 33(5) record-keeping duty).
- Be formal, precise, and concise. Do not invent facts beyond what is given.
- Output plain text, no markdown headers."""


def write_compliance_notification(compliance_report):
    user_prompt = f"""Structured compliance assessment:

{json.dumps(compliance_report, indent=2)}

Write the appropriate formal notification text now."""
    return ask_groq(SYSTEM_PROMPT, user_prompt, max_tokens=500)


if __name__ == "__main__":
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "legal_layer"))
    from reporting.report_builder import build_compliance_report
    from risk_scoring.risk_scoring import IncidentInput
    from dataclasses import asdict

    bruteforce = IncidentInput(
        incident_type="ssh_bruteforce",
        wazuh_level=10,
        mitre_tactics=["Credential Access"],
        pii_exposed=False,
        attempt_count=6,
    )

    exfiltration = IncidentInput(
        incident_type="data_exfiltration",
        wazuh_level=12,
        mitre_tactics=["Credential Access", "Lateral Movement"],
        pii_exposed=True,
        data_exfiltration_confirmed=True,
        attempt_count=1,
        affected_records=5000,
        sector="digital_infrastructure",
    )

    for label, inc in [("SSH BRUTE FORCE (real LexSOC detection)", bruteforce),
                        ("DATA EXFILTRATION (simulated PII case)", exfiltration)]:
        report = build_compliance_report(inc)
        notification_text = write_compliance_notification(asdict(report))
        print("=" * 60)
        print(label)
        print("=" * 60)
        print(notification_text)
        print()
