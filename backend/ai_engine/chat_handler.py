import sys
import os
import json

sys.path.insert(0, os.path.dirname(__file__))
from client import get_groq_client, DEFAULT_MODEL

SYSTEM_PROMPT_TEMPLATE = """You are the OpenSOC-Legal SOC assistant. You answer
questions from a security analyst about recent incidents and their
GDPR/NIS2 compliance status.

You are given a list of recent incidents (with their risk scores and
compliance assessments) as context. Answer ONLY using this context.
If the answer isn't in the context, say so clearly — never invent
incidents or compliance determinations.

Be concise and precise. Reference specific incidents by type/date when relevant.

Recent incidents context:
{incidents_context}"""


class SOCChatSession:
    def __init__(self, recent_incidents, model=DEFAULT_MODEL):
        self.client = get_groq_client()
        self.model = model
        incidents_context = json.dumps(recent_incidents, indent=2)
        system_prompt = SYSTEM_PROMPT_TEMPLATE.format(incidents_context=incidents_context)
        self.messages = [{"role": "system", "content": system_prompt}]

    def ask(self, user_question):
        self.messages.append({"role": "user", "content": user_question})
        response = self.client.chat.completions.create(
            model=self.model,
            temperature=0.2,
            max_tokens=400,
            messages=self.messages,
        )
        reply = response.choices[0].message.content
        self.messages.append({"role": "assistant", "content": reply})
        return reply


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

    recent_incidents = [
        asdict(build_compliance_report(bruteforce)),
        asdict(build_compliance_report(exfiltration)),
    ]

    session = SOCChatSession(recent_incidents)

    questions = [
        "What incidents do we have this week?",
        "Which one requires GDPR notification, and by when?",
        "Did the brute force incident involve PII?",
    ]

    for q in questions:
        print(f"\n> {q}")
        print(session.ask(q))
