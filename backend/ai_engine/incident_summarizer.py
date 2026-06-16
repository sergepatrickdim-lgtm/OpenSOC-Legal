import sys
import os
from dataclasses import dataclass

sys.path.insert(0, os.path.dirname(__file__))
from client import ask_groq

SYSTEM_PROMPT = """You are a SOC (Security Operations Center) analyst assistant.
You receive structured facts about a security incident detected by a SIEM (Wazuh).
Your job: write a concise, professional incident summary for a SOC analyst.

Structure your response in exactly 3 short sections, each 1-3 sentences:
1. WHAT HAPPENED — plain-language description of the event
2. LIKELY CAUSE — the most probable explanation given the facts
3. RECOMMENDED ACTION — a concrete, actionable next step

Be factual and concise. Do not invent details not present in the input.
Do not assess legal/compliance obligations — that is handled separately."""


@dataclass
class IncidentFacts:
    rule_id: str
    rule_description: str
    rule_level: int
    mitre_techniques: list
    mitre_tactics: list
    source_ip: str
    target_user: str
    attempt_count: int
    agent_name: str


def summarize_incident(facts):
    user_prompt = f"""Incident details:
- Wazuh rule ID: {facts.rule_id}
- Rule description: {facts.rule_description}
- Severity level: {facts.rule_level}/15
- MITRE ATT&CK techniques: {', '.join(facts.mitre_techniques)}
- MITRE ATT&CK tactics: {', '.join(facts.mitre_tactics)}
- Source IP: {facts.source_ip}
- Target user: {facts.target_user}
- Number of attempts: {facts.attempt_count}
- Affected host (agent): {facts.agent_name}

Write the 3-section summary now."""
    return ask_groq(SYSTEM_PROMPT, user_prompt)


if __name__ == "__main__":
    real_incident = IncidentFacts(
        rule_id="5763",
        rule_description="sshd: brute force trying to get access to the system. Authentication failed.",
        rule_level=10,
        mitre_techniques=["T1110", "T1110.001"],
        mitre_tactics=["Credential Access"],
        source_ip="127.0.0.1",
        target_user="root",
        attempt_count=6,
        agent_name="Lawyer-Internationl01",
    )
    print("=" * 60)
    print("INCIDENT SUMMARY (AI-generated)")
    print("=" * 60)
    print(summarize_incident(real_incident))
