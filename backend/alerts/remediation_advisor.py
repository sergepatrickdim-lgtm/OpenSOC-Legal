"""
backend/alerts/remediation_advisor.py

Suggests remediation actions for a given incident. SUGGESTION ONLY —
this module never executes anything (no firewall calls, no account
lockouts). It returns a structured list of recommended actions for a
human SOC analyst to review and apply manually, or to feed into a
SOAR platform (Shuffle) as an approval-gated workflow later.

Kept deliberately conservative for a public repo: no live remediation
code that could be misused.
"""

from dataclasses import dataclass, field
from typing import Optional


@dataclass
class RemediationContext:
    incident_type: str
    risk_level: str               # LOW / MEDIUM / HIGH / CRITICAL
    true_positive_confidence: Optional[int] = None
    source_ip: Optional[str] = None
    target_user: Optional[str] = None
    pii_exposed: bool = False
    mitre_techniques: list = field(default_factory=list)


@dataclass
class RemediationSuggestion:
    priority: str                 # IMMEDIATE / HIGH / NORMAL / LOW
    actions: list
    requires_human_approval: bool = True
    notes: str = ""


# Simple rule-based playbook keyed by incident_type. In a more mature
# version this would be a YAML/JSON playbook library under
# backend/alerts/playbooks/, loaded dynamically.
PLAYBOOKS = {
    "ssh_bruteforce": [
        "Block the source IP at the firewall/fail2ban level (verify it is not a legitimate internal source first).",
        "Force a password reset for the targeted account if any attempt may have succeeded.",
        "Enable or verify MFA is enforced for SSH access.",
        "Review sshd_config for rate-limiting (MaxAuthTries, fail2ban jail) if not already in place.",
    ],
    "data_exfiltration": [
        "Isolate the affected host from the network immediately (pending analyst confirmation).",
        "Revoke and rotate any credentials/API keys that may have been used in the exfiltration path.",
        "Identify the full scope of affected records before any external notification is sent.",
        "Preserve forensic evidence (memory dump, disk image, relevant logs) before remediation actions alter system state.",
        "Notify the Data Protection Officer (DPO) immediately given PII involvement.",
    ],
    "port_scan": [
        "Identify whether the scan originated from an authorized security assessment.",
        "Block the source IP if unauthorized and persistent.",
        "Review which ports were probed and confirm none are unnecessarily exposed.",
    ],
    "malware": [
        "Isolate the affected host from the network.",
        "Run a full antivirus/EDR scan and capture the malware sample for analysis.",
        "Check for lateral movement indicators on adjacent hosts.",
    ],
    "phishing": [
        "Identify and block the sender domain/address across the mail gateway.",
        "Check whether any user submitted credentials to the phishing page; force reset if so.",
        "Send an awareness notice to staff if the campaign was broad.",
    ],
}


def suggest_remediation(context: RemediationContext) -> RemediationSuggestion:
    actions = list(PLAYBOOKS.get(context.incident_type, [
        "No specific playbook found for this incident type — escalate to a senior analyst for manual triage.",
    ]))

    notes = []

    # Down-weight urgency if this looks like a false positive.
    if context.true_positive_confidence is not None and context.true_positive_confidence < 30:
        priority = "LOW"
        notes.append("This incident has a low true-positive confidence score — likely a false positive "
                      "(e.g. internal test activity). Recommend verifying classification before acting, "
                      "rather than executing remediation steps.")
    elif context.risk_level == "CRITICAL":
        priority = "IMMEDIATE"
    elif context.risk_level == "HIGH":
        priority = "HIGH"
    elif context.risk_level == "MEDIUM":
        priority = "NORMAL"
    else:
        priority = "LOW"

    if context.pii_exposed:
        notes.append("PII is involved — ensure any remediation steps preserve evidence needed for the "
                      "GDPR Article 33(5) documentation duty before systems are altered.")

    return RemediationSuggestion(
        priority=priority,
        actions=actions,
        requires_human_approval=True,
        notes=" ".join(notes) if notes else "Standard playbook applies.",
    )


if __name__ == "__main__":
    # Case 1: our flagged-false-positive Hydra test.
    fp_case = RemediationContext(
        incident_type="ssh_bruteforce",
        risk_level="LOW",
        true_positive_confidence=0,
        source_ip="127.0.0.1",
        target_user="root",
        mitre_techniques=["T1110", "T1110.001"],
    )

    # Case 2: confirmed critical exfiltration with PII.
    critical_case = RemediationContext(
        incident_type="data_exfiltration",
        risk_level="CRITICAL",
        true_positive_confidence=90,
        pii_exposed=True,
        mitre_techniques=["T1041"],
    )

    for label, ctx in [("Flagged false positive (Hydra test)", fp_case),
                        ("Confirmed critical exfiltration", critical_case)]:
        result = suggest_remediation(ctx)
        print(f"\n--- {label} ---")
        print(f"Priority: {result.priority}  (human approval required: {result.requires_human_approval})")
        print(f"Notes: {result.notes}")
        print("Suggested actions:")
        for a in result.actions:
            print(f"  - {a}")
