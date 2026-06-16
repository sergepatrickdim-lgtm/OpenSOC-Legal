"""
legal_layer/reporting/audit_report.py

Generates a consolidated periodic audit report aggregating multiple
incidents over a time window — distinct from report_builder.py, which
produces a single-incident compliance assessment.

Maps aggregate findings to ISO 27001 / NIST CSF control families for a
CV-ready audit deliverable (referenced in the original project README
under "CV Impact").
"""

import sys
import os
from dataclasses import dataclass, field, asdict
from datetime import datetime
from collections import Counter

_LEGAL_LAYER_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _LEGAL_LAYER_ROOT not in sys.path:
    sys.path.insert(0, _LEGAL_LAYER_ROOT)


# Simplified mapping from incident type to relevant control families.
# Not exhaustive — meant to demonstrate the linkage, not replace a real
# ISO 27001 Statement of Applicability.
CONTROL_MAPPING = {
    "ssh_bruteforce": {
        "iso27001": ["A.9.4.2 Secure log-on procedures", "A.9.4.3 Password management system"],
        "nist_csf": ["PR.AC-7 Users, devices authenticated", "DE.CM-1 Network monitored"],
    },
    "data_exfiltration": {
        "iso27001": ["A.13.2.1 Information transfer policies", "A.8.2.3 Handling of assets"],
        "nist_csf": ["PR.DS-5 Protections against data leaks", "DE.AE-2 Detected events analyzed"],
    },
    "port_scan": {
        "iso27001": ["A.13.1.1 Network controls"],
        "nist_csf": ["DE.CM-1 Network monitored", "PR.PT-4 Communications protected"],
    },
    "malware": {
        "iso27001": ["A.12.2.1 Controls against malware"],
        "nist_csf": ["DE.CM-4 Malicious code detected", "PR.PT-3 Least functionality"],
    },
    "phishing": {
        "iso27001": ["A.7.2.2 Information security awareness"],
        "nist_csf": ["PR.AT-1 Users informed and trained", "DE.CM-1 Network monitored"],
    },
}


@dataclass
class AuditFinding:
    incident_type: str
    count: int
    avg_risk_score: float
    highest_risk_level: str
    gdpr_notifications_triggered: int
    nis2_notifications_triggered: int
    likely_false_positives: int
    iso27001_controls: list = field(default_factory=list)
    nist_csf_controls: list = field(default_factory=list)


@dataclass
class AuditReport:
    period_start: str
    period_end: str
    generated_at: str
    total_incidents: int
    findings_by_type: list
    overall_gdpr_notifications: int
    overall_nis2_notifications: int
    overall_false_positive_rate: float
    summary_recommendation: str


RISK_LEVEL_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}


def build_audit_report(compliance_reports: list, period_start: str, period_end: str) -> AuditReport:
    """
    compliance_reports: list of dicts, each shaped like the output of
    legal_layer/reporting/report_builder.py's build_compliance_report(),
    optionally with a 'true_positive_confidence' field if available.
    """
    by_type = {}
    for r in compliance_reports:
        by_type.setdefault(r["incident_type"], []).append(r)

    findings = []
    total_gdpr = 0
    total_nis2 = 0
    total_fp = 0

    for incident_type, reports in by_type.items():
        scores = [r["risk_score"] for r in reports]
        avg_score = sum(scores) / len(scores)
        highest_level = max(reports, key=lambda r: RISK_LEVEL_RANK.get(r["risk_level"], 0))["risk_level"]
        gdpr_count = sum(1 for r in reports if r.get("gdpr_notification_required"))
        nis2_count = sum(1 for r in reports if r.get("nis2_significant"))
        fp_count = sum(1 for r in reports if r.get("true_positive_confidence", 100) is not None
                        and r.get("true_positive_confidence", 100) < 30)

        total_gdpr += gdpr_count
        total_nis2 += nis2_count
        total_fp += fp_count

        controls = CONTROL_MAPPING.get(incident_type, {"iso27001": [], "nist_csf": []})

        findings.append(AuditFinding(
            incident_type=incident_type,
            count=len(reports),
            avg_risk_score=round(avg_score, 1),
            highest_risk_level=highest_level,
            gdpr_notifications_triggered=gdpr_count,
            nis2_notifications_triggered=nis2_count,
            likely_false_positives=fp_count,
            iso27001_controls=controls["iso27001"],
            nist_csf_controls=controls["nist_csf"],
        ))

    total = len(compliance_reports)
    fp_rate = round((total_fp / total) * 100, 1) if total else 0.0

    if total_gdpr > 0 or total_nis2 > 0:
        recommendation = (f"{total_gdpr} GDPR and {total_nis2} NIS2 notification(s) were triggered "
                           f"during this period. Confirm all required notifications were filed within "
                           f"their respective deadlines and that supporting evidence is archived.")
    elif fp_rate > 50:
        recommendation = (f"False-positive rate is high ({fp_rate}%). Recommend tuning detection "
                           f"thresholds or reviewing simulator/test activity tagging to reduce analyst fatigue.")
    else:
        recommendation = "No regulatory notifications triggered this period. Maintain current monitoring posture."

    return AuditReport(
        period_start=period_start,
        period_end=period_end,
        generated_at=datetime.now().isoformat(),
        total_incidents=total,
        findings_by_type=[asdict(f) for f in findings],
        overall_gdpr_notifications=total_gdpr,
        overall_nis2_notifications=total_nis2,
        overall_false_positive_rate=fp_rate,
        summary_recommendation=recommendation,
    )


if __name__ == "__main__":
    import json

    # Simulated batch of incidents over a period, mixing real + simulated.
    sample_reports = [
        {"incident_type": "ssh_bruteforce", "risk_score": 4, "risk_level": "LOW",
         "gdpr_notification_required": False, "nis2_significant": False,
         "true_positive_confidence": 0},
        {"incident_type": "ssh_bruteforce", "risk_score": 60, "risk_level": "HIGH",
         "gdpr_notification_required": False, "nis2_significant": False,
         "true_positive_confidence": 85},
        {"incident_type": "data_exfiltration", "risk_score": 85, "risk_level": "CRITICAL",
         "gdpr_notification_required": True, "nis2_significant": True,
         "true_positive_confidence": 90},
        {"incident_type": "port_scan", "risk_score": 20, "risk_level": "LOW",
         "gdpr_notification_required": False, "nis2_significant": False,
         "true_positive_confidence": 15},
    ]

    report = build_audit_report(sample_reports, period_start="2026-06-01", period_end="2026-06-16")
    print(json.dumps(asdict(report), indent=2))
