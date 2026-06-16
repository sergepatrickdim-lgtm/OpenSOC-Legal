import sys
import os
from dataclasses import dataclass, asdict
from datetime import datetime

_LEGAL_LAYER_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _LEGAL_LAYER_ROOT not in sys.path:
    sys.path.insert(0, _LEGAL_LAYER_ROOT)

from risk_scoring.risk_scoring import IncidentInput, calculate_risk_score
from gdpr.gdpr_mapper import assess_gdpr_obligation
from nis2.nis2_engine import assess_nis2_obligation


@dataclass
class ComplianceReport:
    incident_type: str
    detected_at: str
    risk_score: int
    risk_level: str
    risk_factors: dict
    false_positive_dampening: object
    gdpr_applies: bool
    gdpr_notification_required: bool
    gdpr_deadline: object
    gdpr_rationale: str
    nis2_applies: bool
    nis2_significant: bool
    nis2_early_warning_deadline: object
    nis2_notification_deadline: object
    nis2_final_report_deadline: object
    nis2_rationale: str


def build_compliance_report(incident, detected_at=None):
    detected_at = detected_at or datetime.now()

    risk_result = calculate_risk_score(incident)

    gdpr_result = assess_gdpr_obligation(
        pii_exposed=incident.pii_exposed,
        risk_score=risk_result.score,
        affected_records=incident.affected_records,
        detected_at=detected_at,
    )

    nis2_result = assess_nis2_obligation(
        sector=incident.sector,
        risk_score=risk_result.score,
        detected_at=detected_at,
    )

    return ComplianceReport(
        incident_type=incident.incident_type,
        detected_at=detected_at.isoformat(),
        risk_score=risk_result.score,
        risk_level=risk_result.risk_level,
        risk_factors=risk_result.factors,
        false_positive_dampening=risk_result.fp_dampening_applied,
        gdpr_applies=gdpr_result.applies,
        gdpr_notification_required=gdpr_result.notification_required,
        gdpr_deadline=gdpr_result.notification_deadline,
        gdpr_rationale=gdpr_result.rationale,
        nis2_applies=nis2_result.applies,
        nis2_significant=nis2_result.significant_incident,
        nis2_early_warning_deadline=nis2_result.early_warning_deadline,
        nis2_notification_deadline=nis2_result.incident_notification_deadline,
        nis2_final_report_deadline=nis2_result.final_report_deadline,
        nis2_rationale=nis2_result.rationale,
    )


if __name__ == "__main__":
    import json

    bruteforce = IncidentInput(
        incident_type="ssh_bruteforce", wazuh_level=10,
        mitre_tactics=["Credential Access"], pii_exposed=False, attempt_count=6,
        true_positive_confidence=0,
    )

    exfiltration = IncidentInput(
        incident_type="data_exfiltration", wazuh_level=12,
        mitre_tactics=["Credential Access", "Lateral Movement"],
        pii_exposed=True, data_exfiltration_confirmed=True, attempt_count=1,
        affected_records=5000, sector="digital_infrastructure",
        true_positive_confidence=90,
    )

    for label, inc in [("SSH BRUTE FORCE (flagged FP)", bruteforce),
                        ("DATA EXFILTRATION (high confidence)", exfiltration)]:
        report = build_compliance_report(inc)
        print(f"\n{chr(61)*60}\n{label}\n{chr(61)*60}")
        print(json.dumps(asdict(report), indent=2))
