from dataclasses import dataclass, field
from typing import Optional

WEIGHTS = {
    "wazuh_level": 4.0,
    "pii_exposed": 30,
    "data_exfiltration": 25,
    "credential_access": 10,
    "lateral_movement": 10,
    "repeated_attempts": 0.5,
}

CAP_REPEATED_ATTEMPTS = 10
MAX_RAW_SCORE = (15 * WEIGHTS["wazuh_level"]) + WEIGHTS["pii_exposed"] \
    + WEIGHTS["data_exfiltration"] + WEIGHTS["credential_access"] \
    + WEIGHTS["lateral_movement"] + CAP_REPEATED_ATTEMPTS

FP_DAMPENING_FLOOR = 0.1


@dataclass
class IncidentInput:
    incident_type: str
    wazuh_level: int
    mitre_tactics: list = field(default_factory=list)
    pii_exposed: bool = False
    data_exfiltration_confirmed: bool = False
    attempt_count: int = 1
    affected_records: Optional[int] = None
    sector: Optional[str] = None
    true_positive_confidence: Optional[int] = None


@dataclass
class RiskScoreResult:
    score: int
    risk_level: str
    factors: dict
    fp_dampening_applied: Optional[float] = None


def _risk_level_from_score(score):
    if score >= 75:
        return "CRITICAL"
    if score >= 50:
        return "HIGH"
    if score >= 25:
        return "MEDIUM"
    return "LOW"


def calculate_risk_score(incident):
    factors = {}

    level_points = incident.wazuh_level * WEIGHTS["wazuh_level"]
    factors["wazuh_level"] = round(level_points, 1)

    pii_points = WEIGHTS["pii_exposed"] if incident.pii_exposed else 0
    factors["pii_exposed"] = pii_points

    exfil_points = WEIGHTS["data_exfiltration"] if incident.data_exfiltration_confirmed else 0
    factors["data_exfiltration"] = exfil_points

    cred_points = WEIGHTS["credential_access"] if "Credential Access" in incident.mitre_tactics else 0
    factors["credential_access"] = cred_points

    lateral_points = WEIGHTS["lateral_movement"] if "Lateral Movement" in incident.mitre_tactics else 0
    factors["lateral_movement"] = lateral_points

    repeated_points = min(incident.attempt_count * WEIGHTS["repeated_attempts"], CAP_REPEATED_ATTEMPTS)
    factors["repeated_attempts"] = round(repeated_points, 1)

    raw_score = level_points + pii_points + exfil_points + cred_points + lateral_points + repeated_points
    normalized = round((raw_score / MAX_RAW_SCORE) * 100)
    normalized = max(0, min(100, normalized))

    fp_dampening = None
    if incident.true_positive_confidence is not None:
        fp_dampening = FP_DAMPENING_FLOOR + (incident.true_positive_confidence / 100) * (1 - FP_DAMPENING_FLOOR)
        normalized = round(normalized * fp_dampening)
        factors["false_positive_dampening"] = round(fp_dampening, 2)

    normalized = max(0, min(100, normalized))

    return RiskScoreResult(
        score=normalized,
        risk_level=_risk_level_from_score(normalized),
        factors=factors,
        fp_dampening_applied=fp_dampening,
    )


if __name__ == "__main__":
    no_fp = IncidentInput(incident_type="ssh_bruteforce", wazuh_level=10,
                           mitre_tactics=["Credential Access"], attempt_count=6)
    print("--- No FP context ---")
    r = calculate_risk_score(no_fp)
    print(f"Score: {r.score}/100 -> {r.risk_level}")

    with_fp_zero = IncidentInput(incident_type="ssh_bruteforce", wazuh_level=10,
                                  mitre_tactics=["Credential Access"], attempt_count=6,
                                  true_positive_confidence=0)
    print("\n--- Flagged false positive (confidence=0) ---")
    r2 = calculate_risk_score(with_fp_zero)
    print(f"Score: {r2.score}/100 -> {r2.risk_level} (dampening: {r2.fp_dampening_applied:.2f})")

    real_attack = IncidentInput(incident_type="ssh_bruteforce", wazuh_level=10,
                                 mitre_tactics=["Credential Access"], attempt_count=47,
                                 true_positive_confidence=90)
    print("\n--- High-confidence true positive (confidence=90) ---")
    r3 = calculate_risk_score(real_attack)
    print(f"Score: {r3.score}/100 -> {r3.risk_level} (dampening: {r3.fp_dampening_applied:.2f})")
