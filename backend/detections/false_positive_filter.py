from dataclasses import dataclass, field
from typing import Optional

INTERNAL_IP_PREFIXES = ("127.", "10.", "192.168.", "172.16.", "172.17.", "172.18.",
                         "172.19.", "172.2", "172.30.", "172.31.")

BUSINESS_HOURS_START = 8
BUSINESS_HOURS_END = 19


@dataclass
class AlertContext:
    source_ip: str
    rule_id: str
    rule_level: int
    hour_of_day: int
    is_known_test_activity: bool = False
    historical_fp_rate_for_rule: Optional[float] = None
    attempt_count: int = 1
    target_is_critical_asset: bool = False


@dataclass
class FalsePositiveAssessment:
    true_positive_confidence: int
    classification: str
    reasons: list = field(default_factory=list)


def _is_internal_ip(ip):
    return any(ip.startswith(prefix) for prefix in INTERNAL_IP_PREFIXES)


def assess_false_positive(alert):
    confidence = 70
    reasons = []

    if alert.is_known_test_activity:
        confidence -= 60
        reasons.append("Source flagged as known internal test/simulation activity (simulator/).")

    if _is_internal_ip(alert.source_ip):
        confidence -= 15
        reasons.append(f"Source IP {alert.source_ip} is internal/private range.")

    if BUSINESS_HOURS_START <= alert.hour_of_day <= BUSINESS_HOURS_END:
        confidence -= 5
        reasons.append("Occurred during business hours.")
    else:
        confidence += 5
        reasons.append("Occurred outside business hours.")

    if alert.historical_fp_rate_for_rule is not None:
        adjustment = int((0.5 - alert.historical_fp_rate_for_rule) * 40)
        confidence += adjustment
        reasons.append(f"Historical FP rate for rule {alert.rule_id}: {alert.historical_fp_rate_for_rule:.0%}.")

    if alert.attempt_count >= 5:
        confidence += 10
        reasons.append(f"High attempt count ({alert.attempt_count}).")

    if alert.target_is_critical_asset:
        confidence += 5
        reasons.append("Target is a critical asset.")

    if alert.rule_level >= 12:
        confidence += 10
        reasons.append(f"High Wazuh severity level {alert.rule_level}.")

    confidence = max(0, min(100, confidence))

    if confidence < 30:
        classification = "LIKELY_FALSE_POSITIVE"
    elif confidence < 65:
        classification = "NEEDS_REVIEW"
    else:
        classification = "LIKELY_TRUE_POSITIVE"

    return FalsePositiveAssessment(confidence, classification, reasons)


if __name__ == "__main__":
    real_test = AlertContext("127.0.0.1", "5763", 10, 14, True, attempt_count=6)
    real_attack = AlertContext("185.220.101.45", "5763", 10, 3, False, attempt_count=47, target_is_critical_asset=True)

    for label, alert in [("Our Hydra test", real_test), ("Hypothetical real attack", real_attack)]:
        result = assess_false_positive(alert)
        print(f"\n--- {label} ---")
        print(f"Confidence: {result.true_positive_confidence}/100 -> {result.classification}")
        for r in result.reasons:
            print(f"  - {r}")
