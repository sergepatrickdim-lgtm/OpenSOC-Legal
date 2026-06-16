from dataclasses import dataclass
from datetime import datetime, timedelta, UTC

GDPR_NOTIFICATION_THRESHOLD = 40
NOTIFICATION_WINDOW_HOURS = 72


@dataclass
class GDPRAssessment:
    applies: bool
    notification_required: bool
    notification_deadline: str
    article: str
    rationale: str


def assess_gdpr_obligation(pii_exposed, risk_score, affected_records=None, detected_at=None):
    detected_at = detected_at or datetime.now(UTC)

    if not pii_exposed:
        return GDPRAssessment(
            applies=False,
            notification_required=False,
            notification_deadline=None,
            article="N/A",
            rationale="No personal data (PII) involved in this incident — GDPR breach "
                      "notification rules do not apply.",
        )

    if risk_score < GDPR_NOTIFICATION_THRESHOLD:
        return GDPRAssessment(
            applies=True,
            notification_required=False,
            notification_deadline=None,
            article="Art. 33(1) GDPR",
            rationale=f"PII involved but risk score ({risk_score}/100) is below the "
                      f"notification threshold ({GDPR_NOTIFICATION_THRESHOLD}). Breach is "
                      f"assessed as unlikely to result in a risk to data subjects' rights "
                      f"and freedoms. Internal documentation duty under Art. 33(5) still applies.",
        )

    deadline = detected_at + timedelta(hours=NOTIFICATION_WINDOW_HOURS)
    records_note = f" affecting an estimated {affected_records} records" if affected_records else ""

    return GDPRAssessment(
        applies=True,
        notification_required=True,
        notification_deadline=deadline.isoformat(),
        article="Art. 33(1) GDPR",
        rationale=f"Personal data breach detected{records_note} with risk score "
                  f"{risk_score}/100 (>= threshold {GDPR_NOTIFICATION_THRESHOLD}). "
                  f"Notification to the supervisory authority is required within "
                  f"{NOTIFICATION_WINDOW_HOURS} hours of becoming aware of the breach.",
    )


if __name__ == "__main__":
    print(assess_gdpr_obligation(pii_exposed=True, risk_score=85, affected_records=5000))
