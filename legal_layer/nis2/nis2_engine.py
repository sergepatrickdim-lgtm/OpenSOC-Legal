from dataclasses import dataclass
from datetime import datetime, timedelta, UTC

NIS2_SECTORS = {
    "energy", "transport", "banking", "financial_market_infrastructure",
    "health", "drinking_water", "wastewater", "digital_infrastructure",
    "ict_service_management", "public_administration", "space",
    "postal_courier", "waste_management", "chemicals", "food",
    "manufacturing", "digital_providers", "research",
}

NIS2_SIGNIFICANCE_THRESHOLD = 50
EARLY_WARNING_HOURS = 24
INCIDENT_NOTIFICATION_HOURS = 72
FINAL_REPORT_DAYS = 30


@dataclass
class NIS2Assessment:
    applies: bool
    significant_incident: bool
    early_warning_deadline: str
    incident_notification_deadline: str
    final_report_deadline: str
    rationale: str


def assess_nis2_obligation(sector, risk_score, detected_at=None):
    detected_at = detected_at or datetime.now(UTC)

    if not sector or sector not in NIS2_SECTORS:
        return NIS2Assessment(
            applies=False,
            significant_incident=False,
            early_warning_deadline=None,
            incident_notification_deadline=None,
            final_report_deadline=None,
            rationale="No NIS2 in-scope sector identified for this incident — NIS2 "
                      "reporting obligations do not apply.",
        )

    if risk_score < NIS2_SIGNIFICANCE_THRESHOLD:
        return NIS2Assessment(
            applies=True,
            significant_incident=False,
            early_warning_deadline=None,
            incident_notification_deadline=None,
            final_report_deadline=None,
            rationale=f"Entity operates in an NIS2 in-scope sector ('{sector}') but risk "
                      f"score ({risk_score}/100) is below the significance threshold "
                      f"({NIS2_SIGNIFICANCE_THRESHOLD}). Not treated as a 'significant "
                      f"incident' — no mandatory reporting triggered.",
        )

    early = detected_at + timedelta(hours=EARLY_WARNING_HOURS)
    notif = detected_at + timedelta(hours=INCIDENT_NOTIFICATION_HOURS)
    final = detected_at + timedelta(days=FINAL_REPORT_DAYS)

    return NIS2Assessment(
        applies=True,
        significant_incident=True,
        early_warning_deadline=early.isoformat(),
        incident_notification_deadline=notif.isoformat(),
        final_report_deadline=final.isoformat(),
        rationale=f"Significant incident in NIS2 in-scope sector ('{sector}') with risk "
                  f"score {risk_score}/100 (>= threshold {NIS2_SIGNIFICANCE_THRESHOLD}). "
                  f"Staged reporting required: early warning within {EARLY_WARNING_HOURS}h, "
                  f"incident notification within {INCIDENT_NOTIFICATION_HOURS}h, final "
                  f"report within {FINAL_REPORT_DAYS} days.",
    )


if __name__ == "__main__":
    print(assess_nis2_obligation(sector="digital_infrastructure", risk_score=85))
