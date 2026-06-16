"""
backend/alerts/incident_lifecycle.py

Incident lifecycle state machine -- mirrors real SOC workflow tooling
(Splunk ES, ServiceNow SecOps, TheHive): an incident moves through
defined states with a timestamped action timeline, rather than being
a single fire-and-forget alert.

States: OPEN -> TRIAGED -> INVESTIGATING -> CONTAINED -> CLOSED
"""

from dataclasses import dataclass, field, asdict
from datetime import datetime
from enum import Enum


class IncidentState(str, Enum):
    OPEN = "OPEN"
    TRIAGED = "TRIAGED"
    INVESTIGATING = "INVESTIGATING"
    CONTAINED = "CONTAINED"
    CLOSED = "CLOSED"


# Valid forward transitions. An incident can also be closed early
# (e.g. confirmed false positive) without going through every state.
ALLOWED_TRANSITIONS = {
    IncidentState.OPEN: {IncidentState.TRIAGED, IncidentState.CLOSED},
    IncidentState.TRIAGED: {IncidentState.INVESTIGATING, IncidentState.CLOSED},
    IncidentState.INVESTIGATING: {IncidentState.CONTAINED, IncidentState.CLOSED},
    IncidentState.CONTAINED: {IncidentState.CLOSED},
    IncidentState.CLOSED: set(),  # terminal
}


@dataclass
class TimelineEntry:
    timestamp: str
    state: str
    note: str
    analyst: str = "unassigned"


@dataclass
class Incident:
    incident_id: str
    title: str
    state: str = IncidentState.OPEN.value
    assigned_analyst: str = "unassigned"
    timeline: list = field(default_factory=list)

    def transition(self, new_state: IncidentState, note: str, analyst: str = None):
        current = IncidentState(self.state)
        if new_state not in ALLOWED_TRANSITIONS[current]:
            raise ValueError(
                f"Invalid transition: {current.value} -> {new_state.value}. "
                f"Allowed from {current.value}: {[s.value for s in ALLOWED_TRANSITIONS[current]]}"
            )
        self.state = new_state.value
        if analyst:
            self.assigned_analyst = analyst
        self.timeline.append(asdict(TimelineEntry(
            timestamp=datetime.now().isoformat(timespec="seconds"),
            state=new_state.value,
            note=note,
            analyst=analyst or self.assigned_analyst,
        )))

    def open_entry(self, note: str):
        """Records the initial OPEN entry -- call once at creation."""
        self.timeline.append(asdict(TimelineEntry(
            timestamp=datetime.now().isoformat(timespec="seconds"),
            state=IncidentState.OPEN.value,
            note=note,
        )))


def create_incident(incident_id: str, title: str, detection_note: str) -> Incident:
    inc = Incident(incident_id=incident_id, title=title)
    inc.open_entry(detection_note)
    return inc


if __name__ == "__main__":
    import json

    # Case 1: our real Hydra brute-force, correctly identified as a false
    # positive and closed quickly.
    inc1 = create_incident(
        "CORR-0001", "SSH Brute Force (correlated, 6 events)",
        "Detected via Wazuh rule 5763. Correlation engine grouped 6 events from 127.0.0.1 in 2.2s.",
    )
    inc1.transition(IncidentState.TRIAGED, "False-positive filter flagged confidence=0 (known test source).", analyst="auto-triage")
    inc1.transition(IncidentState.CLOSED, "Confirmed: internal Hydra test activity. No further action.", analyst="auto-triage")

    # Case 2: simulated critical exfiltration, full lifecycle.
    inc2 = create_incident(
        "INC-2026-0616-02", "Data Exfiltration (5,000 records, PII)",
        "Detected via correlated alerts: credential access + lateral movement + large outbound transfer.",
    )
    inc2.transition(IncidentState.TRIAGED, "Risk score 77/100 (CRITICAL). GDPR + NIS2 thresholds exceeded.", analyst="s.dima")
    inc2.transition(IncidentState.INVESTIGATING, "Scoping affected records and exfiltration path.", analyst="s.dima")
    inc2.transition(IncidentState.CONTAINED, "Affected host isolated. Credentials rotated.", analyst="s.dima")
    inc2.transition(IncidentState.CLOSED, "GDPR notification filed within deadline. NIS2 early warning + notification submitted.", analyst="s.dima")

    for inc in [inc1, inc2]:
        print(f"\n{'='*60}\n{inc.title}  [{inc.state}]\n{'='*60}")
        print(json.dumps(asdict(inc), indent=2))
