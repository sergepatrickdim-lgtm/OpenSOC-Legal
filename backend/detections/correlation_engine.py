"""
backend/detections/correlation_engine.py

Lightweight temporal correlation: groups multiple raw events from the
same entity (source IP, user, host) within a time window into a single
correlated incident, rather than treating each log line as its own alert.

This is what turns "alert system" into "incident system" -- the core
distinction between a log forwarder and an actual SOC detection layer.

No external dependencies (no Kafka/Redis needed at this scale) -- pure
Python, operating on a list of NormalizedEvent-shaped dicts.
"""

from dataclasses import dataclass, field, asdict
from datetime import datetime, timedelta
from collections import defaultdict


@dataclass
class CorrelatedIncident:
    incident_id: str
    entity_key: str             # e.g. "src_ip:127.0.0.1"
    event_action: str
    event_count: int
    first_seen: str
    last_seen: str
    window_seconds: float
    max_severity: int
    contributing_rule_ids: list = field(default_factory=list)
    mitre_techniques: list = field(default_factory=list)


def _parse_ts(ts: str) -> datetime:
    return datetime.fromisoformat(ts)


def correlate_events(events: list, window_seconds: int = 300, min_events: int = 2) -> list:
    """
    events: list of dicts shaped like NormalizedEvent (from normalization.py).
    window_seconds: events from the same entity within this window are
                     grouped into one correlated incident.
    min_events: minimum events required to form a correlated incident
                (single isolated events are left out -- not "correlated").

    Returns a list of CorrelatedIncident.
    """
    by_entity = defaultdict(list)
    for e in events:
        # Correlate primarily by source IP; fall back to user if no IP.
        key = f"src_ip:{e.get('source_ip')}" if e.get("source_ip") else f"user:{e.get('user_name')}"
        by_entity[key].append(e)

    incidents = []
    counter = 1

    for entity_key, entity_events in by_entity.items():
        entity_events.sort(key=lambda e: e["timestamp"])

        # Simple sliding window grouping: walk events, start a new group
        # whenever the gap from the group's first event exceeds the window.
        group = []
        for e in entity_events:
            if not group:
                group.append(e)
                continue
            gap = (_parse_ts(e["timestamp"]) - _parse_ts(group[0]["timestamp"])).total_seconds()
            if gap <= window_seconds:
                group.append(e)
            else:
                if len(group) >= min_events:
                    incidents.append(_build_incident(entity_key, group, counter))
                    counter += 1
                group = [e]
        if len(group) >= min_events:
            incidents.append(_build_incident(entity_key, group, counter))
            counter += 1

    return incidents


def _build_incident(entity_key: str, group: list, counter: int) -> CorrelatedIncident:
    first = _parse_ts(group[0]["timestamp"])
    last = _parse_ts(group[-1]["timestamp"])
    return CorrelatedIncident(
        incident_id=f"CORR-{counter:04d}",
        entity_key=entity_key,
        event_action=group[0].get("event_action", "unknown"),
        event_count=len(group),
        first_seen=group[0]["timestamp"],
        last_seen=group[-1]["timestamp"],
        window_seconds=(last - first).total_seconds(),
        max_severity=max(e.get("event_severity", 0) for e in group),
        contributing_rule_ids=list({e.get("rule_id") for e in group if e.get("rule_id")}),
        mitre_techniques=list({t for e in group for t in e.get("mitre_technique", [])}),
    )


if __name__ == "__main__":
    import json

    # Simulates the 6 individual Hydra-triggered SSH failures we actually
    # saw in Wazuh's alerts -- each currently a separate log line/alert.
    raw_events = [
        {"timestamp": "2026-06-16T14:56:36.950", "source_ip": "127.0.0.1", "user_name": "root",
         "event_action": "authentication_failed", "event_severity": 5, "rule_id": "5503", "mitre_technique": ["T1110.001"]},
        {"timestamp": "2026-06-16T14:56:37.113", "source_ip": "127.0.0.1", "user_name": "root",
         "event_action": "authentication_failed", "event_severity": 5, "rule_id": "5503", "mitre_technique": ["T1110.001"]},
        {"timestamp": "2026-06-16T14:56:37.117", "source_ip": "127.0.0.1", "user_name": "root",
         "event_action": "authentication_failed", "event_severity": 10, "rule_id": "5551", "mitre_technique": ["T1110"]},
        {"timestamp": "2026-06-16T14:56:39.117", "source_ip": "127.0.0.1", "user_name": "root",
         "event_action": "ssh_bruteforce_detected", "event_severity": 10, "rule_id": "5763", "mitre_technique": ["T1110", "T1110.001"]},
        {"timestamp": "2026-06-16T14:56:39.122", "source_ip": "127.0.0.1", "user_name": "root",
         "event_action": "authentication_failed", "event_severity": 5, "rule_id": "5760", "mitre_technique": ["T1110.001"]},
        {"timestamp": "2026-06-16T14:56:39.127", "source_ip": "127.0.0.1", "user_name": "root",
         "event_action": "authentication_failed", "event_severity": 5, "rule_id": "5760", "mitre_technique": ["T1110.001"]},
    ]

    correlated = correlate_events(raw_events, window_seconds=300, min_events=2)
    print(f"{len(raw_events)} raw events -> {len(correlated)} correlated incident(s)\n")
    for inc in correlated:
        print(json.dumps(asdict(inc), indent=2))
