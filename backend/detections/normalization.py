"""
backend/detections/normalization.py

Lightweight ECS-style (Elastic Common Schema) field normalization.
No new infrastructure -- just a consistent field naming convention so
the project speaks the industry-standard schema vendor-neutral SIEMs
use, rather than ad-hoc internal field names.

Reference (simplified subset of ECS): https://www.elastic.co/guide/en/ecs/current/index.html
"""

from dataclasses import dataclass, asdict, field
from typing import Optional
from datetime import datetime


@dataclass
class NormalizedEvent:
    """A single security event in ECS-style normalized form."""
    timestamp: str
    event_kind: str            # "alert" | "event" | "metric"
    event_category: str        # ECS category, e.g. "authentication", "network", "intrusion_detection"
    event_action: str          # ECS action, e.g. "ssh_login_failed", "port_scan_detected"
    event_severity: int        # 0-15, mirrors Wazuh rule level scale
    source_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_ip: Optional[str] = None
    user_name: Optional[str] = None
    host_name: Optional[str] = None
    host_os: Optional[str] = None
    rule_id: Optional[str] = None
    rule_description: Optional[str] = None
    mitre_technique: list = field(default_factory=list)
    mitre_tactic: list = field(default_factory=list)
    raw_log_source: str = "wazuh"


def normalize_wazuh_alert(wazuh_alert: dict) -> NormalizedEvent:
    """
    Maps a raw Wazuh alert dict (as you'd get from the Wazuh API or the
    alerts.log JSON) into the project's normalized ECS-style schema.
    Adjust the key lookups below to match your actual Wazuh JSON shape.
    """
    rule = wazuh_alert.get("rule", {})
    agent = wazuh_alert.get("agent", {})
    data = wazuh_alert.get("data", {})

    return NormalizedEvent(
        timestamp=wazuh_alert.get("timestamp", datetime.now().isoformat()),
        event_kind="alert",
        event_category=_infer_category(rule.get("description", "")),
        event_action=_infer_action(rule.get("description", "")),
        event_severity=rule.get("level", 0),
        source_ip=data.get("srcip"),
        user_name=data.get("dstuser") or data.get("user"),
        host_name=agent.get("name"),
        rule_id=str(rule.get("id", "")),
        rule_description=rule.get("description", ""),
        mitre_technique=rule.get("mitre", {}).get("id", []),
        mitre_tactic=rule.get("mitre", {}).get("tactic", []),
    )


def _infer_category(description: str) -> str:
    d = description.lower()
    if "brute force" in d or "authentication" in d or "login" in d:
        return "authentication"
    if "scan" in d:
        return "network"
    if "malware" in d or "virus" in d:
        return "malware"
    if "exfiltrat" in d:
        return "intrusion_detection"
    return "host"


def _infer_action(description: str) -> str:
    d = description.lower()
    if "brute force" in d:
        return "ssh_bruteforce_detected"
    if "authentication failed" in d or "login failed" in d:
        return "authentication_failed"
    if "scan" in d:
        return "port_scan_detected"
    if "exfiltrat" in d:
        return "data_exfiltration_detected"
    return "event_detected"


if __name__ == "__main__":
    import json

    # Example raw Wazuh-shaped alert (mirrors what the real API/alerts.log
    # would contain) -- this is the actual brute-force incident we triggered.
    raw_alert = {
        "timestamp": "2026-06-16T14:56:39.117",
        "rule": {
            "id": 5763,
            "level": 10,
            "description": "sshd: brute force trying to get access to the system. Authentication failed.",
            "mitre": {"id": ["T1110", "T1110.001"], "tactic": ["Credential Access"]},
        },
        "agent": {"name": "Lawyer-Internationl01"},
        "data": {"srcip": "127.0.0.1", "dstuser": "root"},
    }

    normalized = normalize_wazuh_alert(raw_alert)
    print(json.dumps(asdict(normalized), indent=2))
