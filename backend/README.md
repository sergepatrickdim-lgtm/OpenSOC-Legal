# Backend

FastAPI backend for OpenSOC-Legal.

- `api/` — REST API entrypoints and routers
- `auth/` — JWT authentication
- `ingestion/` — connectors that pull/receive logs (Filebeat, Wazuh API, Syslog)
- `detections/` — detection engine logic, Sigma rule evaluation
- `alerts/` — alert lifecycle (create, acknowledge, escalate to TheHive)
- `ai_engine/` — Groq/Llama 3.3 70B integration (see ai_engine/README.md)
