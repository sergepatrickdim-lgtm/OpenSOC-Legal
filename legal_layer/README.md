# Legal Intelligence Layer

Deterministic mapping of security incidents to legal obligations. This is the project's differentiator.

- `gdpr/` — GDPR Article 33 breach notification logic (72-hour rule, PII exposure check)
- `nis2/` — NIS2 incident reporting obligations (essential/important entity logic)
- `risk_scoring/` — incident risk scoring (feeds both GDPR and NIS2 modules)
- `reporting/` — assembles structured output consumed by `backend/ai_engine/compliance_writer.py`

Logic here is rule-based and auditable by design — no LLM involved in the legal determination itself.
