# 🛡️ OpenSOC-Legal

**AI-powered Security Operations Center (SOC) platform with integrated SIEM, real-time detection, attack simulation, false-positive triage, and automated GDPR / NIS2 compliance intelligence.**

OpenSOC-Legal is an open-source SOC platform built to replicate real-world Security Operations Center workflows while adding a unique legal and compliance intelligence layer — bridging cybersecurity operations, automation, and EU regulatory compliance.

> Status: ✅ Core pipeline operational — detection, legal assessment, AI analysis, and remediation suggestions all tested end-to-end against real Wazuh alerts. See [Roadmap](#-roadmap).

---

## 📌 Overview

OpenSOC-Legal combines:

- 🛡️ **SIEM** — Wazuh-based log ingestion, correlation, and alerting
- ⚡ **Real-time threat detection** — native Wazuh rules + Sigma + MITRE ATT&CK mapping
- 🎯 **Attack simulation engine** — SSH brute force (Hydra), tested live against a local lab
- 🧪 **False-positive triage** — rule-based confidence scoring before any legal or remediation logic runs
- ⚖️ **Legal Intelligence Layer** — GDPR Art. 33 & NIS2 breach notification logic, weighted risk scoring
- 🛠️ **Remediation Advisor** — playbook-based action suggestions (human approval required, no auto-execution)
- 📋 **Audit Reporting** — periodic incident aggregation mapped to ISO 27001 / NIST CSF controls
- 🤖 **AI SOC Assistant** (Groq / Llama 3.3 70B) — incident summarization, compliance report writing, interactive chat
- 📊 **Compliance Console** — a dashboard surfacing detection facts alongside their legal consequences

**Goal:** demonstrate end-to-end SOC engineering (detection, automation, AI) combined with applied cyber law / compliance — a profile bridging technical SOC operations and regulatory expertise.

---

## 🧠 Architecture

```
 Attack Simulator (Hydra: SSH brute force)
              │
              ▼
 Wazuh Agent → Wazuh Manager (SIEM, Docker, provisioned via Terraform)
              │
              ▼
 Detection (native Wazuh rules + MITRE ATT&CK mapping, e.g. T1110.001)
              │
              ▼
 False-Positive Triage (backend/detections/) ──► confidence score
              │
              ▼
 Risk Scoring (legal_layer/risk_scoring/) ──► dampened by FP confidence
              │
              ├──► GDPR Assessment (Art. 33, 72h rule)
              ├──► NIS2 Assessment (sector + significance, staged deadlines)
              ├──► Remediation Advisor (playbook suggestions, human-approved)
              └──► Audit Report (ISO 27001 / NIST CSF mapping)
              │
              ▼
 AI Engine (Groq / Llama 3.3 70B)
   ├── Incident Summarizer — plain-language explanation
   ├── Compliance Writer — formal notification text
   └── Chat Handler — multi-turn Q&A over recent incidents
              │
              ▼
 Compliance Console (frontend/dashboard/) — detection facts ↔ legal consequence
```

---

## 📁 Repository Structure

```
OpenSOC-Legal/
│
├── backend/
│   ├── ai_engine/         # Groq/Llama integration: client, summarizer, compliance writer, chat
│   ├── alerts/            # remediation_advisor.py — playbook-based action suggestions
│   ├── detections/        # false_positive_filter.py — true-positive confidence scoring
│   ├── auth/, api/, ingestion/   # scaffolded for future API layer
│
├── frontend/
│   └── dashboard/         # index.html — Incident & Compliance Console (standalone, no build step)
│
├── simulator/
│   ├── brute_force/       # SSH brute force simulation (Hydra-based, tested live)
│   ├── port_scan/, malware/, phishing/   # scaffolded simulators
│
├── legal_layer/
│   ├── risk_scoring/      # weighted scoring, false-positive dampening
│   ├── gdpr/               # GDPR Art. 33 breach notification logic
│   ├── nis2/               # NIS2 incident reporting logic
│   └── reporting/          # report_builder.py (single incident), audit_report.py (periodic, ISO/NIST mapping)
│
├── sigma_rules/            # Sigma detection rules
├── docker/                 # Docker Compose (Wazuh stack cloned separately, see Setup)
├── terraform/               # Infrastructure as Code (Docker network provisioning)
├── docs/                    # Architecture docs, demo notes
└── README.md
```

---

## ⚙️ Tech Stack

| Layer | Technology |
|---|---|
| SIEM | Wazuh (manager, indexer, dashboard — Docker single-node) |
| Detection | Native Wazuh rules, Sigma, MITRE ATT&CK |
| Simulation | Hydra (SSH brute force) |
| Infrastructure | Docker, Docker Compose, Terraform, WSL2 |
| Legal logic | Python — deterministic, rule-based (GDPR Art. 33, NIS2) |
| AI | Groq API — Llama 3.3 70B (summarization, compliance writing, chat) |
| Frontend | Standalone HTML/CSS/JS — JetBrains Mono + Source Serif 4 |

---

## 🔥 Key Features

### 🛡️ Real-time Security Monitoring
Wazuh agent monitoring `auth.log` for SSH authentication events, validated end-to-end with a live brute-force test.

### ⚡ Attack Simulation
SSH brute force via Hydra, run against a local lab target. Triggered native Wazuh rules (`5551`, `5763`) with automatic MITRE ATT&CK mapping (`T1110`, `T1110.001`).

### 🧪 False-Positive Triage
Before any legal or remediation logic runs, `backend/detections/false_positive_filter.py` scores true-positive confidence (0–100) based on source IP origin, time of day, attempt count, historical FP rate, and known test-activity flags — fully auditable, no black-box ML.

```python
# Our own Hydra test, correctly identified:
Confidence: 0/100 -> LIKELY_FALSE_POSITIVE
  - Source flagged as known internal test/simulation activity.
  - Source IP 127.0.0.1 is internal/private range.
```

### ⚖️ Legal Intelligence Layer (differentiator)
Weighted risk scoring (`legal_layer/risk_scoring/`) feeds two deterministic assessments:

- **GDPR Article 33** — checks PII exposure + risk threshold, calculates the 72-hour notification deadline
- **NIS2 Directive** — checks sector eligibility + significance threshold, calculates staged deadlines (24h early warning → 72h notification → 30-day final report)

False-positive confidence directly dampens the risk score before these obligations are evaluated — a flagged test incident never reaches notification thresholds.

### 🛠️ Remediation Advisor
`backend/alerts/remediation_advisor.py` returns playbook-based suggestions per incident type (SSH brute force, data exfiltration, port scan, malware, phishing), with priority adjusted by risk level and false-positive confidence. **Suggestion only — every output requires human analyst approval. No automatic execution.**

### 📋 Audit Reporting
`legal_layer/reporting/audit_report.py` aggregates incidents over a period and maps findings to ISO 27001 and NIST CSF control families, producing a CV-ready audit summary with an automatic recommendation.

### 🤖 AI SOC Assistant
Three roles, all powered by Groq / Llama 3.3 70B, all tested against real incident data:

1. **Incident Summarizer** — plain-language "what happened / likely cause / recommended action"
2. **Compliance Writer** — turns the legal_layer's structured JSON into formal notification text (GDPR/NIS2), without ever re-deciding the legal determination itself
3. **Chat Handler** — multi-turn chatbot answering analyst questions over recent incidents, grounded strictly in the provided context

> Real output from this project: *"A brute-force attempt against root over SSH was detected from 127.0.0.1 — the local host itself, which strongly suggests internal test activity rather than an external attacker."*

### 📊 Compliance Console
A standalone dashboard (`frontend/dashboard/index.html`, no build step required) displaying each incident with its technical facts (mono typeface) alongside its legal consequence (serif typeface) — risk score, false-positive status, GDPR/NIS2 deadlines, and remediation priority, filterable by risk level.

---

## 🚀 Getting Started

### Prerequisites
- Docker & Docker Compose
- Terraform
- WSL2 (if on Windows)
- Python 3.11+
- A free [Groq API key](https://console.groq.com/keys)

### Setup

```bash
git clone https://github.com/sergepatrickdim-lgtm/OpenSOC-Legal.git
cd OpenSOC-Legal
cp .env.example .env   # fill in GROQ_API_KEY (no quotes around the value)

# Provision the Docker network
cd terraform
terraform init
terraform apply

# Clone and start the Wazuh stack
cd ../docker
git clone https://github.com/wazuh/wazuh-docker.git -b v4.9.0 wazuh-stack
cd wazuh-stack/single-node
sudo sysctl -w vm.max_map_count=262144
docker compose -f generate-indexer-certs.yml run --rm generator
docker compose up -d
# Dashboard: https://localhost (default: admin / SecretPassword — see docker-compose.yml)

# Try the legal_layer + AI engine
cd ../../../legal_layer/reporting
python3 report_builder.py

cd ../../backend/ai_engine
python3 incident_summarizer.py

# View the Compliance Console
cd ../../frontend/dashboard
python3 -m http.server 8080
# Open http://localhost:8080
```

---

## 🎯 Roadmap

- [x] Phase 0 — Repository structure & documentation
- [x] Phase 1 — Infrastructure as Code (Terraform + Docker + Wazuh single-node)
- [x] Phase 2 — Log ingestion + attack simulation (Wazuh agent + Hydra, live-tested)
- [x] Phase 3 — Detection + MITRE ATT&CK mapping (native Wazuh rules)
- [x] Phase 4 — Legal compliance layer (GDPR Art. 33, NIS2, weighted risk scoring)
- [x] Phase 5 — AI SOC Assistant (summarizer, compliance writer, chat — all Groq/Llama 3.3 70B)
- [x] False-positive triage, connected to risk scoring
- [x] Remediation advisor (suggestion-only playbooks)
- [x] Audit reporting (ISO 27001 / NIST CSF mapping)
- [x] Compliance Console dashboard
- [ ] Automated Wazuh API polling (currently incident data is passed manually into legal_layer/AI for testing)
- [ ] Practical PII/exfiltration simulation (currently tested with synthetic data, not a live-triggered scenario)
- [ ] Sigma rule conversion for the custom `ssh_bruteforce.yml` rule (currently superseded by native Wazuh rules)

---

## 💼 Why this project

Most SOC portfolio projects stop at a dashboard. OpenSOC-Legal goes further: **detection + false-positive triage + AI + legal compliance + audit reporting**, mimicking a real enterprise SOC + GRC system — and every claim above has been run and verified against a live Wazuh deployment, not just designed on paper.

This project demonstrates: SOC engineering, SIEM architecture (Wazuh), detection engineering, Infrastructure as Code (Terraform), security automation, AI applied to cybersecurity (Groq/Llama), and cyber law / compliance intelligence (GDPR, NIS2, ISO 27001, NIST CSF).

---

## 📌 Author

Built by Serge Patrick Dima — cybersecurity professional with a background in SOC analysis, detection engineering, and international legal studies (compliance specialization).

## 📄 License

MIT — see [LICENSE](LICENSE).
