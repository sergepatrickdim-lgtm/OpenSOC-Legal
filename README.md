# 🛡️ OpenSOC-Legal

**AI-powered Security Operations Center (SOC) platform with integrated SIEM, real-time detection, attack simulation, and automated GDPR / NIS2 compliance intelligence.**

OpenSOC-Legal is an open-source SOC platform built to replicate real-world Security Operations Center workflows while adding a unique legal and compliance intelligence layer — bridging cybersecurity operations, automation, and EU regulatory compliance.

> Status: 🚧 Active development — see [Roadmap](#-roadmap)

---

## 📌 Overview

OpenSOC-Legal combines:

- 🛡️ **SIEM** — log ingestion, correlation, and alerting
- ⚡ **Real-time threat detection** — Sigma rules + MITRE ATT&CK mapping
- 🎯 **Attack simulation engine** — brute force, port scanning, malware/phishing artifact simulation
- 📊 **SOC Dashboard** — incident timeline, severity, IP reputation
- 🤖 **AI SOC Assistant** (Groq / Llama 3.3 70B) — incident summarization, compliance report writing, interactive chat
- ⚖️ **Legal Intelligence Layer** — GDPR Art. 33 & NIS2 breach notification logic, risk scoring

**Goal:** demonstrate end-to-end SOC engineering (detection, automation, AI) combined with applied cyber law / compliance — a profile bridging technical SOC operations and regulatory expertise.

---

## 🧠 Architecture

```
 Attack Simulator (brute force, scans, malware/phishing artifacts)
              │
              ▼
 Log Ingestion Pipeline (Linux, Windows, SSH, Firewall)
              │
              ▼
 SIEM Engine (Wazuh / OpenSearch / ELK)
              │
              ▼
 Detection Engine (Sigma Rules + MITRE ATT&CK mapping)
              │
              ▼
 Backend API (Auth, Alerts, Ingestion) ──► AI Engine (Groq/Llama 3.3 70B)
              │                                  │
              ▼                                  ▼
 Legal Intelligence Layer              AI Chat / Incident Summaries /
 (GDPR / NIS2 / Risk Scoring)          Compliance Report Writing
              │
              ▼
 Frontend Dashboard (React/Next.js) — Alerts / Compliance / AI Chat
```

---

## 📁 Repository Structure

```
OpenSOC-Legal/
│
├── backend/
│   ├── api/             # REST API entrypoints
│   ├── auth/            # Authentication (JWT)
│   ├── ingestion/        # Log ingestion connectors
│   ├── detections/      # Detection engine logic
│   ├── alerts/           # Alert lifecycle management
│   └── ai_engine/        # Groq/Llama integration (summarizer, compliance writer, chat)
│
├── frontend/
│   ├── dashboard/        # Main SOC dashboard
│   ├── alerts/           # Alert views
│   ├── compliance/       # GDPR/NIS2 compliance views
│   └── ai_chat/          # Chatbot UI
│
├── simulator/
│   ├── brute_force/      # SSH/login brute force simulation
│   ├── port_scan/        # Port scanning simulation
│   ├── malware/          # Benign malware-signature artifact simulation (EICAR-based)
│   └── phishing/         # Phishing indicator simulation (no real emails sent)
│
├── legal_layer/
│   ├── gdpr/              # GDPR Art. 33 breach notification logic
│   ├── nis2/              # NIS2 incident reporting logic
│   ├── risk_scoring/      # Incident risk scoring
│   └── reporting/         # Report generation
│
├── sigma_rules/           # Sigma detection rules
├── docker/                # Docker Compose stack (Wazuh/ELK, TheHive)
├── terraform/             # Infrastructure as Code (local Docker provisioning)
├── docs/                  # Architecture docs, demo, screenshots
└── README.md
```

---

## ⚙️ Tech Stack

| Layer | Technology |
|---|---|
| SIEM | Wazuh / OpenSearch (or ELK) |
| Detection | Sigma Rules, MITRE ATT&CK, custom Python rules |
| Infrastructure | Docker, Docker Compose, Terraform, WSL2 |
| Backend | Python (FastAPI), REST API |
| Frontend | React / Next.js, TailwindCSS, Chart.js |
| AI | Groq API — Llama 3.3 70B |
| Incident Management | TheHive |

---

## 🔥 Key Features

### 🛡️ Real-time Security Monitoring
Linux/Windows/SSH/firewall log ingestion with live event streaming.

### ⚡ Attack Simulation Engine
Simulates SSH brute force and port scanning, and generates detectable artifacts for malware (EICAR test signature) and phishing indicators — without producing real malicious payloads.

### 🧠 Detection Engine
Sigma-based rule detection mapped to MITRE ATT&CK techniques.

**Example rule:**
```yaml
title: SSH Brute Force Detection
logsource:
  product: linux
detection:
  selection:
    event_type: failed_login
  condition: selection | count() > 5 within 5 minutes
level: high
```

### 🤖 AI SOC Assistant
- **Incident summarization** — natural-language explanation of what happened and why
- **Compliance report writing** — turns legal_layer output into ready-to-use notification text
- **Interactive chat** — ask the SOC questions about current incidents and compliance status

> Example: *"Multiple failed SSH logins detected from IP 185.x.x.x. Likely brute force attack targeting user root. Recommended action: block IP and enable MFA."*

### ⚖️ Legal Intelligence Layer (differentiator)
Maps security incidents to legal obligations:
- GDPR Article 33 (breach notification, 72-hour rule)
- NIS2 incident reporting requirements
- PII exposure classification
- Compliance risk scoring

> Example output:
> ```
> Incident Type: Data Exfiltration
> Risk Level: HIGH
> GDPR Impact: YES
> Notification Required: YES (within 72 hours)
> ```

---

## 🚀 Getting Started

### Prerequisites
- Docker & Docker Compose
- Terraform
- WSL2 (if on Windows)
- Python 3.11+
- Node.js 18+
- A free [Groq API key](https://console.groq.com)

### Setup

```bash
git clone https://github.com/yourusername/OpenSOC-Legal.git
cd OpenSOC-Legal
cp .env.example .env   # then fill in GROQ_API_KEY, etc.

# Provision local infrastructure
cd terraform
terraform init
terraform apply

# Start the stack
cd ../docker
docker-compose up -d

# Access dashboard
# http://localhost:3000
```

---

## 🎯 Roadmap

- [x] Phase 0 — Repository structure & documentation
- [ ] Phase 1 — Infrastructure as Code (Terraform + Docker: Wazuh/ELK, TheHive)
- [ ] Phase 2 — Log ingestion + attack simulation (brute force, port scan)
- [ ] Phase 3 — Detection engine + MITRE ATT&CK mapping
- [ ] Phase 4 — Legal compliance layer (GDPR / NIS2)
- [ ] Phase 5 — AI SOC Assistant (summarizer, compliance writer, chat) + dashboard polish

---

## 💼 Why this project

Most SOC portfolio projects stop at a dashboard. OpenSOC-Legal goes further: **detection + simulation + AI + legal compliance**, mimicking a real enterprise SOC + GRC system.

This project demonstrates: SOC engineering, SIEM architecture, detection engineering, security automation, Infrastructure as Code, AI applied to cybersecurity, and cyber law / compliance intelligence (GDPR, NIS2).

---

## 📌 Author

Built by a cybersecurity professional with a background in SOC analysis, detection engineering, and international legal studies (compliance specialization).

## 📄 License

MIT — see [LICENSE](LICENSE).
