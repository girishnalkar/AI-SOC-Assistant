# AI SOC Assistant

An end-to-end **AI-Assisted Security Operations Center (SOC)** platform combining a full-stack incident management & telemetry dashboard with an isolated Python Windows log threat detection microservice.

This repository contains both components of the project organized into separate directories:

| Folder | Role | Stack |
|---|---|---|
| [`AI-SOC-Assistant/`](./AI-SOC-Assistant) | **Python Windows Log Detector Sidecar** — Deep parsing, MITRE ATT&CK classification, LOLBin & credential-dumping detection, and multi-stage attack correlation | Python 3.10+, Flask, Werkzeug |
| [`AI-SOC-Assistant-Dashboard-main/`](./AI-SOC-Assistant-Dashboard-main) | **SOC Command Dashboard & API** — Authentication/RBAC, log normalization, real-time correlation engine, SSE telemetry streaming, AI incident explanations, threat intel caching, case management, and multi-format reporting | React 19, Vite, Tailwind CSS, TypeScript, Express.js, PostgreSQL, Drizzle ORM |

---

## System Architecture

```text
+-------------------------------------------------------------------+
|                   React 19 / Vite Frontend (:3000)                |
|   Dashboard, Alerts, Log Ingestion, Cases, Threat Intel, Reports  |
+---------------------------------+---------------------------------+
                                  | HTTP REST + JWT Cookies
                                  | Server-Sent Events (/api/events)
                                  v
+-------------------------------------------------------------------+
|                    Express.js API Server (:5001)                  |
|                                                                   |
|  - Auth & RBAC (4 Roles)           - Log Normalizer               |
|  - Correlation Detection Engine    - SSE Event Bus                |
|  - AI Incident Explanation         - Threat Intel Cache           |
|  - Case & Report Synthesis         - Python Sidecar Client        |
+----------------+----------------------------------+---------------+
                 | Drizzle ORM                      | Loopback HTTP (127.0.0.1:8000)
                 v                                  | Header: X-Internal-Service-Key
+---------------------------------+                 v
|       PostgreSQL Database       |   +-----------------------------+
|  users, sessions, logs, alerts, |   |   Python Detector Sidecar   |
|  alert_logs, cases, reports,    |   |    (AI-SOC-Assistant/)      |
|  threat_intel_cache             |   |  - Windows Event Rules      |
+---------------------------------+   |  - LOLBin & LSASS Detection |
                                      |  - T1110.001 / T1110.003    |
                                      +-----------------------------+
```

---

## Component Overview

### 1. `AI-SOC-Assistant/` — Windows Log Threat Detection Microservice

A lightweight HTTP sidecar bound exclusively to `127.0.0.1:8000` (`detector_service.py`) backed by the detection engine (`windows_log_detector.py`).

- **HTTP Endpoints (`detector_service.py`):**
  - `GET /health` — Service health and authentication configuration status.
  - `POST /api/detect/windows` — Accepts multipart file uploads or JSON payloads (`.log`, `.txt`, `.json`, `.csv`, up to 10 MB) authenticated via `X-Internal-Service-Key` matching `PYTHON_DETECTOR_SECRET` using constant-time comparison.
- **Detection Engine (`windows_log_detector.py`):**
  - Supports `.evtx`, `.csv`, `.json`/`.jsonl`, `.xml`, and `.log`/`.txt` inputs in standalone engine usage.
  - **45+ MITRE ATT&CK Aligned Rules:** Covers brute force and password spraying (`T1110.001` vs `T1110.003`), command/scripting execution (`T1059`), credential dumping & LSASS inspection (`T1003` — Mimikatz, `procdump`, `comsvcs.dll`), defense evasion/log clearing (`T1070` — Event IDs 1102, 104, 1100, 4719, 7036), persistence (`T1543`, `T1053`), and lateral movement (`T1021`).
  - **LOLBin Behavioral Inspection:** Detects suspicious `certutil`, `bitsadmin`, `mshta`, `powershell`, `vssadmin`, and staged remote downloads while reducing benign false positives.
  - **Correlated Attack Chains & Scoring:** Links multi-stage attacker activity and computes a quantitative threat score (0–100) with remediation recommendations.

### 2. `AI-SOC-Assistant-Dashboard-main/` — Full-Stack SOC Platform

A TypeScript monorepo (`client/`, `server/`, `shared/`) providing the analyst workspace and backend services:

- **Authentication & RBAC:** `bcryptjs` password hashing, short-lived JWT access tokens, refresh cookies, and 4 analyst personas (`Senior Analyst`, `Threat Hunter`, `Detection Engineer`, `Incident Commander`).
- **Log Ingestion & Correlation:** Single-event and multi-line batch ingestion (`.log`, `.txt`, `.json`, `.csv`) across Windows Security Events, Linux/Firewall syslog, and Suricata EVE JSON, with sliding-window deduplication and correlation rules (`RULE-WEB-001` SQLi, `RULE-WEB-002` XSS, `RULE-AUTH-001`/`002` Brute Force, `RULE-NET-001` Port Scan, `RULE-PRIV-001` Privilege Escalation).
- **Real-Time Streaming:** Server-Sent Events (`/api/events`) with heartbeat keepalive and live dashboard/alert updates.
- **AI Incident Explanations:** Structured executive/technical investigation summaries and remediation steps (with deterministic fallback when external LLM keys are not configured).
- **Threat Intelligence Enrichment:** Multi-provider enrichment (VirusTotal, AbuseIPDB, AlienVault OTX) with PostgreSQL 24-hour TTL caching, SSRF safeguards, and defanged indicator normalization.
- **Case Management & Reporting:** Incident case workflows and multi-format report synthesis (`EXEC-YYYY-XXXX`, `INC-YYYY-XXXX`, `OPS-YYYY-XXXX`) exportable to printable HTML/PDF, Markdown, and JSON.
- **API Routes (`server/index.ts`):** `/api/auth`, `/api/health`, `/api/dashboard`, `/api/alerts`, `/api/cases`, `/api/logs`, `/api/network`, `/api/threat-intel`, `/api/reports`, `/api/malware`, and `/api/events`.

---

## Repository Layout

```text
AI-SOC-Assistant/
├── .gitignore
├── README.md
├── AI-SOC-Assistant/                    # Python Windows log detector sidecar
│   ├── detector_service.py              # Flask loopback HTTP microservice (127.0.0.1:8000)
│   ├── windows_log_detector.py          # Core log parser & MITRE ATT&CK detection engine
│   ├── requirements-detector.txt        # Python dependencies (Flask, Werkzeug)
│   ├── test_bruteforce_mitre.py         # Unit tests: T1110.001 vs T1110.003 classification
│   ├── test_detector_service.py         # Unit tests: HTTP auth, health & payload validation
│   └── test_lolbin_regex.py             # Unit tests: LOLBin detection & false-positive guards
└── AI-SOC-Assistant-Dashboard-main/     # Full-stack SOC dashboard & API
    ├── client/                          # React 19 + Vite + Tailwind CSS frontend
    ├── server/                          # Express.js API, Drizzle ORM, correlation & services
    ├── shared/                          # Shared types & event contracts
    ├── tests/                           # Automated integration & verification suites
    ├── drizzle.config.ts                # Drizzle Kit PostgreSQL configuration
    ├── package.json                     # Scripts & dependencies (pnpm)
    ├── .env.example                     # Sample environment variables
    └── README.md                        # Detailed phase-by-phase dashboard documentation
```

---

## Prerequisites

- **Node.js** v20+ and **pnpm** (v10.x recommended; declared in `AI-SOC-Assistant-Dashboard-main/package.json`)
- **PostgreSQL** v15+
- **Python** 3.10+

---

## Getting Started

### 1. Configure & Start the Python Detector Sidecar

```bash
cd AI-SOC-Assistant
pip install -r requirements-detector.txt
```

Create `AI-SOC-Assistant/.env` with a shared internal service token (must match `PYTHON_DETECTOR_SECRET` in the dashboard):

```env
PYTHON_DETECTOR_SECRET=your_shared_service_token_minimum_32_chars_here
```

Start the sidecar (listens on `http://127.0.0.1:8000`):

```bash
python detector_service.py
```

### 2. Configure & Start the SOC Dashboard

```bash
cd AI-SOC-Assistant-Dashboard-main
pnpm install
```

Copy `.env.example` to `.env` and update values for your local PostgreSQL instance and secrets:

```bash
cp .env.example .env
```

Key environment variables in `AI-SOC-Assistant-Dashboard-main/.env`:

```env
PORT=5001
CLIENT_URL=http://localhost:3000
DATABASE_URL=postgresql://postgres:postgres@localhost:5432/soc_assistant
JWT_SECRET=your_jwt_secret_key_minimum_32_characters_here

PYTHON_DETECTOR_ENABLED=true
PYTHON_DETECTOR_URL=http://127.0.0.1:8000
PYTHON_DETECTOR_SECRET=your_shared_service_token_minimum_32_chars_here
PYTHON_DETECTOR_TIMEOUT_MS=4000

# Optional integrations
OPENAI_API_KEY=
VIRUSTOTAL_API_KEY=
ABUSEIPDB_API_KEY=
ALIENVAULT_OTX_API_KEY=
```

Run database migrations, seed initial data, and start both frontend and backend in development mode:

```bash
pnpm db:migrate
pnpm db:seed
pnpm dev
```

- **Frontend UI:** `http://localhost:3000` (proxies `/api` requests to the backend)
- **Backend API:** `http://localhost:5001`
- **Python Detector Sidecar:** `http://127.0.0.1:8000` (fault-tolerant: if offline, the dashboard continues native log ingestion uninterrupted)

---

## Running Tests

### Python Detector Tests (`AI-SOC-Assistant/`)

```bash
cd AI-SOC-Assistant
python -m unittest test_bruteforce_mitre.py test_lolbin_regex.py test_detector_service.py
```

### Dashboard Typecheck & Tests (`AI-SOC-Assistant-Dashboard-main/`)

```bash
cd AI-SOC-Assistant-Dashboard-main
pnpm check
npx vitest run --root . tests/windows_detector_poc.test.ts tests/phase8_reports.test.ts
npx tsx tests/phase2_auth_rbac.test.ts
npx tsx tests/phase3_verification.ts
npx tsx tests/phase4_realtime.test.ts
npx tsx tests/phase5_explanation.test.ts
npx tsx tests/phase6_threat_intel.test.ts
```

For full phase-by-phase technical details on the dashboard, see [`AI-SOC-Assistant-Dashboard-main/README.md`](./AI-SOC-Assistant-Dashboard-main/README.md).
