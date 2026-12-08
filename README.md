# RetestKit — Continuous Vulnerability Remediation Verification

[![Version](https://img.shields.io/badge/version-v1.1.0-0ea5e9?style=for-the-badge)](CHANGELOG.md)
[![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981?style=for-the-badge)](LICENSE)

> **Find it. Fix it. Verify it. Keep it fixed.**

**RetestKit** is a modular, **Security by Design** cybersecurity tool dedicated to **continuous vulnerability remediation verification**. It does not replace vulnerability scanners or pentest platforms—it complements them by turning audit/pentest findings into **non-destructive, reproducible, YAML-driven verification tests** with **fail-closed target authorization**, **immutable SHA-256 evidence**, and **recurrence (`REAPPEARED`) detection**.

---

## Core Capabilities (v1.1.0)

1. **3D Link & IP Address Intelligence Auditor** — Interactive Three.js 3D cyber-globe with orbiting subdomain nodes, 3D perspective tilt cards, and an animated SVG security score gauge (`A+`–`F`).
2. **8-Component URL Anatomy** — Breaks down any link into Protocol/Scheme, Subdomain, Second-Level Domain (SLD), Top-Level Domain (TLD), Port, Path & Slug, Query String & Parameters (with automatic sensitive-key redaction), and Fragment.
3. **Passive Web, TLS & Network Intelligence** — Resolves IPv4/IPv6 + PTR rDNS, IP/ASN/Geolocation, Extended DNS (`SPF`, `DMARC`, `MX`, `NS`, `CAA`, verification tokens), TLS 1.0–1.3 + full X.509 certificate extraction, an 8-header HTTP Security Matrix, Cookie flags, CORS, passive technology stack fingerprinting, passive subdomain discovery (`crt.sh` + TLS SANs + HTML links), and headless Chrome/Edge live target screenshots.
4. **Findings & Evidence Inspector** — Full search intelligence modal (subdomains, IP/ASN/Geo, TLS certificate, tech stack, weaknesses, redacted headers), immutable SHA-256 verification evidence, and an **Interactive Local Homelab Sandbox** (`STILL_PRESENT` → `FIXED` → `REAPPEARED`).
5. **Audit-Ready HTML & JSON Reports + Scheduler + CLI** — Background re-verification scheduler, FastAPI REST API with JWT/RBAC, and print-ready HTML/JSON reports.

---

## Architecture

```text
RetestKit/
├── retestkit/
│   ├── config.py               # Pydantic Settings & paths
│   ├── core/
│   │   ├── authorization.py    # Fail-closed allowlist, window, rate limit, SSRF guard
│   │   ├── classification.py   # FIXED / STILL_PRESENT / REAPPEARED / NOT_VERIFIABLE
│   │   ├── exceptions.py
│   │   └── logging.py
│   ├── database/               # 10 SQLAlchemy entities (SQLite MVP)
│   ├── yaml_engine/            # Strict Pydantic YAML schema + safe_load loader
│   ├── verifiers/              # tls_security, tcp_port, http_headers + registry
│   ├── findings/               # CSV/JSON import & finding CRUD
│   ├── evidence/               # Sensitive-header redaction + SHA-256 immutable JSON
│   ├── engine/                 # Execution orchestrator & passive Link/IP URL Auditor
│   ├── reporting/              # Jinja2 HTML + JSON reports with @media print CSS
│   ├── api/                    # FastAPI REST API, RBAC auth & homelab sandbox
│   └── cli/                    # Typer + Rich CLI (`retestkit`)
├── frontend/                   # 3D Three.js + Tailwind Web UI (Link & IP Intelligence)
├── examples/                   # Sample CSV, JSON, and YAML test definitions
└── tests/                      # Unit + controlled local homelab integration tests
```

---

## Installation

```powershell
cd RetestKit
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe -m pip install -e .
```

*(On Linux/macOS: `python3 -m venv .venv && source .venv/bin/activate && pip install -r requirements.txt && pip install -e .`)*

---

## Quick Start (Web UI & CLI)

### Start the Web UI
```powershell
.\.venv\Scripts\retestkit.exe server
```
Then open **http://127.0.0.1:8095** (default login: `admin` / `RetestKitAdmin!2026`).

### CLI Usage
```powershell
# 1. Initialize SQLite database & directories
retestkit init

# 2. Validate & register example YAML tests
retestkit tests validate

# 3. Authorize a local homelab target explicitly
retestkit assets add --asset-id ASSET-LOCAL-HTTP --host 127.0.0.1 --ports 8080 --protocols HTTP --owner appsec --auth-ref AUTH-LAB-01 --days 30

# 4. Import findings from CSV or JSON
retestkit import --file examples/findings.csv

# 5. Dry-run authorization check, then execute verification
retestkit verify FIND-003 --dry-run
retestkit verify FIND-003

# 6. Inspect history, status, and generate HTML report
retestkit history FIND-003
retestkit status
retestkit report FIND-003 --format html
retestkit report --all --type reappeared --format html
```

---

## YAML Test Example

```yaml
test_id: TEST-TLS-001
name: Verify Obsolete TLS 1.0/1.1 Disabled
category: tls
finding_reference: FIND-001
definition_version: "1.0.0"
target:
  host: 127.0.0.1
  port: 8443
  protocol: TLS
  sni: localhost
verification_method: tls_security
expected_state:
  forbidden_versions: ["TLSv1.0", "TLSv1.1"]
  required_versions: ["TLSv1.2", "TLSv1.3"]
timeout_seconds: 3.0
risk_classification: High
```

---

## Testing

```powershell
.venv\Scripts\python.exe -m pytest tests -v
```

---

## Roadmap

- **Phase 1–4 (MVP v0.1.0 — Implemented)**: Core SQLite DB (10 entities), Authorization Engine, YAML Schema, TLS/TCP/HTTP Headers verifiers, SHA-256 Evidence, HTML/JSON Reporting, Typer+Rich CLI.
- **Phase 5 (Planned)**: Automated weekly job scheduler, retry policies, and Slack/Teams/SMTP notifications.
- **Phase 6–7 (Planned)**: FastAPI REST API, Dark Futuristic Web Dashboard, RBAC authentication, PostgreSQL migrations, and cryptographic evidence signing.

## Security Disclaimer
RetestKit is strictly for **authorized, non-destructive verification** on assets you own or have explicit written authorization to test. See [SECURITY.md](SECURITY.md).
