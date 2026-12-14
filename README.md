# RetestKit — 3D Link & IP Address Intelligence Auditor

[![Version](https://img.shields.io/badge/version-v1.1.0-0ea5e9?style=for-the-badge)](CHANGELOG.md)
[![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-REST_API-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Three.js](https://img.shields.io/badge/Three.js-3D_Cyber_Globe-6366f1?style=for-the-badge)](https://threejs.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-10b981?style=for-the-badge)](LICENSE)

> **Inspect. Map. Verify. Keep it secure.**

**RetestKit** is a **3D Link & IP Address Intelligence Auditor** and **Continuous Vulnerability Remediation Verification** platform built with **Python 3.12+**, **FastAPI**, and **Three.js**. Given any explicitly authorized URL, domain, or IP address, RetestKit performs non-destructive passive reconnaissance and security posture checks—decomposing the URL into all 8 structural components, discovering subdomains, inspecting TLS/X.509 certificates, fingerprinting technologies, capturing live headless browser screenshots, and tracking findings with cryptographic SHA-256 evidence.

---

## Project Context & Why It Exists

Security remediation teams and auditors frequently need to verify whether a reported web/TLS/header weakness has truly been fixed—or reappeared—without running intrusive exploitation tools. **RetestKit** provides a **fail-closed, non-destructive verification workflow** combining deep passive URL/DNS/TLS/ASN intelligence, cryptographic SHA-256 evidence snapshots, and an isolated **Local Homelab Sandbox** to demonstrate `STILL_PRESENT → FIXED → REAPPEARED` lifecycle transitions.

---

## Screenshots

### 1. 3D Cyber-Globe & 8-Component URL Anatomy
![RetestKit 3D Cyber-Globe and URL Anatomy](docs/screenshots/retestkit-globe.png)

### 2. Findings, Cryptographic SHA-256 Evidence & Homelab Sandbox
![RetestKit Findings and Homelab Sandbox](docs/screenshots/retestkit-findings.png)

---

## Key Features (v1.1.0)

### 1. Interactive 3D Cyber-Globe UI (`Three.js`)
- Live 3D wireframe target core (`cyber3d.js`) with counter-rotating orbital rings, ambient starfield, mouse parallax, scanning pulse mode, and **orbiting satellite nodes** representing discovered subdomains.
- 3D perspective tilt intelligence cards (`.tilt-card`), animated SVG security score gauge (`A+`–`F`), and live scanning progress bar.

### 2. Complete 8-Component URL Anatomy
Every audited link is decomposed into its 8 structural parts:
1. **Protocol / Scheme** (`https://` vs `http://` with security status)
2. **Subdomain** (`www.`, `shop.`, `api.`, etc.)
3. **Second-Level Domain (SLD)** (brand / root name)
4. **Top-Level Domain (TLD)** (`.com`, `.ma`, `.co.uk`, `.org`, etc.)
5. **Port** (explicit or default `:443` / `:80`)
6. **Path & Slug** (`/articles/guide-seo` → `guide-seo`)
7. **Query String & Parameters** (`?key=value` with automatic `[REDACTED]` masking for sensitive keys like `token`, `secret`, `password`, `api_key`, `auth`)
8. **Fragment (Anchor)** (`#section-2`)

### 3. Deep Passive Network, DNS, TLS & Web Intelligence
- **Network, IP & ASN/Geo**: IPv4/IPv6 resolution, PTR reverse DNS, private vs public scope, Country, Region, City, ISP, Organization, ASN, Hosting/Proxy flags.
- **Extended DNS**: Cloudflare DoH + local fallback for `SPF`, `DMARC`, `MX`, `NS`, `CAA`, and TXT verification tokens.
- **TLS & X.509 Certificate Inspection**: TLS 1.0–1.3 handshake probes, negotiated cipher suite & bit strength, certificate trust validation (`CERT_REQUIRED` with `CERT_NONE` fallback), Subject CN, Issuer, Serial Number, Validity dates, Days Until Expiry, and SANs.
- **8-Header HTTP Security Matrix**: Evaluates `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, and `Cross-Origin-Resource-Policy`, plus server disclosure headers, `/.well-known/security.txt`, `/robots.txt`, and `/sitemap.xml`.
- **Cookies & CORS**: Inspects `Secure`, `HttpOnly`, and `SameSite` flags (without storing sensitive cookie values) and passive CORS origin reflection / wildcard-with-credentials checks.
- **Passive Tech Stack & Page Metadata**: Fingerprints CDNs/WAFs (Cloudflare, CloudFront, Fastly, Akamai, Vercel, Netlify), web servers, and frameworks (Next.js, React, Vue, Angular, WordPress, Tailwind, etc.), plus `<meta>`/OG tags, forms, external scripts missing SRI, and HTTPS mixed-content checks.
- **Passive Subdomain Discovery**: Aggregates subdomains from Certificate Transparency (`crt.sh`), TLS SANs, and HTML links with live filtering and 1-click re-auditing.
- **Live Headless Target Screenshots**: Captures `1280×720` PNG previews using headless Chrome or Edge, served securely via authenticated `GET /api/audit/screenshot/{filename}` with click-to-zoom preview.

### 4. Findings & Evidence, Homelab Sandbox, Schedules & Reports
- **4 Focused Web Views**:
  1. **Link & IP Intelligence** (primary landing view)
  2. **Findings & Evidence** — Inspect every searched target's subdomains, ASN/Geo, TLS cert, tech stack, and weaknesses, verify SHA-256 evidence integrity, or test live remediation transitions (`STILL_PRESENT` → `FIXED` → `REAPPEARED`) with the built-in **Interactive Local Homelab Sandbox**
  3. **Schedules & Audit** — Background re-verification scheduler and fail-closed authorization audit trail
  4. **Reports** — Print-ready HTML and JSON reports

---

## Architecture

```text
RetestKit/
├── retestkit/
│   ├── config.py               # Pydantic Settings, EVIDENCE_DIR, REPORTS_DIR, SCREENSHOTS_DIR
│   ├── core/                   # Fail-closed authorization, classification, JWT/bcrypt RBAC
│   ├── database/               # 10 SQLAlchemy entities (SQLite)
│   ├── yaml_engine/            # Safe YAML schema validation & loader
│   ├── verifiers/              # Non-destructive tls, tcp, http_headers, dns, cookie, cors handlers
│   ├── findings/               # CSV/JSON import & finding CRUD
│   ├── evidence/               # Sensitive-header redaction & SHA-256 immutable JSON
│   ├── engine/                 # Passive Link/IP URL Auditor, runner, scheduler & homelab sandbox
│   ├── reporting/              # Jinja2 HTML + JSON reports with @media print CSS
│   ├── api/                    # FastAPI REST API + authenticated screenshot endpoint
│   └── cli/                    # Typer + Rich CLI (`retestkit`)
├── frontend/
│   ├── index.html              # 4-view Dark SOC & 3D Link/IP Intelligence UI
│   └── assets/
│       ├── css/styles.css      # Cyber grid, 3D tilt cards, scan animations, browser frame
│       └── js/                 # api.js, cyber3d.js (Three.js), app.js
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
Open **http://127.0.0.1:8095** in your browser (default login: `admin` / `RetestKitAdmin!2026`).

### Docker
```powershell
docker compose up --build
```

### CLI Usage
```powershell
# Initialize SQLite database & directories
retestkit init

# Run verification on a finding
retestkit verify FIND-003

# Generate HTML or JSON report
retestkit report --all --type full --format html
```

---

## Testing

```powershell
.venv\Scripts\python.exe -m pytest tests -v
```

---

## Security Disclaimer
RetestKit is strictly for **authorized, non-destructive passive intelligence and verification** on targets you own or have explicit written authorization to assess. See [SECURITY.md](SECURITY.md).
