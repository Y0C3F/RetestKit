# Changelog

## [1.1.0] - 2026-12-08
### Added
- **3D Link & IP Intelligence Auditor**: Interactive Three.js 3D cyber-globe (`cyber3d.js`) with orbiting subdomain nodes, 3D tilt cards, animated SVG score gauge, and live scanning animations.
- **8-Component URL Anatomy**: Full decomposition of Protocol/Scheme, Subdomain, SLD, TLD, Port, Path & Slug, Query String & Parameters (sensitive keys redacted), and Fragment.
- **Passive Intelligence & Subdomain Discovery**: IPv4/IPv6 + rDNS, IP/ASN/Geo lookup, Extended DNS (`SPF`/`DMARC`/`MX`/`NS`/`CAA`), full X.509 certificate extraction, 8-header HTTP Security Matrix, passive tech stack fingerprinting, and passive subdomain discovery (`crt.sh` + TLS SANs + HTML links).
- **Live Headless Target Screenshots**: Optional passive `1280x720` PNG capture via headless Chrome/Edge served through authenticated `GET /api/audit/screenshot/{filename}`.
- **Findings & Evidence Search Inspector**: View all searched targets, discovered subdomains, IP/ASN/Geo, TLS, tech stack, and weaknesses directly inside Findings & Evidence.
- **6 Non-Destructive Verifiers**: Deepened `tls_security` (X.509 cert expiry, SANs, cipher bits) and `http_headers` (security grade `A+`–`F`, forbidden headers), plus `dns_security`, `cookie_security`, and `cors_security` handlers.
- **Evidence Integrity Verification**: `GET /api/evidence/{execution_id}/verify-integrity` and UI button to verify SHA-256 against immutable JSON files.

## [1.0.0] - 2026-12-08
### Added
- **FastAPI REST API & Dark SOC Web Dashboard**: 6-view interactive UI (`Dashboard`, `Findings & Evidence`, `Authorized Assets`, `YAML Tests`, `Schedules & Audit`, `Reports`) with Chart.js analytics.
- **Interactive Local Homelab Sandbox**: Built-in `127.0.0.1` HTTP target with 1-click *Launch Target*, *Verify Now*, and *Toggle Fix / Break Headers* to demonstrate `STILL_PRESENT -> FIXED -> REAPPEARED`.
- **RBAC Authentication**: JWT + `bcrypt` authentication with default `Administrator` account (`admin` / `RetestKitAdmin!2026`).
- **Automation Scheduler**: Background job scheduler enforcing active authorization windows (auto-suspends on expiration) with bounded retries.
- **Deployment**: `scripts/start.ps1`, `scripts/start.sh`, `Dockerfile`, and `docker-compose.yml`.

## [0.1.0] - 2026-12-08
### Added
- Initial RetestKit MVP:
  - 10-entity SQLAlchemy SQLite schema (`Asset`, `Authorization`, `Finding`, `TestDefinition`, `TestExecution`, `Evidence`, `User`, `AuditLog`, `Schedule`, `Notification`).
  - Fail-closed `AuthorizationEngine` with allowlist, active time windows, port/protocol enforcement, DNS validation, redirect SSRF checks, rate limit, and global emergency stop.
  - Strict Pydantic v2 YAML test schema (`yaml.safe_load` only) and explicit handler registry.
  - Three non-destructive verifiers: `tls_security`, `tcp_port`, and `http_headers`.
  - Result classification (`FIXED`, `STILL_PRESENT`, `REAPPEARED`, `NOT_VERIFIABLE`, `NEVER_TESTED`).
  - Immutable SHA-256 evidence storage with automatic sensitive-header redaction.
  - Jinja2 HTML + JSON reporting (individual & aggregated) with print stylesheet.
  - Full `retestkit` Typer + Rich CLI.
