# Security Policy

## Security by Design Principles
- **Fail-Closed Authorization**: No test executes unless the target host, port, protocol, test type, and time window are explicitly authorized.
- **No Arbitrary Code Execution**: YAML definitions are parsed via `yaml.safe_load` and validated by strict Pydantic schemas; only explicitly registered Python handlers run.
- **Evidence Privacy**: Sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-API-Key`, etc.) are automatically redacted before storage.
- **Integrity Note**: SHA-256 hashes verify evidence integrity; cryptographic signing is planned for a later phase.

## Reporting Vulnerabilities
Please report security issues privately via GitHub Security Advisories.
