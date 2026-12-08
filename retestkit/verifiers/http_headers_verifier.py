"""TEST 03 — Safe HTTP security headers verification with grading & forbidden-header checks."""

from __future__ import annotations

from typing import Any
from urllib.parse import urljoin

import httpx
from sqlalchemy.orm import Session

from retestkit.config import settings
from retestkit.core.authorization import authorization_engine
from retestkit.core.exceptions import AuthorizationDeniedError
from retestkit.evidence.manager import redact_sensitive_data
from retestkit.verifiers.base import VerificationOutcome
from retestkit.yaml_engine.schema import TestDefinitionSchema


def _compute_grade(total_checks: int, failures: int) -> str:
    if total_checks <= 0:
        return "N/A"
    ratio = (total_checks - failures) / total_checks
    if ratio == 1.0:
        return "A+"
    if ratio >= 0.85:
        return "A"
    if ratio >= 0.65:
        return "B"
    if ratio >= 0.45:
        return "C"
    if ratio >= 0.2:
        return "D"
    return "F"


def verify_http_headers(
    db: Session,
    test_def: TestDefinitionSchema,
    resolved_ip: str,
) -> VerificationOutcome:
    """Perform a safe GET/HEAD request and verify required & forbidden HTTP security headers."""
    scheme = test_def.target.protocol.lower()
    if scheme not in {"http", "https"}:
        scheme = "https"
    host = test_def.target.host
    port = test_def.target.port
    path = test_def.target.path or "/"
    method = str(test_def.expected_state.get("http_method", "GET")).upper()
    if method not in {"GET", "HEAD"}:
        method = "GET"
    verify_tls = bool(test_def.expected_state.get("verify_tls", True))

    url = f"{scheme}://{host}:{port}{path}"
    expected_headers: dict[str, Any] = test_def.expected_state.get("required_headers", {})
    forbidden_headers: list[str] = list(test_def.expected_state.get("forbidden_headers", []))

    redirects_followed: list[str] = []
    try:
        with httpx.Client(follow_redirects=False, timeout=test_def.timeout_seconds, verify=verify_tls) as client:
            current_url = url
            resp: httpx.Response | None = None
            for _ in range(settings.MAX_REDIRECTS + 1):
                resp = client.request(method, current_url)
                if resp.status_code in {301, 302, 303, 307, 308} and "location" in resp.headers:
                    next_url = urljoin(current_url, resp.headers["location"])
                    authorization_engine.validate_redirect_url(db, next_url, test_type="http_headers")
                    redirects_followed.append(next_url)
                    current_url = next_url
                    continue
                break
            else:
                return VerificationOutcome(
                    state="not_verifiable",
                    observed_data={"url": url, "resolved_ip": resolved_ip, "redirects": redirects_followed},
                    expected_data={"required_headers": expected_headers},
                    summary=f"Exceeded maximum redirects ({settings.MAX_REDIRECTS}) for {url}.",
                    error_details="Too many redirects",
                )
    except AuthorizationDeniedError as exc:
        return VerificationOutcome(
            state="not_verifiable",
            observed_data={"url": url, "resolved_ip": resolved_ip, "redirects": redirects_followed},
            expected_data={"required_headers": expected_headers},
            summary=f"Unapproved redirect rejected by Authorization Engine: {exc}",
            error_details=str(exc),
        )
    except httpx.HTTPError as exc:
        return VerificationOutcome(
            state="not_verifiable",
            observed_data={"url": url, "resolved_ip": resolved_ip},
            expected_data={"required_headers": expected_headers},
            summary=f"HTTP request failed for {url}: {exc}",
            error_details=str(exc),
        )

    assert resp is not None
    raw_headers = {k.lower(): v for k, v in resp.headers.items()}
    redacted_headers = redact_sensitive_data(raw_headers)

    missing: list[str] = []
    mismatched: list[dict[str, str]] = []
    forbidden_present: list[str] = []
    checks: list[dict[str, Any]] = []

    for hdr_name, rule in expected_headers.items():
        key = hdr_name.strip().lower()
        actual_val = raw_headers.get(key)
        if actual_val is None:
            missing.append(hdr_name)
            checks.append({"header": hdr_name, "status": "missing"})
            continue
        passed = True
        if isinstance(rule, dict):
            if "equals" in rule and actual_val.strip().lower() != str(rule["equals"]).strip().lower():
                passed = False
                mismatched.append({"header": hdr_name, "expected": str(rule["equals"]), "actual": actual_val})
            elif "contains" in rule and str(rule["contains"]).lower() not in actual_val.lower():
                passed = False
                mismatched.append({"header": hdr_name, "expected_contains": str(rule["contains"]), "actual": actual_val})
        elif isinstance(rule, str) and rule.strip() and rule.strip() != "*":
            if rule.strip().lower() not in actual_val.lower():
                passed = False
                mismatched.append({"header": hdr_name, "expected_contains": rule, "actual": actual_val})
        checks.append({"header": hdr_name, "status": "pass" if passed else "mismatch", "value": actual_val})

    for fhdr in forbidden_headers:
        if fhdr.strip().lower() in raw_headers:
            forbidden_present.append(fhdr)
            checks.append({"header": fhdr, "status": "forbidden_present", "value": raw_headers[fhdr.strip().lower()]})

    total_checks = len(expected_headers) + len(forbidden_headers)
    failures = len(missing) + len(mismatched) + len(forbidden_present)
    grade = _compute_grade(total_checks, failures)

    observed = {
        "url": str(resp.url),
        "resolved_ip": resolved_ip,
        "status_code": resp.status_code,
        "security_grade": grade,
        "redirects_followed": redirects_followed,
        "headers": redacted_headers,
        "checks": checks,
        "missing_headers": missing,
        "mismatched_headers": mismatched,
        "forbidden_headers_present": forbidden_present,
    }

    if failures > 0:
        return VerificationOutcome(
            state="vulnerable",
            observed_data=observed,
            expected_data={"required_headers": expected_headers, "forbidden_headers": forbidden_headers},
            summary=f"HTTP header policy failed (Grade {grade}) on {url}: missing={missing}, mismatched={len(mismatched)}, forbidden={forbidden_present}.",
        )

    return VerificationOutcome(
        state="secure",
        observed_data=observed,
        expected_data={"required_headers": expected_headers, "forbidden_headers": forbidden_headers},
        summary=f"All {len(expected_headers)} HTTP security header checks passed (Grade {grade}) on {url}.",
    )
