"""TEST 05 — Non-destructive Cookie Flag Verification (Secure, HttpOnly, SameSite) without storing values."""

from __future__ import annotations

from typing import Any
from urllib.parse import urljoin

import httpx
from sqlalchemy.orm import Session

from retestkit.config import settings
from retestkit.core.authorization import authorization_engine
from retestkit.core.exceptions import AuthorizationDeniedError
from retestkit.verifiers.base import VerificationOutcome
from retestkit.yaml_engine.schema import TestDefinitionSchema


def _parse_cookie_flags(raw_set_cookie: str) -> dict[str, Any]:
    parts = [p.strip() for p in raw_set_cookie.split(";") if p.strip()]
    cookie_name = parts[0].split("=", 1)[0].strip() if parts else "unknown"
    flags_lower = {p.lower(): p for p in parts[1:]}
    samesite_val: str | None = None
    for k_low, orig in flags_lower.items():
        if k_low.startswith("samesite="):
            samesite_val = orig.split("=", 1)[1].strip()
    return {
        "name": cookie_name,
        "secure": "secure" in flags_lower,
        "httponly": "httponly" in flags_lower,
        "samesite": samesite_val,
    }


def verify_cookie_security(
    db: Session,
    test_def: TestDefinitionSchema,
    resolved_ip: str,
) -> VerificationOutcome:
    """Verify Set-Cookie security flags without storing cookie values."""
    scheme = test_def.target.protocol.lower()
    if scheme not in {"http", "https"}:
        scheme = "https"
    url = f"{scheme}://{test_def.target.host}:{test_def.target.port}{test_def.target.path or '/'}"
    expected = test_def.expected_state
    verify_tls = bool(expected.get("verify_tls", True))
    req_secure = bool(expected.get("require_secure", True))
    req_httponly = bool(expected.get("require_httponly", True))
    req_samesite = [s.lower() for s in expected.get("require_samesite", ["lax", "strict"])]

    try:
        with httpx.Client(follow_redirects=False, timeout=test_def.timeout_seconds, verify=verify_tls) as client:
            cur = url
            resp: httpx.Response | None = None
            for _ in range(settings.MAX_REDIRECTS + 1):
                resp = client.get(cur)
                if resp.status_code in {301, 302, 303, 307, 308} and "location" in resp.headers:
                    nxt = urljoin(cur, resp.headers["location"])
                    authorization_engine.validate_redirect_url(db, nxt, test_type="cookie_security")
                    cur = nxt
                    continue
                break
    except AuthorizationDeniedError as exc:
        return VerificationOutcome(
            state="not_verifiable",
            observed_data={"url": url, "resolved_ip": resolved_ip},
            expected_data=expected,
            summary=f"Unapproved redirect rejected: {exc}",
            error_details=str(exc),
        )
    except httpx.HTTPError as exc:
        return VerificationOutcome(
            state="not_verifiable",
            observed_data={"url": url, "resolved_ip": resolved_ip},
            expected_data=expected,
            summary=f"HTTP request failed for {url}: {exc}",
            error_details=str(exc),
        )

    assert resp is not None
    raw_cookies = resp.headers.get_list("set-cookie")
    parsed = [_parse_cookie_flags(c) for c in raw_cookies]
    weak_cookies: list[dict[str, Any]] = []
    for c in parsed:
        issues = []
        if req_secure and not c["secure"]:
            issues.append("missing Secure")
        if req_httponly and not c["httponly"]:
            issues.append("missing HttpOnly")
        if req_samesite and (not c["samesite"] or c["samesite"].lower() not in req_samesite):
            issues.append(f"SameSite={c['samesite']} not in {req_samesite}")
        if issues:
            weak_cookies.append({"cookie": c["name"], "issues": issues})

    observed = {
        "url": str(resp.url),
        "resolved_ip": resolved_ip,
        "cookies_inspected": parsed,
        "weak_cookies": weak_cookies,
    }
    if weak_cookies:
        return VerificationOutcome(
            state="vulnerable",
            observed_data=observed,
            expected_data=expected,
            summary=f"Insecure cookie flags detected on {url}: {len(weak_cookies)} cookie(s) failed policy.",
        )

    return VerificationOutcome(
        state="secure",
        observed_data=observed,
        expected_data=expected,
        summary=f"Cookie security verified on {url} ({len(parsed)} cookie(s) inspected).",
    )
