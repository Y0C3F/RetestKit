"""TEST 06 — Non-destructive CORS Misconfiguration Verification."""

from __future__ import annotations

import httpx
from sqlalchemy.orm import Session

from retestkit.verifiers.base import VerificationOutcome
from retestkit.yaml_engine.schema import TestDefinitionSchema

BENIGN_TEST_ORIGIN = "https://untrusted-retestkit-check.invalid"


def verify_cors_security(
    _db: Session,
    test_def: TestDefinitionSchema,
    resolved_ip: str,
) -> VerificationOutcome:
    """Send a safe GET with a benign untrusted Origin header to detect wildcard+credentials or origin reflection."""
    scheme = test_def.target.protocol.lower()
    if scheme not in {"http", "https"}:
        scheme = "https"
    url = f"{scheme}://{test_def.target.host}:{test_def.target.port}{test_def.target.path or '/'}"
    expected = test_def.expected_state
    verify_tls = bool(expected.get("verify_tls", True))
    allow_wildcard = bool(expected.get("allow_wildcard", False))

    try:
        with httpx.Client(follow_redirects=False, timeout=test_def.timeout_seconds, verify=verify_tls) as client:
            resp = client.get(url, headers={"Origin": BENIGN_TEST_ORIGIN})
    except httpx.HTTPError as exc:
        return VerificationOutcome(
            state="not_verifiable",
            observed_data={"url": url, "resolved_ip": resolved_ip},
            expected_data=expected,
            summary=f"CORS check request failed for {url}: {exc}",
            error_details=str(exc),
        )

    acao = resp.headers.get("access-control-allow-origin")
    acac = resp.headers.get("access-control-allow-credentials")
    observed = {
        "url": str(resp.url),
        "resolved_ip": resolved_ip,
        "test_origin_sent": BENIGN_TEST_ORIGIN,
        "access_control_allow_origin": acao,
        "access_control_allow_credentials": acac,
    }

    creds_true = str(acac or "").strip().lower() == "true"
    if acao == BENIGN_TEST_ORIGIN:
        return VerificationOutcome(
            state="vulnerable",
            observed_data=observed,
            expected_data=expected,
            summary=f"Arbitrary Origin reflection detected on {url} (Access-Control-Allow-Origin echoed {BENIGN_TEST_ORIGIN}).",
        )
    if acao == "*" and (creds_true or not allow_wildcard):
        return VerificationOutcome(
            state="vulnerable",
            observed_data=observed,
            expected_data=expected,
            summary=f"Permissive CORS wildcard (*) detected on {url} (credentials={creds_true}).",
        )

    return VerificationOutcome(
        state="secure",
        observed_data=observed,
        expected_data=expected,
        summary=f"CORS policy verified safe on {url} (ACAO={acao or 'none'}).",
    )
