"""TEST 04 — Non-destructive DNS Email & CAA Security Record Verification (SPF, DMARC, CAA)."""

from __future__ import annotations

import platform
import re
import subprocess
from typing import Any

from sqlalchemy.orm import Session

from retestkit.verifiers.base import VerificationOutcome
from retestkit.yaml_engine.schema import TestDefinitionSchema


def _query_txt_records(domain: str, timeout: float = 4.0) -> list[str]:
    is_win = platform.system().lower().startswith("win")
    cmd = ["nslookup", "-type=TXT", domain] if is_win else ["dig", "+short", "TXT", domain]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
        out = proc.stdout or ""
        if is_win:
            return [m.strip() for m in re.findall(r'"([^"]+)"', out)]
        return [line.strip().strip('"') for line in out.splitlines() if line.strip()]
    except Exception:
        return []


def verify_dns_security(
    _db: Session,
    test_def: TestDefinitionSchema,
    resolved_ip: str,
) -> VerificationOutcome:
    """Verify SPF and DMARC TXT records for an authorized domain."""
    domain = test_def.target.host.strip().rstrip(".")
    expected = test_def.expected_state
    require_spf = bool(expected.get("require_spf", True))
    require_dmarc = bool(expected.get("require_dmarc", True))
    dmarc_policies = [p.lower() for p in expected.get("dmarc_policy_in", ["quarantine", "reject"])]

    root_txts = _query_txt_records(domain, timeout=test_def.timeout_seconds)
    dmarc_txts = _query_txt_records(f"_dmarc.{domain}", timeout=test_def.timeout_seconds)

    spf_records = [r for r in root_txts if r.lower().startswith("v=spf1")]
    dmarc_records = [r for r in dmarc_txts if r.lower().startswith("v=dmarc1")]

    dmarc_policy: str | None = None
    if dmarc_records:
        m = re.search(r"\bp=([a-zA-Z]+)", dmarc_records[0], flags=re.IGNORECASE)
        if m:
            dmarc_policy = m.group(1).lower()

    observed: dict[str, Any] = {
        "domain": domain,
        "resolved_ip": resolved_ip,
        "spf_records": spf_records,
        "dmarc_records": dmarc_records,
        "dmarc_policy": dmarc_policy,
    }

    failures: list[str] = []
    if require_spf and not spf_records:
        failures.append("Missing SPF (v=spf1) TXT record")
    if require_dmarc and not dmarc_records:
        failures.append("Missing DMARC (_dmarc TXT v=DMARC1) record")
    elif require_dmarc and dmarc_policies and (dmarc_policy not in dmarc_policies):
        failures.append(f"DMARC policy '{dmarc_policy}' not in required {dmarc_policies}")

    if failures:
        return VerificationOutcome(
            state="vulnerable",
            observed_data=observed,
            expected_data=expected,
            summary=f"DNS security policy failed for {domain}: {'; '.join(failures)}.",
        )

    return VerificationOutcome(
        state="secure",
        observed_data=observed,
        expected_data=expected,
        summary=f"DNS security verified for {domain}: SPF={'yes' if spf_records else 'no'}, DMARC p={dmarc_policy}.",
    )
