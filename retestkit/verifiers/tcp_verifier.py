"""TEST 02 — Non-destructive single-port TCP exposure verification."""

from __future__ import annotations

import socket
import time

from sqlalchemy.orm import Session

from retestkit.verifiers.base import VerificationOutcome
from retestkit.yaml_engine.schema import TestDefinitionSchema


def verify_tcp_port(
    _db: Session,
    test_def: TestDefinitionSchema,
    resolved_ip: str,
) -> VerificationOutcome:
    """Verify whether a single explicitly authorized TCP port is open or closed.

    A timeout is classified as NOT_VERIFIABLE (never automatically treated as FIXED).
    """
    port = test_def.target.port
    timeout = test_def.timeout_seconds
    expected_state = str(test_def.expected_state.get("port_state", "closed")).lower()

    t0 = time.perf_counter()
    actual_state: str
    error_detail: str | None = None
    try:
        with socket.create_connection((resolved_ip, port), timeout=timeout):
            actual_state = "open"
    except ConnectionRefusedError:
        actual_state = "closed"
    except (TimeoutError, socket.timeout) as exc:
        actual_state = "timeout"
        error_detail = f"Connection timed out after {timeout}s ({exc})"
    except OSError as exc:
        actual_state = "error"
        error_detail = str(exc)

    rtt_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    observed = {
        "host": test_def.target.host,
        "resolved_ip": resolved_ip,
        "port": port,
        "actual_state": actual_state,
        "rtt_ms": rtt_ms,
    }

    if actual_state in {"timeout", "error"}:
        return VerificationOutcome(
            state="not_verifiable",
            observed_data=observed,
            expected_data={"port_state": expected_state},
            summary=f"TCP {test_def.target.host}:{port} inconclusive ({actual_state}); timeout is never treated as FIXED.",
            error_details=error_detail,
        )

    if actual_state == expected_state:
        return VerificationOutcome(
            state="secure",
            observed_data=observed,
            expected_data={"port_state": expected_state},
            summary=f"TCP {test_def.target.host}:{port} is {actual_state} as expected.",
        )

    return VerificationOutcome(
        state="vulnerable",
        observed_data=observed,
        expected_data={"port_state": expected_state},
        summary=f"TCP {test_def.target.host}:{port} is {actual_state} (expected {expected_state}).",
    )
