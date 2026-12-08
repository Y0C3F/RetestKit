"""TEST 01 — Non-destructive TLS protocol & X.509 certificate verification."""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Any

from sqlalchemy.orm import Session

from retestkit.verifiers.base import VerificationOutcome
from retestkit.yaml_engine.schema import TestDefinitionSchema

TLS_VERSIONS: dict[str, ssl.TLSVersion] = {
    "TLSv1.0": ssl.TLSVersion.TLSv1,
    "TLSv1.1": ssl.TLSVersion.TLSv1_1,
    "TLSv1.2": ssl.TLSVersion.TLSv1_2,
    "TLSv1.3": ssl.TLSVersion.TLSv1_3,
}


def _probe_single_tls_version(
    host: str,
    port: int,
    sni: str,
    tls_ver: ssl.TLSVersion,
    timeout: float,
    verify_cert: bool,
) -> str:
    """Return 'supported', 'unsupported', 'client_unsupported', or 'conn_error:<reason>'."""
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        if not verify_cert:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        else:
            ctx.load_default_certs()
        ctx.minimum_version = tls_ver
        ctx.maximum_version = tls_ver
    except (ValueError, ssl.SSLError):
        return "client_unsupported"

    try:
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=sni) as tls_sock:
                _ = tls_sock.version()
                return "supported"
    except ssl.SSLError:
        return "unsupported"
    except (TimeoutError, socket.timeout, ConnectionRefusedError, OSError) as exc:
        return f"conn_error:{exc}"


def _inspect_certificate(host: str, port: int, sni: str, timeout: float) -> dict[str, Any]:
    """Best-effort X.509 certificate and cipher inspection using TLS 1.2+."""
    cert_valid = True
    cert_error: str | None = None

    def _connect_and_extract(verify: bool) -> dict[str, Any]:
        ctx = ssl.create_default_context()
        if not verify:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=sni) as tls_sock:
                cipher = tls_sock.cipher()
                negotiated_version = tls_sock.version()
                cert = tls_sock.getpeercert() or {}
                subj = dict(x[0] for x in cert.get("subject", ()))
                issuer = dict(x[0] for x in cert.get("issuer", ()))
                not_after = cert.get("notAfter")
                days_left: int | None = None
                if not_after:
                    exp_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                    days_left = (exp_dt - datetime.now(timezone.utc)).days
                sans = [val for kind, val in cert.get("subjectAltName", ()) if kind == "DNS"][:15]
                return {
                    "cipher_name": cipher[0] if cipher else None,
                    "cipher_bits": cipher[2] if cipher else None,
                    "negotiated_version": negotiated_version,
                    "cert_valid": cert_valid,
                    "cert_error": cert_error,
                    "subject_cn": subj.get("commonName"),
                    "issuer_cn": issuer.get("commonName") or issuer.get("organizationName"),
                    "issuer_org": issuer.get("organizationName"),
                    "not_before": cert.get("notBefore"),
                    "not_after": not_after,
                    "days_until_expiry": days_left,
                    "san_dns": sans,
                    "serial_number": cert.get("serialNumber"),
                }

    try:
        return _connect_and_extract(verify=True)
    except ssl.SSLCertVerificationError as exc:
        cert_valid = False
        cert_error = str(exc)
        try:
            return _connect_and_extract(verify=False)
        except Exception:
            return {"cert_valid": False, "cert_error": cert_error}
    except Exception:
        return {}


def verify_tls_security(
    _db: Session,
    test_def: TestDefinitionSchema,
    resolved_ip: str,
) -> VerificationOutcome:
    """Verify enabled TLS versions and X.509 certificate posture without exploiting any weakness."""
    host = resolved_ip
    port = test_def.target.port
    sni = test_def.target.sni or test_def.target.host
    timeout = test_def.timeout_seconds
    expected = test_def.expected_state

    forbidden = list(expected.get("forbidden_versions", ["TLSv1.0", "TLSv1.1"]))
    required = list(expected.get("required_versions", ["TLSv1.2", "TLSv1.3"]))
    verify_cert = bool(expected.get("verify_cert", False))
    min_days_valid = expected.get("min_days_valid")

    probes: dict[str, str] = {}
    conn_errors: list[str] = []
    for label, ver_enum in TLS_VERSIONS.items():
        res = _probe_single_tls_version(host, port, sni, ver_enum, timeout, verify_cert)
        probes[label] = res
        if res.startswith("conn_error:"):
            conn_errors.append(f"{label}: {res.split(':', 1)[1]}")

    supported = [lbl for lbl, res in probes.items() if res == "supported"]
    cert_info = _inspect_certificate(host, port, sni, timeout) if any(v in supported for v in ("TLSv1.2", "TLSv1.3")) else {}

    observed: dict[str, Any] = {
        "host": test_def.target.host,
        "resolved_ip": resolved_ip,
        "port": port,
        "sni": sni,
        "probes": probes,
        "supported_versions": supported,
        "certificate": cert_info,
    }

    if len(conn_errors) == len(TLS_VERSIONS):
        return VerificationOutcome(
            state="not_verifiable",
            observed_data=observed,
            expected_data=expected,
            summary=f"TLS endpoint {test_def.target.host}:{port} unreachable for all probes.",
            error_details="; ".join(conn_errors),
        )

    forbidden_enabled = [v for v in forbidden if probes.get(v) == "supported"]
    if forbidden_enabled:
        return VerificationOutcome(
            state="vulnerable",
            observed_data=observed,
            expected_data=expected,
            summary=f"Obsolete TLS version(s) still enabled on {test_def.target.host}:{port}: {forbidden_enabled}.",
        )

    days_left = cert_info.get("days_until_expiry")
    if min_days_valid is not None and days_left is not None and days_left < int(min_days_valid):
        return VerificationOutcome(
            state="vulnerable",
            observed_data=observed,
            expected_data=expected,
            summary=f"TLS certificate expires in {days_left} day(s) (minimum required: {min_days_valid}).",
        )

    required_supported = [v for v in required if probes.get(v) == "supported"]
    if required and not required_supported:
        return VerificationOutcome(
            state="not_verifiable",
            observed_data=observed,
            expected_data=expected,
            summary=f"Could not confirm any required secure TLS version ({required}) on {test_def.target.host}:{port}.",
            error_details="; ".join(conn_errors) if conn_errors else None,
        )

    return VerificationOutcome(
        state="secure",
        observed_data=observed,
        expected_data=expected,
        summary=f"TLS verified secure on {test_def.target.host}:{port}: supported={supported}, forbidden={forbidden} disabled.",
    )
