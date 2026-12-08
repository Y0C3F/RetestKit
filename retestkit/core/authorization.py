"""Mandatory Authorization and Scope Engine (Fail-Closed)."""

from __future__ import annotations

import ipaddress
import json
import socket
import time
from collections import deque
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from retestkit.config import settings
from retestkit.core.exceptions import (
    AuthorizationDeniedError,
    EmergencyStopActiveError,
    RateLimitExceededError,
)
from retestkit.database.models import Asset, AuditLog, Authorization


@dataclass(frozen=True)
class AuthorizationDecision:
    allowed: bool
    asset_id: str
    authorization_reference: str
    resolved_ips: list[str]
    reason: str


class AuthorizationEngine:
    """Enforces explicit asset allowlists, active authorization windows, rate limits, and SSRF protections."""

    def __init__(self) -> None:
        self._execution_timestamps: deque[float] = deque()

    def _check_rate_limit(self) -> None:
        now = time.monotonic()
        window_start = now - 60.0
        while self._execution_timestamps and self._execution_timestamps[0] < window_start:
            self._execution_timestamps.popleft()
        if len(self._execution_timestamps) >= settings.MAX_EXECUTIONS_PER_MINUTE:
            raise RateLimitExceededError(
                f"Rate limit exceeded: max {settings.MAX_EXECUTIONS_PER_MINUTE} executions/minute"
            )

    def record_execution_tick(self) -> None:
        self._execution_timestamps.append(time.monotonic())

    def _record_audit(
        self,
        db: Session,
        decision: str,
        target: str,
        reason: str,
        auth_ref: str | None = None,
        actor: str = "cli",
    ) -> None:
        db.add(
            AuditLog(
                actor=actor,
                action="authorize_target",
                decision=decision,
                target=target,
                reason=reason,
                authorization_reference=auth_ref,
            )
        )
        db.commit()

    def _resolve_host(self, host: str) -> list[str]:
        try:
            ip_obj = ipaddress.ip_address(host)
            return [str(ip_obj)]
        except ValueError:
            pass
        try:
            infos = socket.getaddrinfo(host, None)
            ips: list[str] = []
            for info in infos:
                ip_val = info[4][0].split("%", 1)[0]
                if ip_val not in ips:
                    ips.append(ip_val)
            return ips
        except socket.gaierror as exc:
            raise AuthorizationDeniedError(f"Unable to resolve target host '{host}': {exc}") from exc

    def authorize(
        self,
        db: Session,
        target_host: str,
        target_port: int,
        protocol: str,
        test_type: str,
        actor: str = "cli",
        count_rate_limit: bool = True,
    ) -> AuthorizationDecision:
        """Fail-closed authorization verification before any network activity."""
        host_clean = target_host.strip().lower()
        proto_clean = protocol.strip().upper()
        target_label = f"{host_clean}:{target_port}/{proto_clean}"

        if settings.EMERGENCY_STOP:
            msg = "Global emergency stop is active; all verification executions are halted."
            self._record_audit(db, "DENY", target_label, msg, actor=actor)
            raise EmergencyStopActiveError(msg)

        if count_rate_limit:
            try:
                self._check_rate_limit()
            except RateLimitExceededError as exc:
                self._record_audit(db, "DENY", target_label, str(exc), actor=actor)
                raise

        # Look up matching asset by exact hostname/IP
        assets = db.query(Asset).all()
        matched_asset: Asset | None = None
        for a in assets:
            if a.host.strip().lower() == host_clean:
                matched_asset = a
                break

        if matched_asset is None:
            msg = f"Target '{host_clean}' is not in the authorized asset allowlist."
            self._record_audit(db, "DENY", target_label, msg, actor=actor)
            raise AuthorizationDeniedError(msg)

        if not matched_asset.enabled:
            msg = f"Asset '{matched_asset.asset_id}' ({host_clean}) is disabled."
            self._record_audit(db, "DENY", target_label, msg, actor=actor)
            raise AuthorizationDeniedError(msg)

        # Verify active authorization window
        now_utc = datetime.now(timezone.utc)
        active_auth: Authorization | None = None
        for auth in matched_asset.authorizations:
            if not auth.enabled:
                continue
            start = auth.authorization_start
            end = auth.authorization_end
            if start.tzinfo is None:
                start = start.replace(tzinfo=timezone.utc)
            if end.tzinfo is None:
                end = end.replace(tzinfo=timezone.utc)
            if start <= now_utc <= end:
                active_auth = auth
                break

        if active_auth is None:
            msg = f"No active authorization window for asset '{matched_asset.asset_id}' at {now_utc.isoformat()}."
            self._record_audit(db, "DENY", target_label, msg, actor=actor)
            raise AuthorizationDeniedError(msg)

        allowed_ports = [int(p) for p in json.loads(matched_asset.allowed_ports_json or "[]")]
        if target_port not in allowed_ports:
            msg = f"Port {target_port} is not authorized for asset '{matched_asset.asset_id}' (allowed={allowed_ports})."
            self._record_audit(db, "DENY", target_label, msg, auth_ref=active_auth.authorization_reference, actor=actor)
            raise AuthorizationDeniedError(msg)

        allowed_protos = [str(p).upper() for p in json.loads(matched_asset.allowed_protocols_json or "[]")]
        if proto_clean not in allowed_protos:
            msg = f"Protocol '{proto_clean}' is not authorized for asset '{matched_asset.asset_id}' (allowed={allowed_protos})."
            self._record_audit(db, "DENY", target_label, msg, auth_ref=active_auth.authorization_reference, actor=actor)
            raise AuthorizationDeniedError(msg)

        allowed_types = [str(t).lower() for t in json.loads(active_auth.allowed_test_types_json or "[]")]
        if test_type.lower() not in allowed_types:
            msg = f"Test type '{test_type}' is not permitted under authorization '{active_auth.authorization_reference}'."
            self._record_audit(db, "DENY", target_label, msg, auth_ref=active_auth.authorization_reference, actor=actor)
            raise AuthorizationDeniedError(msg)

        # Resolve DNS and ensure resolution succeeds (DNS rebinding / ambiguity check)
        try:
            resolved_ips = self._resolve_host(host_clean)
        except AuthorizationDeniedError as exc:
            self._record_audit(db, "DENY", target_label, str(exc), auth_ref=active_auth.authorization_reference, actor=actor)
            raise

        # If asset.host was an IP, ensure resolved IP matches identically
        try:
            asset_ip = str(ipaddress.ip_address(matched_asset.host.strip()))
            if resolved_ips != [asset_ip]:
                msg = f"Resolved IP mismatch for '{matched_asset.host}': got {resolved_ips}."
                self._record_audit(db, "DENY", target_label, msg, auth_ref=active_auth.authorization_reference, actor=actor)
                raise AuthorizationDeniedError(msg)
        except ValueError:
            # Hostname: ensure it does not resolve to an unspecified 0.0.0.0 address
            if any(ip in {"0.0.0.0", "::"} for ip in resolved_ips):
                msg = f"Ambiguous or unspecified resolved IP {resolved_ips} for '{host_clean}'."
                self._record_audit(db, "DENY", target_label, msg, auth_ref=active_auth.authorization_reference, actor=actor)
                raise AuthorizationDeniedError(msg)

        msg = f"Authorized against '{matched_asset.asset_id}' ({active_auth.authorization_reference})."
        self._record_audit(db, "ALLOW", target_label, msg, auth_ref=active_auth.authorization_reference, actor=actor)
        return AuthorizationDecision(
            allowed=True,
            asset_id=matched_asset.asset_id,
            authorization_reference=active_auth.authorization_reference,
            resolved_ips=resolved_ips,
            reason=msg,
        )

    def validate_redirect_url(self, db: Session, url: str, test_type: str = "http_headers") -> AuthorizationDecision:
        """Validate an HTTP redirect URL against the asset allowlist before following it."""
        parsed = urlparse(url)
        scheme = (parsed.scheme or "").upper()
        if scheme not in {"HTTP", "HTTPS"} or not parsed.hostname:
            raise AuthorizationDeniedError(f"Unsupported or invalid redirect URL '{url}'.")
        port = parsed.port or (443 if scheme == "HTTPS" else 80)
        return self.authorize(
            db=db,
            target_host=parsed.hostname,
            target_port=port,
            protocol=scheme,
            test_type=test_type,
            count_rate_limit=False,
        )


authorization_engine = AuthorizationEngine()
