"""Explicit registry of non-destructive verification handlers."""

from __future__ import annotations

from collections.abc import Callable

from sqlalchemy.orm import Session

from retestkit.verifiers.base import VerificationOutcome
from retestkit.verifiers.cookie_verifier import verify_cookie_security
from retestkit.verifiers.cors_verifier import verify_cors_security
from retestkit.verifiers.dns_verifier import verify_dns_security
from retestkit.verifiers.http_headers_verifier import verify_http_headers
from retestkit.verifiers.tcp_verifier import verify_tcp_port
from retestkit.verifiers.tls_verifier import verify_tls_security
from retestkit.yaml_engine.schema import TestDefinitionSchema

HandlerFn = Callable[[Session, TestDefinitionSchema, str], VerificationOutcome]

TEST_HANDLERS: dict[str, HandlerFn] = {
    "tls_security": verify_tls_security,
    "tcp_port": verify_tcp_port,
    "http_headers": verify_http_headers,
    "dns_security": verify_dns_security,
    "cookie_security": verify_cookie_security,
    "cors_security": verify_cors_security,
}
