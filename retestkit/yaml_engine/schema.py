"""Strict Pydantic v2 schema for RetestKit YAML verification test definitions."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

SUPPORTED_METHODS = {"tls_security", "tcp_port", "http_headers", "dns_security", "cookie_security", "cors_security"}
VALID_RISK_LEVELS = {"Critical", "High", "Medium", "Low", "Informational"}


class TargetDefinition(BaseModel):
    model_config = ConfigDict(extra="forbid")

    host: str = Field(min_length=1, max_length=255)
    port: int = Field(ge=1, le=65535)
    protocol: Literal["TLS", "TCP", "HTTP", "HTTPS", "DNS"]
    path: str = "/"
    sni: str | None = None


class EvidenceConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    redact_headers: list[str] = Field(default_factory=lambda: ["set-cookie", "authorization", "cookie"])
    include_raw_summary: bool = True


class TestDefinitionSchema(BaseModel):
    """Validated YAML verification test definition (no code execution allowed)."""

    model_config = ConfigDict(extra="forbid")

    test_id: str = Field(min_length=2, max_length=80)
    name: str = Field(min_length=2, max_length=200)
    description: str = ""
    category: str = Field(min_length=2, max_length=64)
    finding_reference: str | None = Field(default=None, max_length=80)
    definition_version: str = "1.0.0"
    target: TargetDefinition
    verification_method: Literal[
        "tls_security", "tcp_port", "http_headers", "dns_security", "cookie_security", "cors_security"
    ]
    expected_state: dict[str, Any]
    timeout_seconds: float = Field(default=5.0, gt=0.1, le=30.0)
    evidence: EvidenceConfig = Field(default_factory=EvidenceConfig)
    remediation_guidance: str = ""
    risk_classification: str = "Medium"

    @field_validator("risk_classification")
    @classmethod
    def _validate_risk(cls, v: str) -> str:
        norm = v.strip().capitalize()
        if norm == "Info":
            norm = "Informational"
        if norm not in VALID_RISK_LEVELS:
            raise ValueError(f"risk_classification must be one of {sorted(VALID_RISK_LEVELS)}")
        return norm
