"""SQLAlchemy ORM models for RetestKit (10 core entities)."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from retestkit.database.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String(80), unique=True, nullable=False)
    password_hash: Mapped[str | None] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(40), default="security_analyst", nullable=False)
    email: Mapped[str | None] = mapped_column(String(180))
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Asset(Base):
    __tablename__ = "assets"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    asset_id: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    host: Mapped[str] = mapped_column(String(255), nullable=False)  # hostname or IP
    allowed_ports_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    allowed_protocols_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    owner: Mapped[str] = mapped_column(String(120), nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    notes: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    authorizations: Mapped[list[Authorization]] = relationship(
        "Authorization", back_populates="asset", cascade="all, delete-orphan"
    )
    findings: Mapped[list[Finding]] = relationship("Finding", back_populates="asset_rel")


class Authorization(Base):
    __tablename__ = "authorizations"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    asset_db_id: Mapped[int] = mapped_column(ForeignKey("assets.id", ondelete="CASCADE"), nullable=False)
    authorization_reference: Mapped[str] = mapped_column(String(120), nullable=False)
    authorization_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    authorization_end: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    allowed_test_types_json: Mapped[str] = mapped_column(
        Text,
        default='["tls_security","tcp_port","http_headers","dns_security","cookie_security","cors_security"]',
        nullable=False,
    )
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)

    asset: Mapped[Asset] = relationship("Asset", back_populates="authorizations")


class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    finding_id: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False)  # Critical, High, Medium, Low, Informational
    asset_db_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id", ondelete="SET NULL"))
    asset_id: Mapped[str] = mapped_column(String(80), nullable=False)
    asset: Mapped[str] = mapped_column(String(255), nullable=False)
    owner: Mapped[str] = mapped_column(String(120), nullable=False)
    source: Mapped[str] = mapped_column(String(120), default="manual", nullable=False)
    discovered_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    remediation_due_date: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    remediation_status: Mapped[str] = mapped_column(String(32), default="NEVER_TESTED", nullable=False)
    test_ids_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    remediation_notes: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    asset_rel: Mapped[Asset | None] = relationship("Asset", back_populates="findings")
    executions: Mapped[list[TestExecution]] = relationship(
        "TestExecution", back_populates="finding", cascade="all, delete-orphan"
    )


class TestDefinition(Base):
    __tablename__ = "test_definitions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    test_id: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False)
    finding_reference: Mapped[str | None] = mapped_column(String(80))
    verification_method: Mapped[str] = mapped_column(String(64), nullable=False)
    file_path: Mapped[str] = mapped_column(String(500), nullable=False)
    definition_version: Mapped[str] = mapped_column(String(32), default="1.0.0", nullable=False)
    definition_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    risk_classification: Mapped[str] = mapped_column(String(32), default="Medium", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class TestExecution(Base):
    __tablename__ = "test_executions"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    execution_id: Mapped[str] = mapped_column(String(80), unique=True, nullable=False, index=True)
    finding_db_id: Mapped[int] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), nullable=False)
    finding_id: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    test_id: Mapped[str] = mapped_column(String(80), nullable=False)
    asset_id: Mapped[str] = mapped_column(String(80), nullable=False)
    execution_timestamp_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    execution_duration_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    previous_status: Mapped[str] = mapped_column(String(32), nullable=False)
    current_status: Mapped[str] = mapped_column(String(32), nullable=False)
    engine_version: Mapped[str] = mapped_column(String(32), nullable=False)
    test_definition_version: Mapped[str] = mapped_column(String(32), nullable=False)
    authorization_reference: Mapped[str] = mapped_column(String(120), nullable=False)
    summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    error_details: Mapped[str | None] = mapped_column(Text)

    finding: Mapped[Finding] = relationship("Finding", back_populates="executions")
    evidence: Mapped[Evidence | None] = relationship(
        "Evidence", back_populates="execution", uselist=False, cascade="all, delete-orphan"
    )


class Evidence(Base):
    __tablename__ = "evidences"
    __table_args__ = (UniqueConstraint("execution_id", name="uq_evidence_execution_id"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    execution_db_id: Mapped[int] = mapped_column(ForeignKey("test_executions.id", ondelete="CASCADE"), nullable=False)
    execution_id: Mapped[str] = mapped_column(String(80), nullable=False, index=True)
    finding_id: Mapped[str] = mapped_column(String(80), nullable=False)
    test_id: Mapped[str] = mapped_column(String(80), nullable=False)
    asset_id: Mapped[str] = mapped_column(String(80), nullable=False)
    observed_data_json: Mapped[str] = mapped_column(Text, nullable=False)
    expected_data_json: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    file_path: Mapped[str] = mapped_column(String(500), nullable=False)
    created_at_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)

    execution: Mapped[TestExecution] = relationship("TestExecution", back_populates="evidence")


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    timestamp_utc: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, nullable=False)
    actor: Mapped[str] = mapped_column(String(120), default="cli", nullable=False)
    action: Mapped[str] = mapped_column(String(80), nullable=False)
    decision: Mapped[str] = mapped_column(String(32), nullable=False)  # ALLOW, DENY, INFO
    target: Mapped[str] = mapped_column(String(255), nullable=False)
    reason: Mapped[str] = mapped_column(Text, default="", nullable=False)
    authorization_reference: Mapped[str | None] = mapped_column(String(120))


class Schedule(Base):
    __tablename__ = "schedules"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    schedule_id: Mapped[str] = mapped_column(String(80), unique=True, nullable=False)
    name: Mapped[str] = mapped_column(String(160), nullable=False)
    frequency: Mapped[str] = mapped_column(String(32), default="weekly", nullable=False)
    finding_ids_json: Mapped[str] = mapped_column(Text, default="[]", nullable=False)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    next_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class Notification(Base):
    __tablename__ = "notifications"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    channel: Mapped[str] = mapped_column(String(32), default="local_log", nullable=False)
    severity: Mapped[str] = mapped_column(String(32), default="INFO", nullable=False)
    recipient: Mapped[str] = mapped_column(String(180), nullable=False)
    subject: Mapped[str] = mapped_column(String(255), nullable=False)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
