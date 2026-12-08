"""RetestKit FastAPI REST API routes backed by the shared verification engine."""

from __future__ import annotations

import json
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.orm import Session

from retestkit.config import REPORTS_DIR, SCREENSHOTS_DIR, TESTS_DIR, settings
from retestkit.core.exceptions import AuthorizationDeniedError, EmergencyStopActiveError
from retestkit.core.security import create_access_token, get_current_user, require_roles, verify_password
from retestkit.database.database import get_db
from retestkit.database.models import (
    Asset,
    AuditLog,
    Authorization,
    Finding,
    Notification,
    Schedule,
    TestDefinition,
    TestExecution,
    User,
)
from retestkit.engine.homelab import homelab_manager
from retestkit.engine.runner import verify_all, verify_finding
from retestkit.engine.scheduler import scheduler_manager
from retestkit.engine.url_auditor import audit_url_posture, get_url_audit_history
from retestkit.evidence.manager import verify_evidence_integrity
from retestkit.findings.manager import import_findings_file, upsert_finding
from retestkit.reporting.generator import generate_aggregated_report, generate_finding_report
from retestkit.yaml_engine.loader import load_and_validate_yaml, sync_tests_directory

router = APIRouter(prefix="/api")


class LoginRequest(BaseModel):
    username: str
    password: str


class UrlAuditRequest(BaseModel):
    url: str = Field(min_length=3, max_length=500)
    authorized_confirmed: bool = False
    check_dns: bool = True
    save_as_findings: bool = False
    discover_subdomains: bool = True
    capture_screenshot: bool = False


class AssetCreateRequest(BaseModel):
    asset_id: str = Field(min_length=2, max_length=80)
    host: str = Field(min_length=1, max_length=255)
    ports: list[int] = Field(default_factory=lambda: [443])
    protocols: list[str] = Field(default_factory=lambda: ["TLS", "HTTPS"])
    owner: str = "secops"
    auth_ref: str = "AUTH-WEB"
    days: int = Field(default=30, ge=1, le=365)
    notes: str = ""


class ScheduleCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=160)
    frequency: str = Field(default="weekly", pattern="^(weekly|daily)$")
    finding_ids: list[str] = Field(default_factory=list)


class ReportRequest(BaseModel):
    finding_id: str | None = None
    report_type: str = "full"
    asset_id: str | None = None
    format: str = Field(default="html", pattern="^(html|json)$")


class FindingCreateRequest(BaseModel):
    finding_id: str = Field(min_length=2, max_length=80)
    title: str = Field(min_length=2, max_length=255)
    description: str = ""
    severity: str = "Medium"
    asset_id: str = Field(min_length=2, max_length=80)
    asset: str = Field(min_length=1, max_length=255)
    owner: str = "secops"
    test_ids: list[str] = Field(default_factory=list)
    remediation_notes: str = ""


class TestYamlCreateRequest(BaseModel):
    filename: str = Field(min_length=3, max_length=120)
    yaml_content: str = Field(min_length=10)


class EmergencyStopRequest(BaseModel):
    enabled: bool


@router.get("/health", tags=["System"])
def health(db: Session = Depends(get_db)) -> dict[str, Any]:
    db_ok = True
    try:
        db.execute(text("SELECT 1"))
    except Exception:
        db_ok = False
    return {
        "app": settings.APP_NAME,
        "version": settings.APP_VERSION,
        "status": "ok" if db_ok else "degraded",
        "db_ok": db_ok,
        "emergency_stop": settings.EMERGENCY_STOP,
        "scheduler": scheduler_manager.status(),
    }


@router.post("/auth/login", tags=["Auth"])
def login(payload: LoginRequest, db: Session = Depends(get_db)) -> dict[str, Any]:
    user = db.query(User).filter(User.username == payload.username, User.is_active.is_(True)).first()
    if user is None or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password")
    token = create_access_token(user.username, user.role)
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {"username": user.username, "role": user.role},
    }


@router.get("/dashboard/summary", tags=["Dashboard"])
def dashboard_summary(db: Session = Depends(get_db), _user: User = Depends(get_current_user)) -> dict[str, Any]:
    findings = db.query(Finding).all()
    total = len(findings)
    fixed = sum(1 for f in findings if f.remediation_status == "FIXED")
    still = sum(1 for f in findings if f.remediation_status == "STILL_PRESENT")
    reappeared = sum(1 for f in findings if f.remediation_status == "REAPPEARED")
    not_ver = sum(1 for f in findings if f.remediation_status == "NOT_VERIFIABLE")
    never = sum(1 for f in findings if f.remediation_status == "NEVER_TESTED")
    now = datetime.now(timezone.utc)
    overdue = sum(
        1
        for f in findings
        if f.remediation_due_date
        and (f.remediation_due_date if f.remediation_due_date.tzinfo else f.remediation_due_date.replace(tzinfo=timezone.utc)) < now
        and f.remediation_status != "FIXED"
    )
    by_severity = {
        sev: sum(1 for f in findings if f.severity == sev)
        for sev in ("Critical", "High", "Medium", "Low", "Informational")
    }
    by_owner_map: dict[str, dict[str, int]] = {}
    for f in findings:
        o = by_owner_map.setdefault(f.owner, {"total": 0, "fixed": 0, "open": 0})
        o["total"] += 1
        if f.remediation_status == "FIXED":
            o["fixed"] += 1
        else:
            o["open"] += 1

    recent_execs = [
        {
            "execution_id": ex.execution_id,
            "finding_id": ex.finding_id,
            "test_id": ex.test_id,
            "previous_status": ex.previous_status,
            "current_status": ex.current_status,
            "duration_ms": ex.execution_duration_ms,
            "timestamp": ex.execution_timestamp_utc.isoformat(),
            "summary": ex.summary,
        }
        for ex in db.query(TestExecution).order_by(TestExecution.execution_timestamp_utc.desc()).limit(10).all()
    ]
    return {
        "total_findings": total,
        "fixed": fixed,
        "still_present": still,
        "reappeared": reappeared,
        "not_verifiable": not_ver,
        "never_tested": never,
        "remediation_pct": round((fixed / total) * 100.0, 1) if total else 0.0,
        "overdue_findings": overdue,
        "assets_count": db.query(Asset).count(),
        "tests_count": db.query(TestDefinition).count(),
        "executions_count": db.query(TestExecution).count(),
        "schedules_count": db.query(Schedule).filter(Schedule.enabled.is_(True)).count(),
        "emergency_stop": settings.EMERGENCY_STOP,
        "by_severity": by_severity,
        "by_owner": [{"owner": k, **v} for k, v in sorted(by_owner_map.items())],
        "recent_executions": recent_execs,
    }


@router.post("/system/emergency-stop", tags=["System"])
def set_emergency_stop(
    payload: EmergencyStopRequest,
    _user: User = Depends(require_roles("Administrator", "Security Analyst")),
) -> dict[str, Any]:
    settings.EMERGENCY_STOP = payload.enabled
    return {"emergency_stop": settings.EMERGENCY_STOP}


@router.post("/findings", tags=["Findings"])
def create_finding_manual(
    payload: FindingCreateRequest,
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles("Administrator", "Security Analyst", "Pentester")),
) -> dict[str, Any]:
    try:
        rec = upsert_finding(db, payload.model_dump())
        db.commit()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"finding_id": rec.finding_id, "status": rec.remediation_status}


@router.delete("/findings/{finding_id}", tags=["Findings"])
def delete_finding(
    finding_id: str,
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles("Administrator")),
) -> dict[str, Any]:
    f = db.query(Finding).filter(Finding.finding_id == finding_id).first()
    if f is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    db.delete(f)
    db.commit()
    return {"deleted": finding_id}


@router.get("/evidence/{execution_id}/verify-integrity", tags=["Evidence"])
def api_verify_evidence_integrity(
    execution_id: str,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> dict[str, Any]:
    try:
        return verify_evidence_integrity(db, execution_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/findings", tags=["Findings"])
def list_findings(
    severity: str | None = Query(default=None),
    status_filter: str | None = Query(default=None, alias="status"),
    search: str | None = Query(default=None),
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> list[dict[str, Any]]:
    q = db.query(Finding)
    if severity:
        q = q.filter(Finding.severity == severity)
    if status_filter:
        q = q.filter(Finding.remediation_status == status_filter)
    rows = q.order_by(Finding.finding_id).all()
    out = []
    for f in rows:
        if search:
            s = search.strip().lower()
            if s not in f.finding_id.lower() and s not in f.title.lower() and s not in f.asset.lower() and s not in f.owner.lower():
                continue
        out.append(
            {
                "finding_id": f.finding_id,
                "title": f.title,
                "severity": f.severity,
                "asset_id": f.asset_id,
                "asset": f.asset,
                "owner": f.owner,
                "source": f.source,
                "remediation_status": f.remediation_status,
                "test_ids": json.loads(f.test_ids_json or "[]"),
                "updated_at": f.updated_at.isoformat() if f.updated_at else None,
            }
        )
    return out


@router.get("/findings/{finding_id}", tags=["Findings"])
def get_finding_detail(
    finding_id: str,
    db: Session = Depends(get_db),
    _user: User = Depends(get_current_user),
) -> dict[str, Any]:
    f = db.query(Finding).filter(Finding.finding_id == finding_id).first()
    if f is None:
        raise HTTPException(status_code=404, detail="Finding not found")
    execs = (
        db.query(TestExecution)
        .filter(TestExecution.finding_id == finding_id)
        .order_by(TestExecution.execution_timestamp_utc.desc())
        .all()
    )
    return {
        "finding_id": f.finding_id,
        "title": f.title,
        "description": f.description,
        "severity": f.severity,
        "asset_id": f.asset_id,
        "asset": f.asset,
        "owner": f.owner,
        "remediation_status": f.remediation_status,
        "remediation_notes": f.remediation_notes,
        "test_ids": json.loads(f.test_ids_json or "[]"),
        "executions": [
            {
                "execution_id": ex.execution_id,
                "timestamp": ex.execution_timestamp_utc.isoformat(),
                "test_id": ex.test_id,
                "previous_status": ex.previous_status,
                "current_status": ex.current_status,
                "duration_ms": ex.execution_duration_ms,
                "summary": ex.summary,
                "evidence_hash": ex.evidence.evidence_hash if ex.evidence else None,
                "observed_data": json.loads(ex.evidence.observed_data_json) if ex.evidence else {},
                "expected_data": json.loads(ex.evidence.expected_data_json) if ex.evidence else {},
            }
            for ex in execs
        ],
    }


@router.post("/findings/import", tags=["Findings"])
async def upload_findings(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles("Administrator", "Security Analyst", "Pentester")),
) -> dict[str, Any]:
    suffix = Path(file.filename or "findings.csv").suffix.lower()
    if suffix not in {".csv", ".json"}:
        raise HTTPException(status_code=400, detail="Only .csv and .json files are supported")
    raw = await file.read()
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
        tmp.write(raw)
        tmp_path = Path(tmp.name)
    try:
        return import_findings_file(db, tmp_path)
    finally:
        tmp_path.unlink(missing_ok=True)


@router.post("/findings/verify-all", tags=["Verification"])
def verify_all_findings(
    dry_run: bool = Query(default=False),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("Administrator", "Security Analyst", "Pentester")),
) -> list[dict[str, Any]]:
    return verify_all(db, dry_run=dry_run, actor=user.username)


@router.post("/findings/{finding_id}/verify", tags=["Verification"])
def verify_single_finding(
    finding_id: str,
    dry_run: bool = Query(default=False),
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("Administrator", "Security Analyst", "Pentester")),
) -> dict[str, Any]:
    try:
        return verify_finding(db, finding_id, dry_run=dry_run, actor=user.username)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/assets", tags=["Assets"])
def list_assets(db: Session = Depends(get_db), _user: User = Depends(get_current_user)) -> list[dict[str, Any]]:
    rows = db.query(Asset).order_by(Asset.asset_id).all()
    out = []
    for a in rows:
        auth = a.authorizations[-1] if a.authorizations else None
        out.append(
            {
                "asset_id": a.asset_id,
                "host": a.host,
                "allowed_ports": json.loads(a.allowed_ports_json or "[]"),
                "allowed_protocols": json.loads(a.allowed_protocols_json or "[]"),
                "owner": a.owner,
                "enabled": a.enabled,
                "auth_ref": auth.authorization_reference if auth else None,
                "auth_end": auth.authorization_end.isoformat() if auth else None,
            }
        )
    return out


@router.post("/assets", tags=["Assets"])
def create_asset(
    payload: AssetCreateRequest,
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles("Administrator", "Security Analyst")),
) -> dict[str, Any]:
    now = datetime.now(timezone.utc)
    asset = db.query(Asset).filter(Asset.asset_id == payload.asset_id).first()
    if asset is None:
        asset = Asset(asset_id=payload.asset_id, host=payload.host, owner=payload.owner, enabled=True, notes=payload.notes)
        db.add(asset)
    else:
        asset.host = payload.host
        asset.owner = payload.owner
        asset.enabled = True
    asset.allowed_ports_json = json.dumps(payload.ports)
    asset.allowed_protocols_json = json.dumps([p.upper() for p in payload.protocols])
    db.flush()
    db.add(
        Authorization(
            asset_db_id=asset.id,
            authorization_reference=payload.auth_ref,
            authorization_start=now - timedelta(minutes=5),
            authorization_end=now + timedelta(days=payload.days),
            enabled=True,
        )
    )
    db.commit()
    return {"asset_id": asset.asset_id, "status": "authorized"}


@router.post("/assets/{asset_id}/toggle", tags=["Assets"])
def toggle_asset(
    asset_id: str,
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles("Administrator", "Security Analyst")),
) -> dict[str, Any]:
    a = db.query(Asset).filter(Asset.asset_id == asset_id).first()
    if a is None:
        raise HTTPException(status_code=404, detail="Asset not found")
    a.enabled = not a.enabled
    db.commit()
    return {"asset_id": a.asset_id, "enabled": a.enabled}


@router.get("/tests", tags=["YAML Tests"])
def list_tests(db: Session = Depends(get_db), _user: User = Depends(get_current_user)) -> list[dict[str, Any]]:
    return [
        {
            "test_id": t.test_id,
            "name": t.name,
            "category": t.category,
            "verification_method": t.verification_method,
            "definition_version": t.definition_version,
            "risk_classification": t.risk_classification,
            "finding_reference": t.finding_reference,
        }
        for t in db.query(TestDefinition).order_by(TestDefinition.test_id).all()
    ]


@router.post("/tests/validate", tags=["YAML Tests"])
def validate_tests(
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles("Administrator", "Security Analyst", "Pentester")),
) -> dict[str, Any]:
    synced = sync_tests_directory(db, TESTS_DIR)
    return {"validated": len(synced)}


@router.get("/tests/{test_id}/raw", tags=["YAML Tests"])
def get_test_raw(test_id: str, db: Session = Depends(get_db), _user: User = Depends(get_current_user)) -> dict[str, Any]:
    td = db.query(TestDefinition).filter(TestDefinition.test_id == test_id).first()
    if td is None:
        raise HTTPException(status_code=404, detail="Test definition not found")
    p = Path(td.file_path)
    if not p.exists():
        raise HTTPException(status_code=404, detail="YAML file missing on disk")
    return {"test_id": td.test_id, "filename": p.name, "yaml_content": p.read_text(encoding="utf-8")}


@router.post("/tests/create", tags=["YAML Tests"])
def create_test_yaml(
    payload: TestYamlCreateRequest,
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles("Administrator", "Security Analyst")),
) -> dict[str, Any]:
    safe_name = Path(payload.filename).name
    if not safe_name.endswith((".yaml", ".yml")):
        safe_name += ".yaml"
    TESTS_DIR.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(delete=False, suffix=".yaml", mode="w", encoding="utf-8") as tmp:
        tmp.write(payload.yaml_content)
        tmp_path = Path(tmp.name)
    try:
        schema, _sha = load_and_validate_yaml(tmp_path)
    except Exception as exc:
        tmp_path.unlink(missing_ok=True)
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    tmp_path.unlink(missing_ok=True)

    dest = TESTS_DIR / safe_name
    dest.write_text(payload.yaml_content, encoding="utf-8")
    sync_tests_directory(db, TESTS_DIR)
    return {"test_id": schema.test_id, "filename": safe_name, "status": "validated_and_saved"}


@router.get("/schedules", tags=["Schedules"])
def list_schedules(db: Session = Depends(get_db), _user: User = Depends(get_current_user)) -> list[dict[str, Any]]:
    return [
        {
            "schedule_id": s.schedule_id,
            "name": s.name,
            "frequency": s.frequency,
            "enabled": s.enabled,
            "last_run_at": s.last_run_at.isoformat() if s.last_run_at else None,
            "next_run_at": s.next_run_at.isoformat() if s.next_run_at else None,
        }
        for s in db.query(Schedule).all()
    ]


@router.post("/schedules", tags=["Schedules"])
def create_schedule(
    payload: ScheduleCreateRequest,
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles("Administrator", "Security Analyst")),
) -> dict[str, Any]:
    sid = f"SCH-{uuid.uuid4().hex[:8].upper()}"
    now = datetime.now(timezone.utc)
    nxt = now + (timedelta(days=7) if payload.frequency == "weekly" else timedelta(days=1))
    sch = Schedule(
        schedule_id=sid,
        name=payload.name,
        frequency=payload.frequency,
        finding_ids_json=json.dumps(payload.finding_ids),
        enabled=True,
        next_run_at=nxt,
    )
    db.add(sch)
    db.commit()
    return {"schedule_id": sid, "name": sch.name}


@router.post("/schedules/{schedule_id}/run", tags=["Schedules"])
def run_schedule(
    schedule_id: str,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("Administrator", "Security Analyst")),
) -> dict[str, Any]:
    try:
        return scheduler_manager.run_schedule_now(db, schedule_id, actor=user.username)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.get("/notifications", tags=["Audit"])
def list_notifications(db: Session = Depends(get_db), _user: User = Depends(get_current_user)) -> list[dict[str, Any]]:
    return [
        {
            "id": n.id,
            "severity": n.severity,
            "recipient": n.recipient,
            "subject": n.subject,
            "message": n.message,
            "created_at": n.created_at.isoformat(),
        }
        for n in db.query(Notification).order_by(Notification.created_at.desc()).limit(50).all()
    ]


@router.get("/audit-logs", tags=["Audit"])
def list_audit_logs(db: Session = Depends(get_db), _user: User = Depends(get_current_user)) -> list[dict[str, Any]]:
    return [
        {
            "id": a.id,
            "timestamp_utc": a.timestamp_utc.isoformat(),
            "actor": a.actor,
            "action": a.action,
            "decision": a.decision,
            "target": a.target,
            "reason": a.reason,
        }
        for a in db.query(AuditLog).order_by(AuditLog.timestamp_utc.desc()).limit(100).all()
    ]


@router.get("/reports/files", tags=["Reports"])
def list_report_files(_user: User = Depends(get_current_user)) -> list[dict[str, Any]]:
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    files = sorted(
        [p for p in REPORTS_DIR.iterdir() if p.is_file() and p.suffix in {".html", ".json"}],
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    return [{"filename": p.name, "size": p.stat().st_size} for p in files[:50]]


@router.post("/reports/generate", tags=["Reports"])
def api_generate_report(
    payload: ReportRequest,
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles("Administrator", "Security Analyst", "Pentester")),
) -> dict[str, Any]:
    try:
        if payload.finding_id:
            out = generate_finding_report(db, payload.finding_id, fmt=payload.format)
        else:
            out = generate_aggregated_report(
                db, report_type=payload.report_type, asset_id=payload.asset_id, fmt=payload.format
            )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"filename": out.name, "download_url": f"/api/reports/download/{out.name}"}


@router.get("/reports/download/{filename}", tags=["Reports"])
def download_report(filename: str, _user: User = Depends(get_current_user)) -> FileResponse:
    safe = Path(filename).name
    target = (REPORTS_DIR / safe).resolve()
    if not target.exists() or REPORTS_DIR.resolve() not in target.parents:
        raise HTTPException(status_code=404, detail="Report not found")
    return FileResponse(str(target), filename=safe)


@router.get("/homelab/status", tags=["Homelab Sandbox"])
def homelab_status(_user: User = Depends(get_current_user)) -> dict[str, Any]:
    return homelab_manager.status()


@router.post("/homelab/start", tags=["Homelab Sandbox"])
def homelab_start(
    db: Session = Depends(get_db),
    _user: User = Depends(require_roles("Administrator", "Security Analyst", "Pentester")),
) -> dict[str, Any]:
    return homelab_manager.start(db)


@router.post("/homelab/toggle-fix", tags=["Homelab Sandbox"])
def homelab_toggle_fix(
    secure: bool | None = Query(default=None),
    _user: User = Depends(require_roles("Administrator", "Security Analyst", "Pentester")),
) -> dict[str, Any]:
    return homelab_manager.toggle_fix(secure=secure)


@router.post("/audit/url", tags=["URL Auditor"])
def run_url_audit(
    payload: UrlAuditRequest,
    db: Session = Depends(get_db),
    user: User = Depends(require_roles("Administrator", "Security Analyst", "Pentester")),
) -> dict[str, Any]:
    try:
        return audit_url_posture(
            db=db,
            url=payload.url,
            authorized_confirmed=payload.authorized_confirmed,
            check_dns=payload.check_dns,
            save_as_findings=payload.save_as_findings,
            discover_subdomains=payload.discover_subdomains,
            capture_screenshot=payload.capture_screenshot,
            actor=user.username,
        )
    except (AuthorizationDeniedError, EmergencyStopActiveError) as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.get("/audit/history", tags=["URL Auditor"])
def list_url_audit_history(_user: User = Depends(get_current_user)) -> list[dict[str, Any]]:
    return get_url_audit_history()


@router.get("/audit/screenshot/{filename}", tags=["URL Auditor"])
def get_audit_screenshot(filename: str, _user: User = Depends(get_current_user)) -> FileResponse:
    safe = Path(filename).name
    if not safe.lower().endswith(".png"):
        raise HTTPException(status_code=400, detail="Invalid screenshot filename")
    target = (SCREENSHOTS_DIR / safe).resolve()
    if not target.exists() or SCREENSHOTS_DIR.resolve() not in target.parents:
        raise HTTPException(status_code=404, detail="Screenshot not found")
    return FileResponse(str(target), media_type="image/png")
