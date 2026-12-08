"""Evidence Manager: redacts sensitive fields, computes SHA-256 integrity hash, and stores immutable JSON."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from retestkit.config import EVIDENCE_DIR
from retestkit.database.models import Evidence

SENSITIVE_KEYS = {
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "password",
    "secret",
    "token",
    "session",
}


def redact_sensitive_data(obj: Any) -> Any:
    """Recursively redact sensitive keys/headers before persisting evidence."""
    if isinstance(obj, dict):
        cleaned: dict[str, Any] = {}
        for k, v in obj.items():
            if str(k).strip().lower() in SENSITIVE_KEYS:
                cleaned[k] = "[REDACTED]"
            else:
                cleaned[k] = redact_sensitive_data(v)
        return cleaned
    if isinstance(obj, list):
        return [redact_sensitive_data(item) for item in obj]
    return obj


def compute_evidence_hash(payload: dict[str, Any]) -> str:
    """Compute SHA-256 over canonical JSON representation."""
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def store_immutable_evidence(
    db: Session,
    execution_db_id: int,
    execution_id: str,
    finding_id: str,
    test_id: str,
    asset_id: str,
    observed_data: dict[str, Any],
    expected_data: dict[str, Any],
    timestamp_utc: datetime | None = None,
    evidence_dir: Path | None = None,
) -> Evidence:
    """Persist redacted evidence in SQLite and immutable JSON file on disk."""
    target_dir = evidence_dir or EVIDENCE_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    ts = timestamp_utc or datetime.now(timezone.utc)

    redacted_observed = redact_sensitive_data(observed_data)
    redacted_expected = redact_sensitive_data(expected_data)

    canonical_payload = {
        "execution_id": execution_id,
        "finding_id": finding_id,
        "test_id": test_id,
        "asset_id": asset_id,
        "timestamp_utc": ts.isoformat(),
        "observed_data": redacted_observed,
        "expected_data": redacted_expected,
        "integrity_note": "SHA-256 verifies data integrity; cryptographic signing is planned for a later phase.",
    }
    ev_hash = compute_evidence_hash(canonical_payload)
    full_doc = {**canonical_payload, "evidence_hash": ev_hash}

    file_path = target_dir / f"{execution_id}.json"
    if not file_path.exists():
        file_path.write_text(json.dumps(full_doc, indent=2, ensure_ascii=False), encoding="utf-8")

    rec = Evidence(
        execution_db_id=execution_db_id,
        execution_id=execution_id,
        finding_id=finding_id,
        test_id=test_id,
        asset_id=asset_id,
        observed_data_json=json.dumps(redacted_observed, sort_keys=True),
        expected_data_json=json.dumps(redacted_expected, sort_keys=True),
        evidence_hash=ev_hash,
        file_path=str(file_path),
        created_at_utc=ts,
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)
    return rec



def verify_evidence_integrity(db: Session, execution_id: str) -> dict[str, Any]:
    """Re-read immutable evidence JSON on disk and verify its SHA-256 against SQLite."""
    ev = db.query(Evidence).filter(Evidence.execution_id == execution_id).first()
    if ev is None:
        raise ValueError(f"Evidence for execution '{execution_id}' not found.")

    fp = Path(ev.file_path)
    if not fp.exists():
        return {
            "execution_id": execution_id,
            "intact": False,
            "stored_hash": ev.evidence_hash,
            "recomputed_hash": None,
            "reason": "Evidence file missing on disk",
        }

    doc = json.loads(fp.read_text(encoding="utf-8"))
    file_hash = doc.get("evidence_hash")
    payload_only = {k: v for k, v in doc.items() if k != "evidence_hash"}
    recomputed = compute_evidence_hash(payload_only)
    intact = (recomputed == ev.evidence_hash) and (file_hash == ev.evidence_hash)
    return {
        "execution_id": execution_id,
        "intact": intact,
        "stored_hash": ev.evidence_hash,
        "recomputed_hash": recomputed,
        "reason": "SHA-256 matches immutable evidence file" if intact else "SHA-256 mismatch detected",
    }
