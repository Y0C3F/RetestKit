"""Finding Management Engine: CSV/JSON import, severity normalization, and CRUD."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from retestkit.database.models import Asset, Finding

SEVERITY_MAP = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "info": "Informational",
    "informational": "Informational",
}


def normalize_severity(raw: str | None) -> str:
    val = (raw or "Medium").strip().lower()
    if val not in SEVERITY_MAP:
        raise ValueError(f"Unsupported severity '{raw}'. Must be Critical, High, Medium, Low, or Informational.")
    return SEVERITY_MAP[val]


def _parse_dt(raw: Any) -> datetime | None:
    if not raw or str(raw).strip() == "":
        return None
    text = str(raw).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _parse_test_ids(raw: Any) -> list[str]:
    if not raw:
        return []
    if isinstance(raw, list):
        return [str(x).strip() for x in raw if str(x).strip()]
    return [x.strip() for x in str(raw).replace(";", ",").split(",") if x.strip()]


def upsert_finding(db: Session, item: dict[str, Any]) -> Finding:
    """Validate and upsert a finding record."""
    fid = str(item.get("finding_id") or "").strip()
    title = str(item.get("title") or "").strip()
    asset_id = str(item.get("asset_id") or "").strip()
    asset_host = str(item.get("asset") or "").strip()
    owner = str(item.get("owner") or "").strip()

    if not fid or not title or not asset_id or not asset_host or not owner:
        raise ValueError("Mandatory finding fields missing: finding_id, title, asset_id, asset, owner")

    sev = normalize_severity(item.get("severity"))
    test_ids = _parse_test_ids(item.get("test_ids"))
    asset_obj = db.query(Asset).filter(Asset.asset_id == asset_id).first()

    rec = db.query(Finding).filter(Finding.finding_id == fid).first()
    if rec is None:
        rec = Finding(finding_id=fid, remediation_status="NEVER_TESTED")
        db.add(rec)

    rec.title = title
    rec.description = str(item.get("description") or "")
    rec.severity = sev
    rec.asset_db_id = asset_obj.id if asset_obj else None
    rec.asset_id = asset_id
    rec.asset = asset_host
    rec.owner = owner
    rec.source = str(item.get("source") or "import")
    rec.discovered_at = _parse_dt(item.get("discovered_at")) or datetime.now(timezone.utc)
    rec.remediation_due_date = _parse_dt(item.get("remediation_due_date"))
    rec.test_ids_json = json.dumps(test_ids)
    rec.remediation_notes = str(item.get("remediation_notes") or "")
    return rec


def import_findings_file(db: Session, file_path: str | Path) -> dict[str, Any]:
    """Import findings from CSV or JSON without executing any embedded content."""
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"Findings file not found: {path}")

    suffix = path.suffix.lower()
    raw_text = path.read_text(encoding="utf-8-sig")

    records: list[dict[str, Any]] = []
    if suffix == ".csv":
        reader = csv.DictReader(io.StringIO(raw_text))
        records = [dict(row) for row in reader if any(v and str(v).strip() for v in row.values())]
    elif suffix == ".json":
        loaded = json.loads(raw_text)
        if isinstance(loaded, dict) and isinstance(loaded.get("findings"), list):
            records = loaded["findings"]
        elif isinstance(loaded, list):
            records = loaded
        else:
            raise ValueError("JSON findings file must be a list or an object containing a 'findings' list.")
    else:
        raise ValueError(f"Unsupported findings format: {suffix}. Use .csv or .json.")

    imported = 0
    errors: list[dict[str, Any]] = []
    for idx, rec in enumerate(records, start=1):
        try:
            upsert_finding(db, rec)
            imported += 1
        except Exception as exc:
            errors.append({"row": idx, "error": str(exc)})

    db.commit()
    return {"imported": imported, "rejected": len(errors), "errors": errors}
