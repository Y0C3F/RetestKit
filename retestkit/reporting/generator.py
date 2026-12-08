"""HTML & JSON Report Generator using Jinja2 templates."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape
from sqlalchemy.orm import Session

from retestkit.config import REPORTS_DIR
from retestkit.database.models import Finding, TestExecution

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
REPORT_TITLES = {
    "full": "Full Penetration Test Retest Report",
    "progress": "Remediation Progress Report",
    "reappeared": "Reappeared Vulnerabilities Report",
    "asset": "Asset Security Verification Report",
}

_jinja_env = Environment(
    loader=FileSystemLoader(str(TEMPLATES_DIR)),
    autoescape=select_autoescape(["html", "xml"]),
)


def generate_finding_report(
    db: Session,
    finding_id: str,
    fmt: str = "html",
    output_dir: Path | None = None,
) -> Path:
    """Generate an individual verification report for a single finding."""
    finding = db.query(Finding).filter(Finding.finding_id == finding_id).first()
    if finding is None:
        raise ValueError(f"Finding '{finding_id}' not found.")

    execs = (
        db.query(TestExecution)
        .filter(TestExecution.finding_id == finding_id)
        .order_by(TestExecution.execution_timestamp_utc.desc())
        .all()
    )

    exec_rows: list[dict[str, Any]] = []
    for ex in execs:
        ev = ex.evidence
        obs = json.loads(ev.observed_data_json) if ev else {}
        exp = json.loads(ev.expected_data_json) if ev else {}
        exec_rows.append(
            {
                "execution_id": ex.execution_id,
                "execution_timestamp_utc": ex.execution_timestamp_utc.isoformat(),
                "test_id": ex.test_id,
                "previous_status": ex.previous_status,
                "current_status": ex.current_status,
                "summary": ex.summary,
                "evidence_hash": ev.evidence_hash if ev else "N/A",
                "observed_data": obs,
                "expected_data": exp,
                "observed_pretty": json.dumps(obs, indent=2),
                "expected_pretty": json.dumps(exp, indent=2),
            }
        )

    out_dir = output_dir or REPORTS_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    if fmt.lower() == "json":
        out_path = out_dir / f"retestkit_{finding_id}_{stamp}.json"
        payload = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "finding": {
                "finding_id": finding.finding_id,
                "title": finding.title,
                "severity": finding.severity,
                "asset": finding.asset,
                "asset_id": finding.asset_id,
                "owner": finding.owner,
                "remediation_status": finding.remediation_status,
            },
            "executions": exec_rows,
        }
        out_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return out_path

    tpl = _jinja_env.get_template("finding_report.html")
    html_str = tpl.render(
        generated_at=datetime.now(timezone.utc).isoformat(),
        finding=finding,
        executions=exec_rows,
    )
    out_path = out_dir / f"retestkit_{finding_id}_{stamp}.html"
    out_path.write_text(html_str, encoding="utf-8")
    return out_path


def generate_aggregated_report(
    db: Session,
    report_type: str = "full",
    asset_id: str | None = None,
    fmt: str = "html",
    output_dir: Path | None = None,
) -> Path:
    """Generate an aggregated HTML or JSON report (full, progress, reappeared, asset)."""
    q = db.query(Finding)
    if report_type == "reappeared":
        q = q.filter(Finding.remediation_status == "REAPPEARED")
    elif report_type == "asset" and asset_id:
        q = q.filter(Finding.asset_id == asset_id)

    findings = q.order_by(Finding.finding_id).all()
    total = len(findings)
    fixed = sum(1 for f in findings if f.remediation_status == "FIXED")
    still = sum(1 for f in findings if f.remediation_status == "STILL_PRESENT")
    reappeared = sum(1 for f in findings if f.remediation_status == "REAPPEARED")
    rem_pct = round((fixed / total) * 100.0, 1) if total else 0.0

    rows = []
    for f in findings:
        last_ex = (
            db.query(TestExecution)
            .filter(TestExecution.finding_id == f.finding_id)
            .order_by(TestExecution.execution_timestamp_utc.desc())
            .first()
        )
        rows.append(
            {
                "finding_id": f.finding_id,
                "title": f.title,
                "severity": f.severity,
                "asset": f.asset,
                "owner": f.owner,
                "remediation_status": f.remediation_status,
                "last_execution_summary": last_ex.summary if last_ex else None,
            }
        )

    summary = {
        "total": total,
        "fixed": fixed,
        "still_present": still,
        "reappeared": reappeared,
        "remediation_pct": rem_pct,
    }

    out_dir = output_dir or REPORTS_DIR
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    if fmt.lower() == "json":
        out_path = out_dir / f"retestkit_{report_type}_{stamp}.json"
        out_path.write_text(
            json.dumps(
                {
                    "title": REPORT_TITLES.get(report_type, "RetestKit Report"),
                    "report_type": report_type,
                    "generated_at": datetime.now(timezone.utc).isoformat(),
                    "summary": summary,
                    "findings": rows,
                },
                indent=2,
            ),
            encoding="utf-8",
        )
        return out_path

    tpl = _jinja_env.get_template("aggregated_report.html")
    html_str = tpl.render(
        title=REPORT_TITLES.get(report_type, "RetestKit Report"),
        report_type=report_type,
        generated_at=datetime.now(timezone.utc).isoformat(),
        summary=summary,
        findings=rows,
    )
    out_path = out_dir / f"retestkit_{report_type}_{stamp}.html"
    out_path.write_text(html_str, encoding="utf-8")
    return out_path
