"""Verification Runner Orchestrator."""

from __future__ import annotations

import json
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from retestkit import __version__
from retestkit.core.authorization import authorization_engine
from retestkit.core.classification import classify_result
from retestkit.database.models import Finding, Notification, TestDefinition, TestExecution
from retestkit.evidence.manager import store_immutable_evidence
from retestkit.verifiers.registry import TEST_HANDLERS
from retestkit.yaml_engine.loader import load_and_validate_yaml


def _overall_finding_status(previous_status: str, test_statuses: list[str]) -> str:
    if not test_statuses:
        return previous_status
    if "REAPPEARED" in test_statuses:
        return "REAPPEARED"
    if "STILL_PRESENT" in test_statuses:
        return "REAPPEARED" if previous_status == "FIXED" else "STILL_PRESENT"
    if "NOT_VERIFIABLE" in test_statuses:
        return "NOT_VERIFIABLE"
    if all(s == "FIXED" for s in test_statuses):
        return "FIXED"
    return "NOT_VERIFIABLE"


def verify_finding(
    db: Session,
    finding_id: str,
    dry_run: bool = False,
    actor: str = "cli",
    evidence_dir: Path | None = None,
) -> dict[str, Any]:
    """Execute all authorized YAML verification tests linked to a finding."""
    finding = db.query(Finding).filter(Finding.finding_id == finding_id).first()
    if finding is None:
        raise ValueError(f"Finding '{finding_id}' not found.")

    test_ids: list[str] = json.loads(finding.test_ids_json or "[]")
    if not test_ids:
        raise ValueError(f"Finding '{finding_id}' has no linked test_ids.")

    previous_status = finding.remediation_status
    executions_out: list[dict[str, Any]] = []
    test_statuses: list[str] = []

    for tid in test_ids:
        tdef = db.query(TestDefinition).filter(TestDefinition.test_id == tid).first()
        if tdef is None:
            raise ValueError(f"Linked test_id '{tid}' is not registered. Run 'retestkit tests validate' first.")

        schema, _sha = load_and_validate_yaml(tdef.file_path)
        auth_decision = authorization_engine.authorize(
            db=db,
            target_host=schema.target.host,
            target_port=schema.target.port,
            protocol=schema.target.protocol,
            test_type=schema.verification_method,
            actor=actor,
            count_rate_limit=not dry_run,
        )

        if dry_run:
            executions_out.append(
                {
                    "test_id": tid,
                    "dry_run": True,
                    "authorized": True,
                    "target": f"{schema.target.host}:{schema.target.port}/{schema.target.protocol}",
                    "authorization_reference": auth_decision.authorization_reference,
                    "verification_method": schema.verification_method,
                }
            )
            continue

        handler = TEST_HANDLERS.get(schema.verification_method)
        if handler is None:
            raise ValueError(f"No handler registered for '{schema.verification_method}'")

        authorization_engine.record_execution_tick()
        t0 = time.perf_counter()
        outcome = handler(db, schema, auth_decision.resolved_ips[0])
        dur_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        new_status = classify_result(previous_status, outcome.state)
        test_statuses.append(new_status)

        exec_id = f"EXEC-{uuid.uuid4().hex[:12].upper()}"
        now_utc = datetime.now(timezone.utc)
        exec_rec = TestExecution(
            execution_id=exec_id,
            finding_db_id=finding.id,
            finding_id=finding.finding_id,
            test_id=tid,
            asset_id=auth_decision.asset_id,
            execution_timestamp_utc=now_utc,
            execution_duration_ms=dur_ms,
            previous_status=previous_status,
            current_status=new_status,
            engine_version=__version__,
            test_definition_version=schema.definition_version,
            authorization_reference=auth_decision.authorization_reference,
            summary=outcome.summary,
            error_details=outcome.error_details,
        )
        db.add(exec_rec)
        db.flush()

        ev_rec = store_immutable_evidence(
            db=db,
            execution_db_id=exec_rec.id,
            execution_id=exec_id,
            finding_id=finding.finding_id,
            test_id=tid,
            asset_id=auth_decision.asset_id,
            observed_data=outcome.observed_data,
            expected_data=outcome.expected_data,
            timestamp_utc=now_utc,
            evidence_dir=evidence_dir,
        )

        executions_out.append(
            {
                "execution_id": exec_id,
                "test_id": tid,
                "previous_status": previous_status,
                "current_status": new_status,
                "duration_ms": dur_ms,
                "evidence_hash": ev_rec.evidence_hash,
                "evidence_file": ev_rec.file_path,
                "summary": outcome.summary,
                "authorization_reference": auth_decision.authorization_reference,
            }
        )

    if not dry_run and test_statuses:
        new_overall = _overall_finding_status(previous_status, test_statuses)
        finding.remediation_status = new_overall
        finding.updated_at = datetime.now(timezone.utc)
        if new_overall in {"REAPPEARED", "STILL_PRESENT"}:
            db.add(
                Notification(
                    channel="local_log",
                    severity="HIGH" if new_overall == "REAPPEARED" else "MEDIUM",
                    recipient=finding.owner,
                    subject=f"[{new_overall}] {finding.finding_id}: {finding.title}",
                    message=f"Verification on {finding.asset} resulted in {new_overall}.",
                )
            )
        db.commit()

    return {
        "finding_id": finding.finding_id,
        "dry_run": dry_run,
        "previous_status": previous_status,
        "current_status": finding.remediation_status,
        "executions": executions_out,
    }


def verify_all(
    db: Session,
    dry_run: bool = False,
    actor: str = "cli",
    evidence_dir: Path | None = None,
) -> list[dict[str, Any]]:
    """Verify all findings in the database."""
    findings = db.query(Finding).order_by(Finding.finding_id).all()
    results: list[dict[str, Any]] = []
    for f in findings:
        try:
            results.append(verify_finding(db, f.finding_id, dry_run=dry_run, actor=actor, evidence_dir=evidence_dir))
        except Exception as exc:
            results.append({"finding_id": f.finding_id, "error": str(exc), "current_status": f.remediation_status})
    return results
