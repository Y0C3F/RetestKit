"""RetestKit Typer CLI Application with Rich terminal output."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional

import typer
import uvicorn
from rich.console import Console
from rich.table import Table

from retestkit import __version__
from retestkit.config import TESTS_DIR, settings
from retestkit.database.database import SessionLocal
from retestkit.database.init_db import init_db
from retestkit.database.models import Asset, Authorization, Finding, Schedule, TestDefinition, TestExecution
from retestkit.engine.runner import verify_all, verify_finding
from retestkit.findings.manager import import_findings_file
from retestkit.reporting.generator import generate_aggregated_report, generate_finding_report
from retestkit.yaml_engine.loader import load_and_validate_yaml, sync_tests_directory

console = Console()
app = typer.Typer(
    name="retestkit",
    help="RetestKit — Continuous Vulnerability Remediation Verification (Find it. Fix it. Verify it. Keep it fixed.)",
    no_args_is_help=True,
)
findings_app = typer.Typer(help="List and inspect imported findings.")
assets_app = typer.Typer(help="Register and list explicitly authorized assets.")
tests_app = typer.Typer(help="List and validate YAML verification definitions.")
schedule_app = typer.Typer(help="Manage scheduled verification jobs (Phase 2 automation).")

app.add_typer(findings_app, name="findings")
app.add_typer(assets_app, name="assets")
app.add_typer(tests_app, name="tests")
app.add_typer(schedule_app, name="schedule")


def _status_style(status: str) -> str:
    if status == "FIXED":
        return "bold green"
    if status in {"STILL_PRESENT", "REAPPEARED"}:
        return "bold red"
    return "bold yellow"


@app.command()
def init() -> None:
    """Initialize configuration, SQLite database, and evidence/report directories."""
    init_db()
    console.print(f"[bold green]RetestKit v{__version__} initialized.[/bold green] DB: {settings.DATABASE_URL}")


@app.command("import")
def import_findings(file: str = typer.Option(..., "--file", "-f", help="Path to CSV or JSON findings file.")) -> None:
    """Import and normalize vulnerability findings from CSV or JSON."""
    init_db()
    db = SessionLocal()
    try:
        res = import_findings_file(db, file)
    finally:
        db.close()
    console.print(f"[green]Imported {res['imported']} findings[/green] (rejected: {res['rejected']}).")
    for err in res["errors"]:
        console.print(f"[red]Row {err['row']}: {err['error']}[/red]")
    if res["rejected"] > 0 and res["imported"] == 0:
        raise typer.Exit(code=1)


@findings_app.command("list")
def findings_list() -> None:
    """Display all findings and their current verification status."""
    init_db()
    db = SessionLocal()
    try:
        rows = db.query(Finding).order_by(Finding.finding_id).all()
    finally:
        db.close()

    table = Table(title="RetestKit Findings")
    for col in ("ID", "Title", "Severity", "Asset", "Owner", "Status", "Tests"):
        table.add_column(col)
    for r in rows:
        table.add_row(
            r.finding_id,
            r.title,
            r.severity,
            r.asset,
            r.owner,
            f"[{_status_style(r.remediation_status)}]{r.remediation_status}[/{_status_style(r.remediation_status)}]",
            ", ".join(json.loads(r.test_ids_json or "[]")),
        )
    console.print(table)


@findings_app.command("show")
def findings_show(finding_id: str = typer.Argument(..., help="Finding ID to inspect.")) -> None:
    """Display detailed information for a specific finding."""
    init_db()
    db = SessionLocal()
    try:
        f = db.query(Finding).filter(Finding.finding_id == finding_id).first()
    finally:
        db.close()
    if f is None:
        console.print(f"[red]Finding '{finding_id}' not found.[/red]")
        raise typer.Exit(code=1)
    console.print(f"[bold cyan]{f.finding_id}[/bold cyan] — {f.title}")
    console.print(f"  Severity : {f.severity}")
    console.print(f"  Asset    : {f.asset} ({f.asset_id})")
    console.print(f"  Owner    : {f.owner}")
    console.print(f"  Status   : [{_status_style(f.remediation_status)}]{f.remediation_status}[/{_status_style(f.remediation_status)}]")
    console.print(f"  Tests    : {f.test_ids_json}")
    console.print(f"  Desc     : {f.description}")


@assets_app.command("add")
def assets_add(
    asset_id: str = typer.Option(..., "--asset-id", help="Unique asset identifier."),
    host: str = typer.Option(..., "--host", help="Authorized hostname or IP address."),
    ports: str = typer.Option("443", "--ports", help="Comma-separated allowed TCP ports (e.g. 80,443)."),
    protocols: str = typer.Option("TLS,HTTPS,TCP,HTTP", "--protocols", help="Comma-separated allowed protocols."),
    owner: str = typer.Option("secops", "--owner", help="Asset owner."),
    auth_ref: str = typer.Option("AUTH-MANUAL", "--auth-ref", help="Authorization ticket/reference."),
    days: int = typer.Option(30, "--days", help="Authorization validity duration in days."),
    notes: str = typer.Option("", "--notes", help="Optional notes."),
) -> None:
    """Register an explicitly authorized asset and active authorization window."""
    init_db()
    port_list = [int(p.strip()) for p in ports.split(",") if p.strip()]
    proto_list = [p.strip().upper() for p in protocols.split(",") if p.strip()]
    now = datetime.now(timezone.utc)

    db = SessionLocal()
    try:
        asset = db.query(Asset).filter(Asset.asset_id == asset_id).first()
        if asset is None:
            asset = Asset(asset_id=asset_id, host=host, owner=owner, enabled=True, notes=notes)
            db.add(asset)
        else:
            asset.host = host
            asset.owner = owner
            asset.enabled = True
        asset.allowed_ports_json = json.dumps(port_list)
        asset.allowed_protocols_json = json.dumps(proto_list)
        db.flush()

        db.add(
            Authorization(
                asset_db_id=asset.id,
                authorization_reference=auth_ref,
                authorization_start=now - timedelta(minutes=5),
                authorization_end=now + timedelta(days=days),
                enabled=True,
            )
        )
        db.commit()
    finally:
        db.close()
    console.print(f"[green]Authorized asset '{asset_id}' ({host}) ports={port_list} ref={auth_ref}.[/green]")


@assets_app.command("list")
def assets_list() -> None:
    """Display all registered assets and their authorization status."""
    init_db()
    db = SessionLocal()
    try:
        rows = db.query(Asset).order_by(Asset.asset_id).all()
    finally:
        db.close()

    table = Table(title="Authorized Assets Allowlist")
    for col in ("Asset ID", "Host", "Ports", "Protocols", "Owner", "Enabled"):
        table.add_column(col)
    for a in rows:
        table.add_row(a.asset_id, a.host, a.allowed_ports_json, a.allowed_protocols_json, a.owner, str(a.enabled))
    console.print(table)


@tests_app.command("validate")
def tests_validate(directory: Optional[str] = typer.Option(None, "--dir", help="Directory containing YAML test definitions.")) -> None:
    """Validate all YAML verification definitions against the strict schema and register them."""
    init_db()
    target_dir = Path(directory) if directory else TESTS_DIR
    db = SessionLocal()
    try:
        synced = sync_tests_directory(db, target_dir)
    except Exception as exc:
        console.print(f"[red]YAML validation failed: {exc}[/red]")
        raise typer.Exit(code=1) from exc
    finally:
        db.close()
    console.print(f"[green]Validated and registered {len(synced)} YAML test definition(s) from {target_dir}.[/green]")


@tests_app.command("list")
def tests_list() -> None:
    """List registered YAML verification tests."""
    init_db()
    db = SessionLocal()
    try:
        rows = db.query(TestDefinition).order_by(TestDefinition.test_id).all()
    finally:
        db.close()
    table = Table(title="Registered YAML Verification Tests")
    for col in ("Test ID", "Name", "Method", "Category", "Version", "Risk"):
        table.add_column(col)
    for t in rows:
        table.add_row(t.test_id, t.name, t.verification_method, t.category, t.definition_version, t.risk_classification)
    console.print(table)


@app.command()
def verify(
    finding_id: Optional[str] = typer.Argument(None, help="Finding ID to verify."),
    all_findings: bool = typer.Option(False, "--all", help="Verify all eligible findings."),
    dry_run: bool = typer.Option(False, "--dry-run", help="Validate authorization & targets without network execution."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip confirmation prompt for --all."),
) -> None:
    """Execute authorized non-destructive remediation verification tests."""
    init_db()
    if not all_findings and not finding_id:
        console.print("[red]Provide a FINDING-ID or pass --all.[/red]")
        raise typer.Exit(code=2)

    if all_findings and not dry_run and not yes:
        typer.confirm("Execute authorized verification tests for ALL findings?", abort=True)

    db = SessionLocal()
    try:
        results = verify_all(db, dry_run=dry_run) if all_findings else [verify_finding(db, finding_id, dry_run=dry_run)]  # type: ignore[arg-type]
    except Exception as exc:
        console.print(f"[red]Verification error: {exc}[/red]")
        raise typer.Exit(code=1) from exc
    finally:
        db.close()

    for res in results:
        if "error" in res:
            console.print(f"[red]{res['finding_id']}: ERROR — {res['error']}[/red]")
            continue
        st = res["current_status"]
        console.print(f"[bold]{res['finding_id']}[/bold] -> [{_status_style(st)}]{st}[/{_status_style(st)}] (dry_run={res['dry_run']})")
        for ex in res["executions"]:
            if ex.get("dry_run"):
                console.print(f"  [cyan]DRY-RUN[/cyan] {ex['test_id']} -> {ex['target']} ({ex['authorization_reference']})")
            else:
                console.print(f"  {ex['execution_id']} | {ex['test_id']} | {ex['summary']} | sha256={ex['evidence_hash'][:12]}...")


@app.command()
def history(finding_id: str = typer.Argument(..., help="Finding ID to inspect execution history.")) -> None:
    """Display historical verification executions for a finding."""
    init_db()
    db = SessionLocal()
    try:
        rows = (
            db.query(TestExecution)
            .filter(TestExecution.finding_id == finding_id)
            .order_by(TestExecution.execution_timestamp_utc.desc())
            .all()
        )
    finally:
        db.close()

    table = Table(title=f"Execution History — {finding_id}")
    for col in ("Execution ID", "Timestamp (UTC)", "Test ID", "Prev -> Curr", "Summary"):
        table.add_column(col)
    for r in rows:
        table.add_row(r.execution_id, r.execution_timestamp_utc.isoformat(), r.test_id, f"{r.previous_status} -> {r.current_status}", r.summary)
    console.print(table)


@app.command()
def report(
    finding_id: Optional[str] = typer.Argument(None, help="Finding ID for individual report."),
    all_findings: bool = typer.Option(False, "--all", help="Generate aggregated report."),
    report_type: str = typer.Option("full", "--type", help="Aggregated type: full, progress, reappeared, asset."),
    asset_id: Optional[str] = typer.Option(None, "--asset-id", help="Asset ID filter when --type asset."),
    fmt: str = typer.Option("html", "--format", help="Output format: html or json."),
) -> None:
    """Generate individual or aggregated HTML/JSON verification reports."""
    init_db()
    db = SessionLocal()
    try:
        if all_findings:
            out = generate_aggregated_report(db, report_type=report_type, asset_id=asset_id, fmt=fmt)
        elif finding_id:
            out = generate_finding_report(db, finding_id=finding_id, fmt=fmt)
        else:
            console.print("[red]Provide a FINDING-ID or pass --all.[/red]")
            raise typer.Exit(code=2)
    finally:
        db.close()
    console.print(f"[green]Report generated:[/green] {out}")


@app.command()
def status() -> None:
    """Display a global overview of findings, assets, tests, and executions."""
    init_db()
    db = SessionLocal()
    try:
        findings = db.query(Finding).all()
        assets_cnt = db.query(Asset).count()
        tests_cnt = db.query(TestDefinition).count()
        execs_cnt = db.query(TestExecution).count()
    finally:
        db.close()

    fixed = sum(1 for f in findings if f.remediation_status == "FIXED")
    still = sum(1 for f in findings if f.remediation_status == "STILL_PRESENT")
    reappeared = sum(1 for f in findings if f.remediation_status == "REAPPEARED")
    not_ver = sum(1 for f in findings if f.remediation_status == "NOT_VERIFIABLE")
    never = sum(1 for f in findings if f.remediation_status == "NEVER_TESTED")

    table = Table(title=f"RetestKit v{__version__} Status Overview")
    table.add_column("Metric")
    table.add_column("Count", justify="right")
    for k, v in (
        ("Total Findings", len(findings)),
        ("FIXED", fixed),
        ("STILL_PRESENT", still),
        ("REAPPEARED", reappeared),
        ("NOT_VERIFIABLE", not_ver),
        ("NEVER_TESTED", never),
        ("Authorized Assets", assets_cnt),
        ("YAML Tests Registered", tests_cnt),
        ("Total Executions", execs_cnt),
    ):
        table.add_row(k, str(v))
    console.print(table)


@schedule_app.command("list")
def schedule_list() -> None:
    """List scheduled verification jobs."""
    init_db()
    db = SessionLocal()
    try:
        rows = db.query(Schedule).all()
    finally:
        db.close()
    table = Table(title="Scheduled Verification Jobs (Automation Roadmap)")
    for col in ("Schedule ID", "Name", "Frequency", "Enabled"):
        table.add_column(col)
    for s in rows:
        table.add_row(s.schedule_id, s.name, s.frequency, str(s.enabled))
    console.print(table)


@schedule_app.command("create")
def schedule_create(
    name: str = typer.Option(..., "--name", help="Schedule name."),
    frequency: str = typer.Option("weekly", "--frequency", help="Frequency (weekly/daily)."),
) -> None:
    """Register a future scheduled verification job."""
    init_db()
    sid = f"SCH-{uuid.uuid4().hex[:8].upper()}"
    db = SessionLocal()
    try:
        db.add(Schedule(schedule_id=sid, name=name, frequency=frequency, enabled=True))
        db.commit()
    finally:
        db.close()
    console.print(f"[green]Created schedule {sid} ({name}, {frequency}).[/green]")


@app.command("server")
def server_start(
    host: str = typer.Option("127.0.0.1", "--host", help="Bind host."),
    port: int = typer.Option(8095, "--port", help="Bind port."),
    reload: bool = typer.Option(False, "--reload", help="Enable auto-reload."),
) -> None:
    """Start the RetestKit FastAPI REST API + Dark SOC Web Dashboard."""
    uvicorn.run("retestkit.api.main:app", host=host, port=port, reload=reload)


if __name__ == "__main__":
    app()
