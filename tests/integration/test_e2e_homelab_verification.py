"""End-to-end controlled local homelab integration tests for RetestKit MVP."""

from __future__ import annotations

import json
import socket
import sys
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from typer.testing import CliRunner

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from retestkit.cli.main import app as cli_app
from retestkit.database.init_db import init_db
from retestkit.database.models import Asset, Authorization, TestDefinition
from retestkit.engine.runner import verify_finding
from retestkit.findings.manager import import_findings_file
from retestkit.reporting.generator import generate_aggregated_report, generate_finding_report
from retestkit.yaml_engine.loader import sync_tests_directory


@pytest.fixture()
def homelab_db(tmp_path: Path):
    db_file = tmp_path / "homelab.db"
    eng = create_engine(f"sqlite:///{db_file.as_posix()}", connect_args={"check_same_thread": False}, future=True)
    Session = sessionmaker(autocommit=False, autoflush=False, bind=eng, future=True)
    init_db(engine_override=eng)
    db = Session()
    try:
        yield db, tmp_path
    finally:
        db.close()
        eng.dispose()


def test_http_remediation_lifecycle_still_present_fixed_reappeared(homelab_db):
    db, tmp_path = homelab_db
    state = {"secure": False}

    class LabHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            if state["secure"]:
                self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
                self.send_header("Content-Security-Policy", "default-src 'self'")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Referrer-Policy", "strict-origin")
                self.send_header("Permissions-Policy", "geolocation=()")
            self.send_header("Set-Cookie", "session=topsecret")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, format, *args):
            return

    server = ThreadingHTTPServer(("127.0.0.1", 0), LabHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    try:
        yaml_dir = tmp_path / "tests"
        yaml_dir.mkdir()
        (yaml_dir / "http.yaml").write_text(
            f"""
test_id: TEST-HTTP-LAB
name: Local Lab HTTP Headers
category: web
finding_reference: FIND-HTTP-LAB
target:
  host: 127.0.0.1
  port: {port}
  protocol: HTTP
  path: /
verification_method: http_headers
expected_state:
  required_headers:
    Strict-Transport-Security:
      contains: max-age=
    Content-Security-Policy: "*"
    X-Content-Type-Options:
      equals: nosniff
    X-Frame-Options: "*"
    Referrer-Policy: "*"
    Permissions-Policy: "*"
timeout_seconds: 3.0
""",
            encoding="utf-8",
        )
        sync_tests_directory(db, yaml_dir)

        now = datetime.now(timezone.utc)
        asset = Asset(
            asset_id="ASSET-LAB-HTTP",
            host="127.0.0.1",
            allowed_ports_json=json.dumps([port]),
            allowed_protocols_json=json.dumps(["HTTP"]),
            owner="appsec",
            enabled=True,
        )
        db.add(asset)
        db.flush()
        db.add(
            Authorization(
                asset_db_id=asset.id,
                authorization_reference="AUTH-LAB-1",
                authorization_start=now - timedelta(minutes=5),
                authorization_end=now + timedelta(days=1),
                enabled=True,
            )
        )
        db.commit()

        csv_path = tmp_path / "findings.csv"
        csv_path.write_text(
            "finding_id,title,description,severity,asset_id,asset,owner,source,test_ids\n"
            "FIND-HTTP-LAB,Missing Headers,Missing security headers,Medium,ASSET-LAB-HTTP,127.0.0.1,appsec,lab,TEST-HTTP-LAB\n",
            encoding="utf-8",
        )
        imp = import_findings_file(db, csv_path)
        assert imp["imported"] == 1

        # 1. Vulnerable -> STILL_PRESENT
        r1 = verify_finding(db, "FIND-HTTP-LAB", evidence_dir=tmp_path / "ev")
        assert r1["current_status"] == "STILL_PRESENT"

        # 2. Remediated -> FIXED
        state["secure"] = True
        r2 = verify_finding(db, "FIND-HTTP-LAB", evidence_dir=tmp_path / "ev")
        assert r2["current_status"] == "FIXED"

        # 3. Regression -> REAPPEARED
        state["secure"] = False
        r3 = verify_finding(db, "FIND-HTTP-LAB", evidence_dir=tmp_path / "ev")
        assert r3["current_status"] == "REAPPEARED"

        # 4. Generate individual & aggregated HTML reports
        rep_ind = generate_finding_report(db, "FIND-HTTP-LAB", fmt="html", output_dir=tmp_path / "rep")
        rep_agg = generate_aggregated_report(db, report_type="reappeared", fmt="html", output_dir=tmp_path / "rep")
        assert "REAPPEARED" in rep_ind.read_text(encoding="utf-8")
        assert "FIND-HTTP-LAB" in rep_agg.read_text(encoding="utf-8")
    finally:
        server.shutdown()
        server.server_close()


def test_tcp_port_open_then_closed_fixed_and_tls_handler(homelab_db):
    db, tmp_path = homelab_db

    # Bind a temporary TCP socket to simulate exposed port, then close it
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    sock.listen(2)
    tcp_port = sock.getsockname()[1]

    yaml_dir = tmp_path / "tests"
    yaml_dir.mkdir()
    (yaml_dir / "tcp.yaml").write_text(
        f"""
test_id: TEST-TCP-LAB
name: Local TCP Closed Check
category: network
target:
  host: 127.0.0.1
  port: {tcp_port}
  protocol: TCP
verification_method: tcp_port
expected_state:
  port_state: closed
timeout_seconds: 4.0
""",
        encoding="utf-8",
    )
    (yaml_dir / "tls.yaml").write_text(
        """
test_id: TEST-TLS-LAB
name: Local TLS Check
category: tls
target:
  host: 127.0.0.1
  port: 8443
  protocol: TLS
verification_method: tls_security
expected_state:
  forbidden_versions: ["TLSv1.0", "TLSv1.1"]
  required_versions: ["TLSv1.2", "TLSv1.3"]
timeout_seconds: 2.0
""",
        encoding="utf-8",
    )
    sync_tests_directory(db, yaml_dir)

    now = datetime.now(timezone.utc)
    asset = Asset(
        asset_id="ASSET-LAB-NET",
        host="127.0.0.1",
        allowed_ports_json=json.dumps([tcp_port, 8443]),
        allowed_protocols_json=json.dumps(["TCP", "TLS"]),
        owner="infra",
        enabled=True,
    )
    db.add(asset)
    db.flush()
    db.add(
        Authorization(
            asset_db_id=asset.id,
            authorization_reference="AUTH-NET-1",
            authorization_start=now - timedelta(minutes=5),
            authorization_end=now + timedelta(days=1),
            enabled=True,
        )
    )
    db.commit()

    findings_json = tmp_path / "findings.json"
    findings_json.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "finding_id": "FIND-TCP-LAB",
                        "title": "Exposed Service",
                        "severity": "Critical",
                        "asset_id": "ASSET-LAB-NET",
                        "asset": "127.0.0.1",
                        "owner": "infra",
                        "test_ids": ["TEST-TCP-LAB"],
                    },
                    {
                        "finding_id": "FIND-TLS-LAB",
                        "title": "Obsolete TLS",
                        "severity": "High",
                        "asset_id": "ASSET-LAB-NET",
                        "asset": "127.0.0.1",
                        "owner": "infra",
                        "test_ids": ["TEST-TLS-LAB"],
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    assert import_findings_file(db, findings_json)["imported"] == 2

    # Dry run does not persist executions
    dry = verify_finding(db, "FIND-TCP-LAB", dry_run=True)
    assert dry["dry_run"] is True
    assert dry["current_status"] == "NEVER_TESTED"

    # Port open -> STILL_PRESENT
    r_open = verify_finding(db, "FIND-TCP-LAB", evidence_dir=tmp_path / "ev")
    assert r_open["current_status"] == "STILL_PRESENT"

    # Close port -> FIXED
    sock.close()
    r_closed = verify_finding(db, "FIND-TCP-LAB", evidence_dir=tmp_path / "ev")
    assert r_closed["current_status"] == "FIXED"

    # TLS verification (mocking _probe_single_tls_version to simulate TLS 1.2/1.3 only)
    def fake_tls_probe(_host, _port, _sni, tls_ver, _timeout, _verify_cert):
        import ssl

        return "supported" if tls_ver in {ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3} else "unsupported"

    with patch("retestkit.verifiers.tls_verifier._probe_single_tls_version", side_effect=fake_tls_probe):
        r_tls = verify_finding(db, "FIND-TLS-LAB", evidence_dir=tmp_path / "ev")
        assert r_tls["current_status"] == "FIXED"


def test_cli_help_and_status():
    runner = CliRunner()
    res = runner.invoke(cli_app, ["--help"])
    assert res.exit_code == 0
    assert "RetestKit" in res.stdout
