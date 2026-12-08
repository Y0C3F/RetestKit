"""Integration tests for RetestKit v1.0.0 FastAPI REST API, RBAC Auth, Homelab Sandbox, and Scheduler."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from retestkit.api.main import app as fastapi_app
from retestkit.config import settings
from retestkit.database.database import get_db
from retestkit.database.init_db import init_db
from retestkit.engine.homelab import homelab_manager


@pytest.fixture()
def api_client(tmp_path: Path):
    db_file = tmp_path / "test_retestkit_api.db"
    eng = create_engine(f"sqlite:///{db_file.as_posix()}", connect_args={"check_same_thread": False}, future=True)
    Session = sessionmaker(autocommit=False, autoflush=False, bind=eng, future=True)
    init_db(engine_override=eng)

    def override_db():
        db = Session()
        try:
            yield db
        finally:
            db.close()

    fastapi_app.dependency_overrides[get_db] = override_db
    with TestClient(fastapi_app) as c:
        yield c
    homelab_manager.stop()
    fastapi_app.dependency_overrides.clear()
    eng.dispose()


def test_full_web_api_homelab_scheduler_and_reports(api_client: TestClient):
    c = api_client

    # 1. Health & UI
    h = c.get("/api/health")
    assert h.status_code == 200
    assert h.json()["version"] == "1.1.0"
    assert c.get("/").status_code == 200

    # 2. Unauthorized rejected
    assert c.get("/api/dashboard/summary").status_code == 401

    # 3. Login
    login = c.post(
        "/api/auth/login",
        json={"username": settings.DEFAULT_ADMIN_USERNAME, "password": settings.DEFAULT_ADMIN_PASSWORD},
    )
    assert login.status_code == 200
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    # 4. Homelab Sandbox: start -> STILL_PRESENT -> toggle fix -> FIXED -> toggle break -> REAPPEARED
    hl_start = c.post("/api/homelab/start", headers=headers)
    assert hl_start.status_code == 200
    assert hl_start.json()["running"] is True

    v1 = c.post("/api/findings/FIND-HOMELAB-001/verify", headers=headers)
    assert v1.status_code == 200
    assert v1.json()["current_status"] == "STILL_PRESENT"

    hl_fix = c.post("/api/homelab/toggle-fix?secure=true", headers=headers)
    assert hl_fix.json()["secure_headers"] is True

    v2 = c.post("/api/findings/FIND-HOMELAB-001/verify", headers=headers)
    assert v2.status_code == 200
    assert v2.json()["current_status"] == "FIXED"

    hl_break = c.post("/api/homelab/toggle-fix?secure=false", headers=headers)
    assert hl_break.json()["secure_headers"] is False

    v3 = c.post("/api/findings/FIND-HOMELAB-001/verify", headers=headers)
    assert v3.status_code == 200
    assert v3.json()["current_status"] == "REAPPEARED"

    # 5. Dashboard summary reflects REAPPEARED
    sum_res = c.get("/api/dashboard/summary", headers=headers)
    assert sum_res.status_code == 200
    assert sum_res.json()["reappeared"] == 1

    # 6. Schedule create & run
    sch = c.post("/api/schedules", json={"name": "Weekly Lab Check", "frequency": "weekly"}, headers=headers)
    assert sch.status_code == 200
    sid = sch.json()["schedule_id"]
    sch_run = c.post(f"/api/schedules/{sid}/run", headers=headers)
    assert sch_run.status_code == 200
    assert sch_run.json()["executed"] >= 1

    # 7. Report generate & download
    rep = c.post("/api/reports/generate", json={"report_type": "reappeared", "format": "html"}, headers=headers)
    assert rep.status_code == 200
    dl = c.get(rep.json()["download_url"], headers=headers)
    assert dl.status_code == 200
    assert "REAPPEARED" in dl.text

    # 8. Evidence SHA-256 integrity verification
    exec_id = v3.json()["executions"][0]["execution_id"]
    integ = c.get(f"/api/evidence/{exec_id}/verify-integrity", headers=headers)
    assert integ.status_code == 200
    assert integ.json()["intact"] is True

    # 9. Cookie & CORS verifiers via YAML creation + manual finding
    hl_port = hl_start.json()["port"]
    cookie_yaml = f"""test_id: TEST-COOKIE-LAB
name: Lab Cookie Check
category: web
target:
  host: 127.0.0.1
  port: {hl_port}
  protocol: HTTP
  path: /
verification_method: cookie_security
expected_state:
  verify_tls: false
  require_secure: true
  require_httponly: true
timeout_seconds: 3.0
"""
    cy = c.post("/api/tests/create", json={"filename": "test_cookie_lab.yaml", "yaml_content": cookie_yaml}, headers=headers)
    assert cy.status_code == 200
    raw_y = c.get("/api/tests/TEST-COOKIE-LAB/raw", headers=headers)
    assert raw_y.status_code == 200
    assert "cookie_security" in raw_y.json()["yaml_content"]

    mf = c.post(
        "/api/findings",
        json={
            "finding_id": "FIND-COOKIE-LAB",
            "title": "Insecure Lab Cookie",
            "severity": "High",
            "asset_id": "ASSET-HOMELAB-WEB",
            "asset": "127.0.0.1",
            "owner": "appsec",
            "test_ids": ["TEST-COOKIE-LAB"],
        },
        headers=headers,
    )
    assert mf.status_code == 200
    vc = c.post("/api/findings/FIND-COOKIE-LAB/verify", headers=headers)
    assert vc.status_code == 200
    assert vc.json()["current_status"] == "STILL_PRESENT"

    # 11. URL / Link Auditor (rejects unconfirmed, audits homelab URL, saves finding)
    unconf = c.post(
        "/api/audit/url",
        json={"url": f"http://127.0.0.1:{hl_port}/", "authorized_confirmed": False},
        headers=headers,
    )
    assert unconf.status_code == 403

    ua = c.post(
        "/api/audit/url",
        json={
            "url": f"http://127.0.0.1:{hl_port}/",
            "authorized_confirmed": True,
            "check_dns": False,
            "save_as_findings": True,
        },
        headers=headers,
    )
    assert ua.status_code == 200
    ua_data = ua.json()
    assert ua_data["weaknesses_count"] >= 1
    assert ua_data["saved_finding_id"] is not None
    assert len(c.get("/api/audit/history", headers=headers).json()) >= 1

    # 10. Emergency stop blocks verification, then resets
    es_on = c.post("/api/system/emergency-stop", json={"enabled": True}, headers=headers)
    assert es_on.json()["emergency_stop"] is True
    try:
        blocked = c.post("/api/findings/FIND-COOKIE-LAB/verify", headers=headers)
        assert blocked.status_code == 400
    finally:
        c.post("/api/system/emergency-stop", json={"enabled": False}, headers=headers)
        (PROJECT_ROOT / "examples" / "tests" / "test_cookie_lab.yaml").unlink(missing_ok=True)
        (PROJECT_ROOT / "examples" / "tests" / "test_homelab_http.yaml").unlink(missing_ok=True)
        (PROJECT_ROOT / "examples" / "tests" / "test_url_127-0-0-1.yaml").unlink(missing_ok=True)
