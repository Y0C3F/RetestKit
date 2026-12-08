"""Controlled Local Homelab Target for interactive testing of STILL_PRESENT -> FIXED -> REAPPEARED."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from sqlalchemy.orm import Session

from retestkit.config import TESTS_DIR
from retestkit.database.models import Asset, Authorization, Finding
from retestkit.findings.manager import upsert_finding
from retestkit.yaml_engine.loader import sync_tests_directory


class LocalHomelabManager:
    """Manages an isolated local HTTP target on 127.0.0.1 for live remediation testing."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self._port: int | None = None
        self._secure_headers = False

    def start(self, db: Session) -> dict[str, Any]:
        with self._lock:
            if self._server is None:
                mgr = self

                class _HomelabHandler(BaseHTTPRequestHandler):
                    def do_GET(self):
                        self.send_response(200)
                        if mgr._secure_headers:
                            self.send_header("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
                            self.send_header("Content-Security-Policy", "default-src 'self'")
                            self.send_header("X-Content-Type-Options", "nosniff")
                            self.send_header("X-Frame-Options", "DENY")
                            self.send_header("Referrer-Policy", "strict-origin")
                            self.send_header("Permissions-Policy", "geolocation=()")
                        self.send_header("Set-Cookie", "homelab_session=secret_demo_cookie")
                        self.end_headers()
                        self.wfile.write(b"RetestKit Local Homelab Target")

                    def log_message(self, format, *args):
                        return

                srv = ThreadingHTTPServer(("127.0.0.1", 0), _HomelabHandler)
                self._server = srv
                self._port = int(srv.server_address[1])
                self._thread = threading.Thread(target=srv.serve_forever, name="retestkit-homelab", daemon=True)
                self._thread.start()

            port = self._port
            assert port is not None

            # Register authorized asset & window
            asset = db.query(Asset).filter(Asset.asset_id == "ASSET-HOMELAB-WEB").first()
            if asset is None:
                asset = Asset(asset_id="ASSET-HOMELAB-WEB", host="127.0.0.1", owner="appsec", enabled=True)
                db.add(asset)
            asset.allowed_ports_json = json.dumps([port])
            asset.allowed_protocols_json = json.dumps(["HTTP"])
            asset.enabled = True
            db.flush()

            now = datetime.now(timezone.utc)
            if not asset.authorizations:
                db.add(
                    Authorization(
                        asset_db_id=asset.id,
                        authorization_reference="AUTH-HOMELAB-DEMO",
                        authorization_start=now - timedelta(minutes=5),
                        authorization_end=now + timedelta(days=30),
                        enabled=True,
                    )
                )

            # Write YAML test pointing to this ephemeral local port
            TESTS_DIR.mkdir(parents=True, exist_ok=True)
            yaml_path = TESTS_DIR / "test_homelab_http.yaml"
            yaml_path.write_text(
                f"""test_id: TEST-HOMELAB-HTTP
name: Homelab HTTP Security Headers
description: Controlled local HTTP target verifying security response headers.
category: web
finding_reference: FIND-HOMELAB-001
definition_version: "1.0.0"
target:
  host: 127.0.0.1
  port: {port}
  protocol: HTTP
  path: /
verification_method: http_headers
expected_state:
  http_method: GET
  verify_tls: false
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
remediation_guidance: Enable HSTS, CSP, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, and Permissions-Policy.
risk_classification: High
""",
                encoding="utf-8",
            )
            sync_tests_directory(db, TESTS_DIR)

            upsert_finding(
                db,
                {
                    "finding_id": "FIND-HOMELAB-001",
                    "title": "Homelab Web App Missing Security Headers",
                    "description": "Local homelab HTTP server missing required security headers.",
                    "severity": "High",
                    "asset_id": "ASSET-HOMELAB-WEB",
                    "asset": "127.0.0.1",
                    "owner": "appsec",
                    "source": "homelab-sandbox",
                    "test_ids": ["TEST-HOMELAB-HTTP"],
                    "remediation_notes": "Click 'Simulate Fix' in the Homelab panel and re-verify.",
                },
            )
            db.commit()
            return self.status()

    def toggle_fix(self, secure: bool | None = None) -> dict[str, Any]:
        with self._lock:
            self._secure_headers = (not self._secure_headers) if secure is None else bool(secure)
            return self.status()

    def stop(self) -> None:
        with self._lock:
            if self._server is not None:
                self._server.shutdown()
                self._server.server_close()
                self._server = None
            self._port = None

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "running": self._server is not None,
                "url": f"http://127.0.0.1:{self._port}/" if self._port else None,
                "port": self._port,
                "secure_headers": self._secure_headers,
                "finding_id": "FIND-HOMELAB-001",
            }


homelab_manager = LocalHomelabManager()
