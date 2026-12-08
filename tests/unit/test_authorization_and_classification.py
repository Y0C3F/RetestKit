"""Unit tests for AuthorizationEngine (fail-closed) and Result Classification state machine."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from retestkit.config import settings
from retestkit.core.authorization import AuthorizationEngine
from retestkit.core.classification import classify_result
from retestkit.core.exceptions import AuthorizationDeniedError, EmergencyStopActiveError
from retestkit.database.init_db import init_db
from retestkit.database.models import Asset, Authorization


@pytest.fixture()
def db_session(tmp_path: Path):
    db_file = tmp_path / "test_auth.db"
    eng = create_engine(f"sqlite:///{db_file.as_posix()}", connect_args={"check_same_thread": False}, future=True)
    Session = sessionmaker(autocommit=False, autoflush=False, bind=eng, future=True)
    init_db(engine_override=eng)
    db = Session()
    try:
        yield db
    finally:
        db.close()
        eng.dispose()


def test_unauthorized_targets_ports_and_expired_auth_rejected(db_session):
    auth_eng = AuthorizationEngine()

    # 1. Unknown asset rejected
    with pytest.raises(AuthorizationDeniedError, match="not in the authorized"):
        auth_eng.authorize(db_session, "127.0.0.1", 443, "TLS", "tls_security")

    # 2. Register asset with expired authorization -> rejected
    now = datetime.now(timezone.utc)
    asset = Asset(
        asset_id="ASSET-HOMELAB",
        host="127.0.0.1",
        allowed_ports_json=json.dumps([8443]),
        allowed_protocols_json=json.dumps(["TLS"]),
        owner="secops",
        enabled=True,
    )
    db_session.add(asset)
    db_session.flush()
    db_session.add(
        Authorization(
            asset_db_id=asset.id,
            authorization_reference="AUTH-EXPIRED",
            authorization_start=now - timedelta(days=10),
            authorization_end=now - timedelta(days=1),
            enabled=True,
        )
    )
    db_session.commit()

    with pytest.raises(AuthorizationDeniedError, match="No active authorization window"):
        auth_eng.authorize(db_session, "127.0.0.1", 8443, "TLS", "tls_security")

    # 3. Add active authorization -> wrong port rejected, valid port allowed
    db_session.add(
        Authorization(
            asset_db_id=asset.id,
            authorization_reference="AUTH-VALID",
            authorization_start=now - timedelta(hours=1),
            authorization_end=now + timedelta(days=7),
            enabled=True,
        )
    )
    db_session.commit()

    with pytest.raises(AuthorizationDeniedError, match="Port 22 is not authorized"):
        auth_eng.authorize(db_session, "127.0.0.1", 22, "TLS", "tls_security")

    decision = auth_eng.authorize(db_session, "127.0.0.1", 8443, "TLS", "tls_security")
    assert decision.allowed is True
    assert decision.authorization_reference == "AUTH-VALID"

    # 4. Emergency stop blocks execution
    orig_stop = settings.EMERGENCY_STOP
    settings.EMERGENCY_STOP = True
    try:
        with pytest.raises(EmergencyStopActiveError):
            auth_eng.authorize(db_session, "127.0.0.1", 8443, "TLS", "tls_security")
    finally:
        settings.EMERGENCY_STOP = orig_stop


def test_classification_state_transitions():
    assert classify_result("NEVER_TESTED", "secure") == "FIXED"
    assert classify_result("NEVER_TESTED", "vulnerable") == "STILL_PRESENT"
    assert classify_result("FIXED", "vulnerable") == "REAPPEARED"
    assert classify_result("FIXED", "not_verifiable") == "NOT_VERIFIABLE"
    assert classify_result("NOT_VERIFIABLE", "not_verifiable") == "NOT_VERIFIABLE"
