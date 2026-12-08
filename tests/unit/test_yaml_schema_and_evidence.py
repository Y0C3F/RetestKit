"""Unit tests for YAML test schema validation and SHA-256 evidence redaction."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from retestkit.core.exceptions import YAMLValidationError
from retestkit.database.init_db import init_db
from retestkit.database.models import Asset, Finding, TestExecution
from retestkit.evidence.manager import compute_evidence_hash, store_immutable_evidence
from retestkit.yaml_engine.loader import load_and_validate_yaml


def test_example_yaml_files_validate_cleanly():
    tests_dir = PROJECT_ROOT / "examples" / "tests"
    yaml_files = list(tests_dir.glob("*.yaml"))
    assert len(yaml_files) >= 3
    for yf in yaml_files:
        schema, sha = load_and_validate_yaml(yf)
        assert schema.test_id
        assert len(sha) == 64


def test_unknown_yaml_test_type_rejected(tmp_path: Path):
    bad_yaml = tmp_path / "bad_test.yaml"
    bad_yaml.write_text(
        """
test_id: TEST-BAD-001
name: Arbitrary Code Test
category: exploit
target:
  host: 127.0.0.1
  port: 80
  protocol: HTTP
verification_method: shell_exec
expected_state: {}
""",
        encoding="utf-8",
    )
    with pytest.raises(YAMLValidationError):
        load_and_validate_yaml(bad_yaml)


def test_evidence_redaction_and_sha256_integrity(tmp_path: Path):
    db_file = tmp_path / "test_ev.db"
    eng = create_engine(f"sqlite:///{db_file.as_posix()}", connect_args={"check_same_thread": False}, future=True)
    Session = sessionmaker(autocommit=False, autoflush=False, bind=eng, future=True)
    init_db(engine_override=eng)
    db = Session()
    try:
        asset = Asset(asset_id="A1", host="127.0.0.1", owner="secops")
        db.add(asset)
        db.flush()
        finding = Finding(
            finding_id="FIND-EV",
            title="Header Test",
            severity="Medium",
            asset_db_id=asset.id,
            asset_id="A1",
            asset="127.0.0.1",
            owner="secops",
        )
        db.add(finding)
        db.flush()
        exec_rec = TestExecution(
            execution_id="EXEC-TEST-1",
            finding_db_id=finding.id,
            finding_id="FIND-EV",
            test_id="TEST-HTTP-001",
            asset_id="A1",
            previous_status="NEVER_TESTED",
            current_status="FIXED",
            engine_version="0.1.0",
            test_definition_version="1.0.0",
            authorization_reference="AUTH-1",
        )
        db.add(exec_rec)
        db.flush()

        ev = store_immutable_evidence(
            db=db,
            execution_db_id=exec_rec.id,
            execution_id="EXEC-TEST-1",
            finding_id="FIND-EV",
            test_id="TEST-HTTP-001",
            asset_id="A1",
            observed_data={"headers": {"set-cookie": "SECRET_SESSION=123", "x-frame-options": "DENY"}},
            expected_data={"required_headers": {"x-frame-options": "*"}},
            evidence_dir=tmp_path / "evidence",
        )
        obs = json.loads(ev.observed_data_json)
        assert obs["headers"]["set-cookie"] == "[REDACTED]"
        assert obs["headers"]["x-frame-options"] == "DENY"
        assert len(ev.evidence_hash) == 64

        saved = json.loads(Path(ev.file_path).read_text(encoding="utf-8"))
        saved_copy = {k: v for k, v in saved.items() if k != "evidence_hash"}
        assert compute_evidence_hash(saved_copy) == ev.evidence_hash
    finally:
        db.close()
        eng.dispose()
