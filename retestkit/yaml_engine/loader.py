"""Safe YAML loader and database test definition synchronizer."""

from __future__ import annotations

import hashlib
from pathlib import Path

import yaml
from sqlalchemy.orm import Session

from retestkit.core.exceptions import YAMLValidationError
from retestkit.database.models import TestDefinition
from retestkit.yaml_engine.schema import TestDefinitionSchema


def load_and_validate_yaml(file_path: str | Path) -> tuple[TestDefinitionSchema, str]:
    """Safely parse and validate a YAML test file using yaml.safe_load."""
    path = Path(file_path)
    if not path.exists():
        raise YAMLValidationError(f"YAML test file not found: {path}")

    raw_text = path.read_text(encoding="utf-8")
    file_sha256 = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()

    try:
        parsed = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise YAMLValidationError(f"Invalid YAML syntax in {path.name}: {exc}") from exc

    if not isinstance(parsed, dict):
        raise YAMLValidationError(f"YAML root in {path.name} must be a mapping/object")

    try:
        schema = TestDefinitionSchema(**parsed)
    except Exception as exc:
        raise YAMLValidationError(f"Schema validation failed for {path.name}: {exc}") from exc

    return schema, file_sha256


def sync_tests_directory(db: Session, tests_dir: Path) -> list[TestDefinition]:
    """Validate all *.yaml / *.yml files in tests_dir and upsert into TestDefinition table."""
    if not tests_dir.exists():
        return []

    synced: list[TestDefinition] = []
    for path in sorted(list(tests_dir.glob("*.yaml")) + list(tests_dir.glob("*.yml"))):
        schema, sha = load_and_validate_yaml(path)
        rec = db.query(TestDefinition).filter(TestDefinition.test_id == schema.test_id).first()
        if rec is None:
            rec = TestDefinition(test_id=schema.test_id)
            db.add(rec)
        rec.name = schema.name
        rec.description = schema.description
        rec.category = schema.category
        rec.finding_reference = schema.finding_reference
        rec.verification_method = schema.verification_method
        rec.file_path = str(path.resolve())
        rec.definition_version = schema.definition_version
        rec.definition_sha256 = sha
        rec.risk_classification = schema.risk_classification
        synced.append(rec)

    db.commit()
    return synced
