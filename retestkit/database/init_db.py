"""Database schema initialization and default Administrator bootstrap."""

from __future__ import annotations

from sqlalchemy import Engine, inspect, text
from sqlalchemy.orm import sessionmaker

from retestkit.config import DATA_DIR, EVIDENCE_DIR, REPORTS_DIR, settings
from retestkit.core.security import hash_password
from retestkit.database import models  # noqa: F401
from retestkit.database.database import Base
from retestkit.database.database import engine as default_engine
from retestkit.database.models import User


def init_db(engine_override: Engine | None = None) -> None:
    """Create directories, initialize all 10 SQLAlchemy tables, and ensure default admin user exists."""
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    target_engine = engine_override or default_engine
    Base.metadata.create_all(bind=target_engine)

    # Lightweight schema guard for existing v0.1.0 SQLite DBs missing password_hash
    insp = inspect(target_engine)
    if "users" in insp.get_table_names():
        cols = {c["name"] for c in insp.get_columns("users")}
        if "password_hash" not in cols:
            with target_engine.begin() as conn:
                conn.execute(text("ALTER TABLE users ADD COLUMN password_hash VARCHAR(255)"))

    Session = sessionmaker(autocommit=False, autoflush=False, bind=target_engine, future=True)
    db = Session()
    try:
        if not db.query(User).first():
            db.add(
                User(
                    username=settings.DEFAULT_ADMIN_USERNAME,
                    password_hash=hash_password(settings.DEFAULT_ADMIN_PASSWORD),
                    role="Administrator",
                    email="admin@retestkit.local",
                    is_active=True,
                )
            )
            db.commit()
    finally:
        db.close()
