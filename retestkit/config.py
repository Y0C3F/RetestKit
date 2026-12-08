"""Centralized configuration for RetestKit."""

from __future__ import annotations

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

BASE_DIR = Path(__file__).resolve().parents[1]
DATA_DIR = BASE_DIR / "data"
EVIDENCE_DIR = DATA_DIR / "evidence"
REPORTS_DIR = DATA_DIR / "reports"
SCREENSHOTS_DIR = DATA_DIR / "screenshots"
TESTS_DIR = BASE_DIR / "examples" / "tests"
FRONTEND_DIR = BASE_DIR / "frontend"


class Settings(BaseSettings):
    """Application settings loaded from environment variables / .env."""

    model_config = SettingsConfigDict(
        env_prefix="RETESTKIT_",
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "RetestKit"
    APP_VERSION: str = "1.1.0"
    ENVIRONMENT: str = "development"

    DATABASE_URL: str = f"sqlite:///{(DATA_DIR / 'retestkit.db').as_posix()}"

    SECRET_KEY: str = "retestkit-dev-secret-key-change-in-production-2026"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 480
    DEFAULT_ADMIN_USERNAME: str = "admin"
    DEFAULT_ADMIN_PASSWORD: str = "RetestKitAdmin!2026"

    EMERGENCY_STOP: bool = False
    MAX_EXECUTIONS_PER_MINUTE: int = 30
    DEFAULT_TIMEOUT_SECONDS: float = 5.0
    MAX_REDIRECTS: int = 3
    CORS_ORIGINS: list[str] = [
        "http://127.0.0.1:8095",
        "http://localhost:8095",
        "http://127.0.0.1:8090",
        "http://localhost:8090",
    ]


settings = Settings()
