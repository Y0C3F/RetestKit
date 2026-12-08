"""Base verification outcome model."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal


@dataclass
class VerificationOutcome:
    """Normalized non-destructive verification outcome."""

    state: Literal["secure", "vulnerable", "not_verifiable"]
    observed_data: dict[str, Any]
    expected_data: dict[str, Any]
    summary: str
    error_details: str | None = None
