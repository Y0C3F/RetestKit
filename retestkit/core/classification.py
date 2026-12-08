"""Result state classification engine."""

from __future__ import annotations

VALID_STATES = {"FIXED", "STILL_PRESENT", "REAPPEARED", "NOT_VERIFIABLE", "NEVER_TESTED"}


def classify_result(previous_status: str | None, outcome_state: str) -> str:
    """Apply strict state transition rules for remediation verification.

    1. outcome_state == 'not_verifiable' -> 'NOT_VERIFIABLE' (never becomes FIXED)
    2. outcome_state == 'secure'         -> 'FIXED'
    3. outcome_state == 'vulnerable'     -> 'REAPPEARED' if previous_status == 'FIXED' else 'STILL_PRESENT'
    """
    norm = outcome_state.strip().lower()
    if norm == "not_verifiable":
        return "NOT_VERIFIABLE"
    if norm == "secure":
        return "FIXED"
    if norm == "vulnerable":
        if (previous_status or "").upper() == "FIXED":
            return "REAPPEARED"
        return "STILL_PRESENT"
    return "NOT_VERIFIABLE"
