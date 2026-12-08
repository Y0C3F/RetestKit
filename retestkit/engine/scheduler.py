"""Phase 5 Automation: Scheduled verification job manager with authorization-window enforcement."""

from __future__ import annotations

import json
import threading
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from retestkit.core.exceptions import AuthorizationDeniedError
from retestkit.core.logging import get_logger
from retestkit.database.database import SessionLocal
from retestkit.database.models import Finding, Notification, Schedule
from retestkit.engine.runner import verify_finding

logger = get_logger("retestkit.engine.scheduler")


class SchedulerManager:
    """Thread-safe background scheduler checking weekly/daily jobs without exceeding authorizations."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._running = False
        self._last_tick: str | None = None

    def start(self, poll_seconds: float = 30.0) -> dict[str, Any]:
        with self._lock:
            if self._running:
                return self.status()
            self._stop_event.clear()
            self._running = True
            self._thread = threading.Thread(
                target=self._loop, args=(max(5.0, poll_seconds),), name="retestkit-scheduler", daemon=True
            )
            self._thread.start()
            return self.status()

    def stop(self) -> dict[str, Any]:
        with self._lock:
            self._stop_event.set()
            t = self._thread
            self._thread = None
            self._running = False
        if t and t.is_alive():
            t.join(timeout=2.0)
        return self.status()

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {"running": self._running, "last_tick": self._last_tick}

    def run_schedule_now(self, db: Session, schedule_id: str, actor: str = "scheduler") -> dict[str, Any]:
        sch = db.query(Schedule).filter(Schedule.schedule_id == schedule_id).first()
        if sch is None:
            raise ValueError(f"Schedule '{schedule_id}' not found.")

        finding_ids: list[str] = json.loads(sch.finding_ids_json or "[]")
        if not finding_ids:
            finding_ids = [f.finding_id for f in db.query(Finding).all()]

        results: list[dict[str, Any]] = []
        auth_expired = False

        for fid in finding_ids:
            attempts = 0
            while attempts < 2:  # Bounded retry: max 1 retry for transient NOT_VERIFIABLE
                attempts += 1
                try:
                    res = verify_finding(db, fid, actor=actor)
                    if res["current_status"] != "NOT_VERIFIABLE" or attempts >= 2:
                        results.append(res)
                        break
                except AuthorizationDeniedError as exc:
                    if "No active authorization window" in str(exc):
                        auth_expired = True
                    results.append({"finding_id": fid, "error": str(exc)})
                    break
                except Exception as exc:
                    results.append({"finding_id": fid, "error": str(exc)})
                    break

        now = datetime.now(timezone.utc)
        sch.last_run_at = now
        delta = timedelta(days=7) if sch.frequency.lower() == "weekly" else timedelta(days=1)
        sch.next_run_at = now + delta

        if auth_expired:
            sch.enabled = False
            db.add(
                Notification(
                    channel="local_log",
                    severity="HIGH",
                    recipient="secops",
                    subject=f"[SUSPENDED] Schedule {sch.schedule_id} suspended (authorization expired)",
                    message=f"Schedule '{sch.name}' was automatically suspended because target authorization expired.",
                )
            )
        db.commit()
        return {
            "schedule_id": sch.schedule_id,
            "enabled": sch.enabled,
            "executed": len(results),
            "results": results,
        }

    def _loop(self, poll_seconds: float) -> None:
        while not self._stop_event.wait(poll_seconds):
            self._last_tick = datetime.now(timezone.utc).isoformat()
            db = SessionLocal()
            try:
                now = datetime.now(timezone.utc)
                due = db.query(Schedule).filter(Schedule.enabled.is_(True)).all()
                for sch in due:
                    if sch.next_run_at:
                        nxt = sch.next_run_at if sch.next_run_at.tzinfo else sch.next_run_at.replace(tzinfo=timezone.utc)
                        if nxt <= now:
                            self.run_schedule_now(db, sch.schedule_id)
            except Exception as exc:
                logger.warning("Scheduler tick error: %s", exc)
            finally:
                db.close()


scheduler_manager = SchedulerManager()
