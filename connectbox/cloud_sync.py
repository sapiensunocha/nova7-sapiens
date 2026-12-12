"""
cloud_sync.py — Periodic secure sync to XELTIS cloud backend.

Handles network interruptions with exponential backoff.
On reconnect, catches up all pending readings.
"""

import os
import time
import logging
from datetime import datetime, timezone
from typing import TYPE_CHECKING

import requests
import schedule

if TYPE_CHECKING:
    from local_db import LocalDB

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Backoff configuration
# ---------------------------------------------------------------------------
BACKOFF_STEPS = [30, 60, 120, 300]   # seconds


class CloudSync:
    """Synchronises pending readings and checkpoints to the XELTIS cloud."""

    def __init__(
        self,
        cloud_endpoint: str,
        device_id: str,
        project_id: str,
        db: "LocalDB",
        timeout_seconds: int = 30,
    ):
        self.cloud_endpoint = cloud_endpoint.rstrip("/")
        self.device_id = device_id
        self.project_id = project_id
        self.db = db
        self.timeout = timeout_seconds
        self._consecutive_failures = 0

    # ------------------------------------------------------------------
    # Core sync
    # ------------------------------------------------------------------

    def sync(self) -> dict:
        """
        1. Fetch pending readings from local DB.
        2. POST to cloud: POST /api/adapters/sync with batch.
        3. POST pending workflow checkpoints.
        4. Mark synced in local DB.
        5. Return {success, records_sent, checkpoints_sent, errors}.
        """
        result = {
            "success": False,
            "records_sent": 0,
            "checkpoints_sent": 0,
            "errors": [],
        }

        # --- Readings batch -----------------------------------------------
        try:
            pending = self.db.get_pending_readings(limit=200)
        except Exception as exc:
            result["errors"].append(f"DB read error: {exc}")
            return result

        if pending:
            try:
                payload = {
                    "device_id": self.device_id,
                    "project_id": self.project_id,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "readings": pending,
                }
                resp = requests.post(
                    f"{self.cloud_endpoint}/api/adapters/sync",
                    json=payload,
                    timeout=self.timeout,
                    headers={"Content-Type": "application/json"},
                )
                resp.raise_for_status()
                synced_ids = [r["id"] for r in pending]
                self.db.mark_synced(synced_ids)
                result["records_sent"] = len(synced_ids)
                logger.info("Synced %d readings to cloud.", len(synced_ids))
            except requests.exceptions.RequestException as exc:
                err = f"Reading sync failed: {exc}"
                result["errors"].append(err)
                self.db.log_sync(0, False, err)
                self._consecutive_failures += 1
                return result

        # --- Workflow checkpoints -----------------------------------------
        try:
            checkpoints = self.db.get_pending_checkpoints(limit=50)
        except Exception as exc:
            result["errors"].append(f"Checkpoint DB read error: {exc}")
            checkpoints = []

        if checkpoints:
            try:
                cp_payload = {
                    "device_id": self.device_id,
                    "project_id": self.project_id,
                    "checkpoints": checkpoints,
                }
                resp = requests.post(
                    f"{self.cloud_endpoint}/api/adapters/checkpoints",
                    json=cp_payload,
                    timeout=self.timeout,
                )
                resp.raise_for_status()
                self.db.mark_checkpoints_synced([c["id"] for c in checkpoints])
                result["checkpoints_sent"] = len(checkpoints)
            except requests.exceptions.RequestException as exc:
                # Non-fatal: readings already sent
                result["errors"].append(f"Checkpoint sync failed: {exc}")

        result["success"] = len(result["errors"]) == 0 or result["records_sent"] > 0
        self._consecutive_failures = 0
        self.db.log_sync(
            result["records_sent"],
            result["success"],
            "; ".join(result["errors"]) or None,
        )
        return result

    # ------------------------------------------------------------------
    # Scheduler with exponential backoff
    # ------------------------------------------------------------------

    def run_scheduler(self, interval_seconds: int = 300):
        """
        Run sync on a fixed schedule.  On network failure, backs off
        exponentially: 30s → 60s → 120s → 300s, then stays at 300s.
        On reconnect, catches up all pending readings immediately.
        """
        logger.info(
            "Cloud sync scheduler starting. Interval: %ds", interval_seconds
        )

        def _job():
            result = self.sync()
            if result["success"]:
                # Reset to normal interval on success
                self._consecutive_failures = 0
            else:
                step = min(
                    self._consecutive_failures, len(BACKOFF_STEPS) - 1
                )
                wait = BACKOFF_STEPS[step]
                logger.warning(
                    "Sync failed (attempt %d). Backing off %ds.",
                    self._consecutive_failures,
                    wait,
                )
                time.sleep(wait)

        schedule.every(interval_seconds).seconds.do(_job)

        while True:
            schedule.run_pending()
            time.sleep(1)


# ---------------------------------------------------------------------------
# Standalone entry point (run as a process)
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    import sys
    sys.path.insert(0, "/app")
    from local_db import LocalDB

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [cloud-sync] %(levelname)s %(message)s",
    )

    encryption_key = os.environ.get("ENCRYPTION_KEY", "")
    if not encryption_key:
        raise RuntimeError("ENCRYPTION_KEY must be set.")

    _db = LocalDB(
        db_path=os.environ.get("DB_PATH", "/data/connectbox.db"),
        encryption_key=encryption_key,
    )
    _syncer = CloudSync(
        cloud_endpoint=os.environ.get(
            "CLOUD_ENDPOINT",
            "https://nova7-backend-382117221028.us-central1.run.app",
        ),
        device_id=os.environ.get("DEVICE_ID", "connectbox-001"),
        project_id=os.environ.get("PROJECT_ID", ""),
        db=_db,
    )
    _syncer.run_scheduler(
        interval_seconds=int(os.environ.get("SYNC_INTERVAL_SECONDS", "300"))
    )
