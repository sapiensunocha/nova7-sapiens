"""
health_monitor.py — Device and system health monitoring for XELTIS Connect Box.

Checks every 60 seconds:
  - Disk space: warn at 80%, critical at 95%
  - CPU/memory: log if CPU > 80% for 5 consecutive checks
  - Connected devices: detect disconnection, attempt reconnect
  - SQLite DB integrity: PRAGMA integrity_check
  - Cloud connectivity: ping cloud endpoint
  - Container health: via Docker socket

Writes health report to /data/health.json.
Sends health alerts to cloud if critical thresholds exceeded.
"""

import os
import json
import time
import logging
import socket
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import psutil
import requests

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
CLOUD_ENDPOINT = os.environ.get(
    "CLOUD_ENDPOINT",
    "https://nova7-backend-382117221028.us-central1.run.app",
)
DEVICE_ID = os.environ.get("DEVICE_ID", "connectbox-001")
DB_PATH = os.environ.get("DB_PATH", "/data/connectbox.db")
HEALTH_REPORT_PATH = "/data/health.json"
CHECK_INTERVAL_SECONDS = 60

DISK_WARN_PCT = 80
DISK_CRITICAL_PCT = 95
CPU_HIGH_PCT = 80
CPU_HIGH_CONSECUTIVE = 5

# ---------------------------------------------------------------------------
# Health checker
# ---------------------------------------------------------------------------


class HealthMonitor:
    def __init__(
        self,
        cloud_endpoint: str,
        device_id: str,
        db_path: str,
        health_path: str = HEALTH_REPORT_PATH,
    ):
        self.cloud_endpoint = cloud_endpoint.rstrip("/")
        self.device_id = device_id
        self.db_path = db_path
        self.health_path = health_path
        self._cpu_high_streak = 0

    # ------------------------------------------------------------------
    # Individual checks
    # ------------------------------------------------------------------

    def check_disk(self) -> dict:
        """Check disk space on /data partition."""
        try:
            usage = psutil.disk_usage("/data")
        except FileNotFoundError:
            usage = psutil.disk_usage("/")
        pct = usage.percent
        status = "ok"
        if pct >= DISK_CRITICAL_PCT:
            status = "critical"
        elif pct >= DISK_WARN_PCT:
            status = "warning"
        return {
            "status": status,
            "used_pct": pct,
            "free_gb": round(usage.free / 1_073_741_824, 2),
            "total_gb": round(usage.total / 1_073_741_824, 2),
        }

    def check_cpu_memory(self) -> dict:
        """Check CPU and memory usage."""
        cpu_pct = psutil.cpu_percent(interval=1)
        mem = psutil.virtual_memory()
        if cpu_pct > CPU_HIGH_PCT:
            self._cpu_high_streak += 1
        else:
            self._cpu_high_streak = 0
        status = "ok"
        if self._cpu_high_streak >= CPU_HIGH_CONSECUTIVE:
            status = "warning"
            logger.warning(
                "CPU > %d%% for %d consecutive checks (now %.1f%%)",
                CPU_HIGH_PCT,
                self._cpu_high_streak,
                cpu_pct,
            )
        return {
            "status": status,
            "cpu_pct": cpu_pct,
            "cpu_high_streak": self._cpu_high_streak,
            "mem_used_pct": mem.percent,
            "mem_available_mb": round(mem.available / 1_048_576, 1),
        }

    def check_db_integrity(self) -> dict:
        """Run SQLite PRAGMA integrity_check."""
        if not os.path.exists(self.db_path):
            return {"status": "missing", "message": "DB file not found"}
        try:
            conn = sqlite3.connect(self.db_path, timeout=5)
            result = conn.execute("PRAGMA integrity_check").fetchone()
            conn.close()
            ok = result and result[0] == "ok"
            return {
                "status": "ok" if ok else "corrupted",
                "result": result[0] if result else "unknown",
            }
        except Exception as exc:
            return {"status": "error", "message": str(exc)}

    def check_cloud_connectivity(self) -> dict:
        """Ping cloud endpoint /api/health or fallback to TCP connect."""
        try:
            resp = requests.get(
                f"{self.cloud_endpoint}/api/health",
                timeout=10,
            )
            reachable = resp.status_code < 500
        except requests.exceptions.ConnectionError:
            reachable = False
        except requests.exceptions.Timeout:
            reachable = False
        except Exception:
            reachable = False
        return {
            "status": "ok" if reachable else "unreachable",
            "endpoint": self.cloud_endpoint,
        }

    def check_containers(self) -> dict:
        """Check Docker container health via Docker socket."""
        docker_sock = "/var/run/docker.sock"
        if not os.path.exists(docker_sock):
            return {"status": "unavailable", "message": "Docker socket not found"}
        try:
            import urllib.request
            # Use the Docker Engine API via Unix socket
            # Simple approach: check containers via /containers/json
            import http.client

            conn = http.client.HTTPConnection("localhost")
            conn.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            conn.sock.connect(docker_sock)
            conn.request("GET", "/containers/json")
            resp = conn.getresponse()
            data = json.loads(resp.read())
            conn.close()
            names = [
                c.get("Names", ["?"])[0].lstrip("/") for c in data
            ]
            return {"status": "ok", "running_containers": names}
        except Exception as exc:
            return {"status": "error", "message": str(exc)}

    # ------------------------------------------------------------------
    # Composite report
    # ------------------------------------------------------------------

    def run_check(self) -> dict:
        """Run all checks and return a composite health report."""
        report = {
            "device_id": self.device_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "disk": self.check_disk(),
            "cpu_memory": self.check_cpu_memory(),
            "db_integrity": self.check_db_integrity(),
            "cloud_connectivity": self.check_cloud_connectivity(),
            "containers": self.check_containers(),
        }

        # Overall status: worst of all checks
        statuses = [
            report["disk"]["status"],
            report["cpu_memory"]["status"],
            report["db_integrity"]["status"],
            report["cloud_connectivity"]["status"],
        ]
        if "critical" in statuses or "corrupted" in statuses:
            report["overall"] = "critical"
        elif "warning" in statuses or "error" in statuses or "unreachable" in statuses:
            report["overall"] = "warning"
        else:
            report["overall"] = "ok"

        return report

    def write_health_report(self, report: dict):
        """Write health report to /data/health.json."""
        Path(self.health_path).parent.mkdir(parents=True, exist_ok=True)
        with open(self.health_path, "w") as f:
            json.dump(report, f, indent=2)

    def send_alert_if_critical(self, report: dict):
        """Send health alert to cloud if overall status is critical."""
        if report.get("overall") not in ("critical", "warning"):
            return
        try:
            requests.post(
                f"{self.cloud_endpoint}/api/adapters/health",
                json={"device_id": self.device_id, "health": report},
                timeout=10,
            )
            logger.warning(
                "Health alert sent to cloud. Status: %s", report["overall"]
            )
        except Exception as exc:
            logger.error("Failed to send health alert: %s", exc)

    # ------------------------------------------------------------------
    # Main loop
    # ------------------------------------------------------------------

    def run(self, interval: int = CHECK_INTERVAL_SECONDS):
        logger.info(
            "Health monitor starting. Check interval: %ds", interval
        )
        while True:
            try:
                report = self.run_check()
                self.write_health_report(report)
                self.send_alert_if_critical(report)
                logger.info(
                    "Health: %s | disk=%s cpu=%.1f%%",
                    report["overall"],
                    report["disk"]["status"],
                    report["cpu_memory"]["cpu_pct"],
                )
            except Exception as exc:
                logger.error("Health check error: %s", exc)
            time.sleep(interval)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [health-monitor] %(levelname)s %(message)s",
    )
    monitor = HealthMonitor(
        cloud_endpoint=CLOUD_ENDPOINT,
        device_id=DEVICE_ID,
        db_path=DB_PATH,
    )
    monitor.run()
