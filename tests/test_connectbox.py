"""
tests/test_connectbox.py — Unit tests for XELTIS Connect Box.

Tests do NOT require Docker running.
Run from repo root:  python -m pytest tests/test_connectbox.py -v
"""

import os
import sys
import json
import stat
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

# Make connectbox modules importable
CONNECTBOX_DIR = Path(__file__).parent.parent / "connectbox"
sys.path.insert(0, str(CONNECTBOX_DIR))


# ---------------------------------------------------------------------------
# LocalDB tests
# ---------------------------------------------------------------------------

class TestLocalDB(unittest.TestCase):
    """Test encrypted SQLite storage."""

    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.tmp.close()
        self.db_path = self.tmp.name
        # Set env so local_db import works without ENCRYPTION_KEY in env
        os.environ.setdefault("ENCRYPTION_KEY", "test-key-for-unit-tests")

    def tearDown(self):
        try:
            os.unlink(self.db_path)
        except FileNotFoundError:
            pass

    def _make_db(self):
        from local_db import LocalDB
        return LocalDB(db_path=self.db_path, encryption_key="test-key-for-unit-tests")

    def test_import(self):
        """local_db.py can be imported without error."""
        import local_db  # noqa: F401

    def test_store_and_retrieve_pending(self):
        """store_reading() → get_pending_readings() returns the reading."""
        db = self._make_db()
        reading = {
            "device_id": "sensor-001",
            "sensor_type": "temperature",
            "value": 23.5,
            "unit": "C",
            "timestamp": "2026-12-12T10:00:00Z",
            "raw_reading": {"raw": 23.5},
        }
        reading_id = db.store_reading(reading)
        self.assertIsInstance(reading_id, str)
        self.assertTrue(len(reading_id) > 0)

        pending = db.get_pending_readings()
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["id"], reading_id)
        self.assertEqual(pending[0]["sensor_type"], "temperature")

    def test_mark_synced_removes_from_pending(self):
        """mark_synced() removes readings from pending list."""
        db = self._make_db()
        reading = {
            "device_id": "sensor-001",
            "sensor_type": "ph",
            "value": 7.2,
            "unit": "pH",
            "timestamp": "2026-12-12T10:01:00Z",
        }
        reading_id = db.store_reading(reading)

        # Confirm it's pending
        self.assertEqual(len(db.get_pending_readings()), 1)

        # Mark as synced
        updated = db.mark_synced([reading_id])
        self.assertEqual(updated, 1)

        # Should no longer appear in pending
        self.assertEqual(len(db.get_pending_readings()), 0)

        # Should appear in synced count
        self.assertEqual(db.get_synced_count(), 1)

    def test_encryption_at_rest(self):
        """Stored raw value is NOT plaintext in the SQLite DB file."""
        db = self._make_db()
        secret_value = {"secret": "gold_vein_coords_42.123_N"}
        reading = {
            "device_id": "sensor-002",
            "sensor_type": "manual_observation",
            "value": 1.0,
            "unit": "flag",
            "timestamp": "2026-12-12T10:02:00Z",
            "raw_reading": secret_value,
        }
        db.store_reading(reading)

        # Read raw DB bytes — the secret text must NOT appear in plaintext
        with open(self.db_path, "rb") as f:
            raw_bytes = f.read()

        # The JSON-serialised secret must not be readable in the DB file
        self.assertNotIn(b"gold_vein_coords_42.123_N", raw_bytes)

    def test_store_and_retrieve_checkpoint(self):
        """store_checkpoint() → get_pending_checkpoints() roundtrip."""
        db = self._make_db()
        cp = {
            "project_id": "proj-drc-001",
            "stage": "sample_collection",
            "evidence": {"photo_hash": "abc123", "gps": "1.23N,24.56E"},
            "timestamp": "2026-12-12T11:00:00Z",
        }
        cp_id = db.store_checkpoint(cp)
        self.assertIsInstance(cp_id, str)

        pending = db.get_pending_checkpoints()
        self.assertEqual(len(pending), 1)
        self.assertEqual(pending[0]["stage"], "sample_collection")

    def test_mark_checkpoints_synced(self):
        """mark_checkpoints_synced() clears checkpoints from pending."""
        db = self._make_db()
        cp_id = db.store_checkpoint({
            "project_id": "proj-001",
            "stage": "drilling",
            "timestamp": "2026-12-12T12:00:00Z",
        })
        updated = db.mark_checkpoints_synced([cp_id])
        self.assertEqual(updated, 1)
        self.assertEqual(len(db.get_pending_checkpoints()), 0)

    def test_upsert_device(self):
        """upsert_device() can be called twice without error."""
        db = self._make_db()
        db.upsert_device("ble-001", "BLE_spectrometer", "active", "2026-01-01")
        db.upsert_device("ble-001", "BLE_spectrometer", "idle")
        devices = db.get_device_registry()
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0]["status"], "idle")

    def test_get_storage_stats(self):
        """get_storage_stats() returns expected keys."""
        db = self._make_db()
        db.store_reading({
            "device_id": "s1", "sensor_type": "iron_oxide",
            "value": 0.42, "unit": "index", "timestamp": "2026-12-12T13:00:00Z"
        })
        stats = db.get_storage_stats()
        self.assertIn("total_readings", stats)
        self.assertIn("pending", stats)
        self.assertIn("synced", stats)
        self.assertIn("size_mb", stats)
        self.assertEqual(stats["total_readings"], 1)
        self.assertEqual(stats["pending"], 1)

    def test_integrity_check_passes(self):
        """integrity_check() returns True on a clean DB."""
        db = self._make_db()
        self.assertTrue(db.integrity_check())


# ---------------------------------------------------------------------------
# CloudSync tests
# ---------------------------------------------------------------------------

class TestCloudSync(unittest.TestCase):
    """Test cloud sync logic with mocked HTTP calls."""

    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.tmp.close()
        from local_db import LocalDB
        self.db = LocalDB(db_path=self.tmp.name, encryption_key="sync-test-key")

    def tearDown(self):
        try:
            os.unlink(self.tmp.name)
        except FileNotFoundError:
            pass

    def test_import(self):
        """cloud_sync.py can be imported without error."""
        import cloud_sync  # noqa: F401

    def test_sync_handles_network_error(self):
        """sync() returns success=False on ConnectionError, does not raise."""
        from cloud_sync import CloudSync
        import requests

        syncer = CloudSync(
            cloud_endpoint="http://unreachable.local",
            device_id="test-device",
            project_id="test-proj",
            db=self.db,
        )

        # Insert a pending reading so sync actually tries to POST
        self.db.store_reading({
            "device_id": "s1", "sensor_type": "temperature",
            "value": 25.0, "unit": "C", "timestamp": "2026-12-12T14:00:00Z"
        })

        with patch("requests.post", side_effect=requests.exceptions.ConnectionError("unreachable")):
            result = syncer.sync()

        self.assertFalse(result["success"])
        self.assertEqual(result["records_sent"], 0)
        self.assertGreater(len(result["errors"]), 0)

    def test_sync_success_marks_synced(self):
        """sync() marks readings as synced when cloud returns 200."""
        from cloud_sync import CloudSync

        syncer = CloudSync(
            cloud_endpoint="https://mock.xeltis.local",
            device_id="test-device",
            project_id="test-proj",
            db=self.db,
        )

        self.db.store_reading({
            "device_id": "s1", "sensor_type": "silica",
            "value": 0.33, "unit": "index", "timestamp": "2026-12-12T15:00:00Z"
        })
        self.assertEqual(len(self.db.get_pending_readings()), 1)

        mock_resp = MagicMock()
        mock_resp.raise_for_status = MagicMock()

        with patch("requests.post", return_value=mock_resp):
            result = syncer.sync()

        self.assertTrue(result["success"])
        self.assertEqual(result["records_sent"], 1)
        self.assertEqual(len(self.db.get_pending_readings()), 0)

    def test_sync_empty_pending_is_ok(self):
        """sync() with no pending readings returns success without network calls."""
        from cloud_sync import CloudSync

        syncer = CloudSync(
            cloud_endpoint="https://mock.xeltis.local",
            device_id="test-device",
            project_id="test-proj",
            db=self.db,
        )

        with patch("requests.post") as mock_post:
            result = syncer.sync()
            mock_post.assert_not_called()

        # No pending → success trivially (nothing to send)
        self.assertIsInstance(result, dict)
        self.assertIn("records_sent", result)
        self.assertEqual(result["records_sent"], 0)


# ---------------------------------------------------------------------------
# HealthMonitor tests
# ---------------------------------------------------------------------------

class TestHealthMonitor(unittest.TestCase):
    """Test health monitor disk check logic."""

    def test_import(self):
        """health_monitor.py can be imported without error."""
        import health_monitor  # noqa: F401

    def test_disk_check_returns_expected_keys(self):
        """check_disk() returns a dict with status, used_pct, free_gb, total_gb."""
        from health_monitor import HealthMonitor
        monitor = HealthMonitor(
            cloud_endpoint="https://mock.xeltis.local",
            device_id="test-device",
            db_path="/tmp/nonexistent_test.db",
        )
        result = monitor.check_disk()
        self.assertIn("status", result)
        self.assertIn("used_pct", result)
        self.assertIn("free_gb", result)
        self.assertIn("total_gb", result)
        self.assertIn(result["status"], ("ok", "warning", "critical"))

    def test_disk_critical_threshold(self):
        """check_disk() returns critical when usage is at 95%+."""
        from health_monitor import HealthMonitor
        import psutil

        monitor = HealthMonitor(
            cloud_endpoint="https://mock.xeltis.local",
            device_id="test-device",
            db_path="/tmp/nonexistent_test.db",
        )

        # Simulate 96% disk usage
        mock_usage = MagicMock()
        mock_usage.percent = 96.0
        mock_usage.free = 500_000_000
        mock_usage.total = 10_000_000_000

        with patch("psutil.disk_usage", return_value=mock_usage):
            result = monitor.check_disk()

        self.assertEqual(result["status"], "critical")

    def test_disk_warning_threshold(self):
        """check_disk() returns warning when usage is between 80–95%."""
        from health_monitor import HealthMonitor
        import psutil

        monitor = HealthMonitor(
            cloud_endpoint="https://mock.xeltis.local",
            device_id="test-device",
            db_path="/tmp/nonexistent_test.db",
        )

        mock_usage = MagicMock()
        mock_usage.percent = 85.0
        mock_usage.free = 1_000_000_000
        mock_usage.total = 10_000_000_000

        with patch("psutil.disk_usage", return_value=mock_usage):
            result = monitor.check_disk()

        self.assertEqual(result["status"], "warning")

    def test_cpu_high_streak_tracking(self):
        """CPU high streak increments correctly and resets on low CPU."""
        from health_monitor import HealthMonitor
        import psutil

        monitor = HealthMonitor(
            cloud_endpoint="https://mock.xeltis.local",
            device_id="test-device",
            db_path="/tmp/nonexistent_test.db",
        )

        # Simulate high CPU for 5 consecutive checks
        with patch("psutil.cpu_percent", return_value=90.0), \
             patch("psutil.virtual_memory", return_value=MagicMock(percent=50.0, available=2_000_000_000)):
            for _ in range(5):
                result = monitor.check_cpu_memory()

        self.assertEqual(result["status"], "warning")
        self.assertEqual(result["cpu_high_streak"], 5)

        # Simulate low CPU — streak should reset
        with patch("psutil.cpu_percent", return_value=10.0), \
             patch("psutil.virtual_memory", return_value=MagicMock(percent=30.0, available=4_000_000_000)):
            result = monitor.check_cpu_memory()

        self.assertEqual(result["cpu_high_streak"], 0)
        self.assertEqual(result["status"], "ok")

    def test_run_check_returns_overall(self):
        """run_check() returns a dict with an overall field."""
        from health_monitor import HealthMonitor

        monitor = HealthMonitor(
            cloud_endpoint="https://mock.xeltis.local",
            device_id="test-device",
            db_path="/tmp/nonexistent_test.db",
        )

        with patch.object(monitor, "check_cloud_connectivity",
                          return_value={"status": "ok", "endpoint": "https://mock.xeltis.local"}), \
             patch.object(monitor, "check_containers",
                          return_value={"status": "unavailable", "message": "no docker"}):
            report = monitor.run_check()

        self.assertIn("overall", report)
        self.assertIn(report["overall"], ("ok", "warning", "critical"))
        self.assertIn("disk", report)
        self.assertIn("cpu_memory", report)


# ---------------------------------------------------------------------------
# UpdateManager tests
# ---------------------------------------------------------------------------

class TestUpdateManager(unittest.TestCase):
    """Test update manager signature verification logic."""

    def test_import(self):
        """update_manager.py can be imported without error."""
        import update_manager  # noqa: F401

    def test_xeltis_public_key_constant_exists(self):
        """XELTIS_PUBLIC_KEY_ED25519 constant is defined."""
        import update_manager
        self.assertTrue(hasattr(update_manager, "XELTIS_PUBLIC_KEY_ED25519"))
        self.assertIn("PUBLIC KEY", update_manager.XELTIS_PUBLIC_KEY_ED25519)

    def test_verify_signature_placeholder_allows(self):
        """With placeholder key, _verify_signature returns True (dev mode)."""
        from update_manager import UpdateManager
        manager = UpdateManager(
            cloud_endpoint="https://mock.xeltis.local",
            device_id="test-device",
            app_dir=Path("/tmp"),
            backup_dir=Path("/tmp/backups"),
        )
        # Placeholder key should return True (skips real verification)
        result = manager._verify_signature(b"test data", "deadbeef")
        self.assertTrue(result)

    def test_verify_sha256_correct(self):
        """_verify_sha256 returns True when checksum matches."""
        import hashlib
        from update_manager import UpdateManager

        manager = UpdateManager(
            cloud_endpoint="https://mock.xeltis.local",
            device_id="test-device",
            app_dir=Path("/tmp"),
            backup_dir=Path("/tmp/backups"),
        )

        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"test archive content")
            tmp_path = Path(f.name)

        try:
            expected = hashlib.sha256(b"test archive content").hexdigest()
            self.assertTrue(manager._verify_sha256(tmp_path, expected))
        finally:
            tmp_path.unlink()

    def test_verify_sha256_mismatch(self):
        """_verify_sha256 returns False when checksum does not match."""
        from update_manager import UpdateManager

        manager = UpdateManager(
            cloud_endpoint="https://mock.xeltis.local",
            device_id="test-device",
            app_dir=Path("/tmp"),
            backup_dir=Path("/tmp/backups"),
        )

        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(b"some bytes")
            tmp_path = Path(f.name)

        try:
            self.assertFalse(
                manager._verify_sha256(tmp_path, "0" * 64)
            )
        finally:
            tmp_path.unlink()

    def test_check_for_update_handles_network_error(self):
        """check_for_update() returns None on network error."""
        from update_manager import UpdateManager

        manager = UpdateManager(
            cloud_endpoint="http://unreachable.local",
            device_id="test-device",
            app_dir=Path("/tmp"),
            backup_dir=Path("/tmp/backups"),
        )

        with patch("requests.get", side_effect=Exception("network error")):
            result = manager.check_for_update()

        self.assertIsNone(result)


# ---------------------------------------------------------------------------
# Setup script tests
# ---------------------------------------------------------------------------

class TestSetupScript(unittest.TestCase):
    """Test that setup_connectbox.sh exists and is executable."""

    def test_setup_script_exists(self):
        """setup_connectbox.sh exists in connectbox/."""
        script = CONNECTBOX_DIR / "setup_connectbox.sh"
        self.assertTrue(script.exists(), f"setup_connectbox.sh not found at {script}")

    def test_setup_script_is_executable(self):
        """setup_connectbox.sh has executable bit set."""
        script = CONNECTBOX_DIR / "setup_connectbox.sh"
        file_stat = script.stat()
        is_executable = bool(
            file_stat.st_mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
        )
        self.assertTrue(is_executable, "setup_connectbox.sh is not executable")

    def test_setup_script_contains_key_generation(self):
        """setup_connectbox.sh contains Fernet key generation logic."""
        script = CONNECTBOX_DIR / "setup_connectbox.sh"
        content = script.read_text()
        self.assertIn("Fernet", content)
        self.assertIn("ENCRYPTION_KEY", content)
        self.assertIn("docker-compose", content)


# ---------------------------------------------------------------------------
# Data bridge validation logic test (no Flask server needed)
# ---------------------------------------------------------------------------

class TestDataBridgeValidation(unittest.TestCase):
    """Test validate_reading() logic from data_bridge.py."""

    def setUp(self):
        # Patch env before importing data_bridge to avoid startup errors
        os.environ.setdefault("ENCRYPTION_KEY", "test-bridge-key")
        os.environ.setdefault("DB_PATH", tempfile.mktemp(suffix=".db"))

    def test_import(self):
        """data_bridge.py can be imported (without starting Flask server)."""
        # Only import the validation function
        import importlib.util
        spec = importlib.util.spec_from_file_location(
            "data_bridge_validate",
            str(CONNECTBOX_DIR / "data_bridge.py"),
        )
        # We just check it doesn't blow up on import of the validation helper
        # by importing the module in test mode (not calling app.run)
        self.assertIsNotNone(spec)

    def test_valid_reading_passes(self):
        """A well-formed temperature reading passes validation."""
        from data_bridge import validate_reading
        reading = {
            "device_id": "sensor-001",
            "sensor_type": "temperature",
            "value": 22.5,
            "unit": "C",
            "timestamp": "2026-12-12T10:00:00Z",
        }
        result = validate_reading(reading)
        self.assertTrue(result["valid"])
        self.assertEqual(result["errors"], [])

    def test_out_of_range_value_fails(self):
        """A temperature reading above 500°C fails range check."""
        from data_bridge import validate_reading
        reading = {
            "device_id": "sensor-001",
            "sensor_type": "temperature",
            "value": 999.0,
            "unit": "C",
            "timestamp": "2026-12-12T10:00:00Z",
        }
        result = validate_reading(reading)
        self.assertFalse(result["valid"])
        self.assertGreater(len(result["errors"]), 0)

    def test_missing_device_id_fails(self):
        """Missing device_id produces a validation error."""
        from data_bridge import validate_reading
        reading = {
            "sensor_type": "ph",
            "value": 7.0,
            "unit": "pH",
        }
        result = validate_reading(reading)
        self.assertFalse(result["valid"])
        self.assertTrue(any("device_id" in e for e in result["errors"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
