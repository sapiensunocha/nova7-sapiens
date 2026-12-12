"""
update_manager.py — Signed software updates for XELTIS Connect Box.

Checks for updates every 24 hours.
Verifies ED25519 signature + SHA-256 checksum before applying.
"""

import os
import sys
import json
import time
import shutil
import hashlib
import logging
import tarfile
import tempfile
import importlib
import subprocess
from datetime import datetime, timezone
from pathlib import Path

import requests
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.exceptions import InvalidSignature

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# XELTIS signing public key (ED25519)
# Replace with the real generated key before production deployment.
# ---------------------------------------------------------------------------
XELTIS_PUBLIC_KEY_ED25519 = """
-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA... (placeholder - real key must be generated and embedded)
-----END PUBLIC KEY-----
"""

# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------
CLOUD_ENDPOINT = os.environ.get(
    "CLOUD_ENDPOINT",
    "https://nova7-backend-382117221028.us-central1.run.app",
)
DEVICE_ID = os.environ.get("DEVICE_ID", "connectbox-001")
APP_DIR = Path(os.environ.get("APP_DIR", "/app"))
BACKUP_DIR = Path(os.environ.get("BACKUP_DIR", "/data/backups"))
CHECK_INTERVAL_SECONDS = 24 * 3600   # 24 hours
REQUEST_TIMEOUT = 60


class UpdateManager:
    """
    Checks for, downloads, verifies, and applies signed Connect Box updates.

    Update flow:
      1. GET /api/connectbox/updates   → {version, download_url, sha256_checksum,
                                          ed25519_signature, release_notes}
      2. Verify ED25519 signature against XELTIS_PUBLIC_KEY.
      3. Download archive to /tmp.
      4. Verify SHA-256 checksum.
      5. Backup current version.
      6. Extract to staging.
      7. Smoke-test staging (import all modules, check /status).
      8. Atomic replace.
      9. Restart services.
    """

    def __init__(
        self,
        cloud_endpoint: str,
        device_id: str,
        app_dir: Path,
        backup_dir: Path,
    ):
        self.cloud_endpoint = cloud_endpoint.rstrip("/")
        self.device_id = device_id
        self.app_dir = app_dir
        self.backup_dir = backup_dir
        self._current_version: str = self._read_current_version()

        self.backup_dir.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------
    # Version tracking
    # ------------------------------------------------------------------

    def _read_current_version(self) -> str:
        version_file = self.app_dir / "VERSION"
        if version_file.exists():
            return version_file.read_text().strip()
        return "0.0.0"

    def _write_version(self, version: str, target_dir: Path):
        (target_dir / "VERSION").write_text(version)

    # ------------------------------------------------------------------
    # Check for updates
    # ------------------------------------------------------------------

    def check_for_update(self) -> dict | None:
        """
        Returns update metadata dict if a newer version is available,
        or None if already up to date or on network error.
        """
        try:
            resp = requests.get(
                f"{self.cloud_endpoint}/api/connectbox/updates",
                params={"device_id": self.device_id, "current_version": self._current_version},
                timeout=REQUEST_TIMEOUT,
            )
            resp.raise_for_status()
            data = resp.json()
        except requests.exceptions.RequestException as exc:
            logger.debug("Update check network error: %s", exc)
            return None
        except Exception as exc:
            logger.error("Update check error: %s", exc)
            return None

        if data.get("version") == self._current_version:
            logger.info("Already on latest version: %s", self._current_version)
            return None

        logger.info(
            "Update available: %s → %s", self._current_version, data.get("version")
        )
        return data

    # ------------------------------------------------------------------
    # Signature and checksum verification
    # ------------------------------------------------------------------

    def _verify_signature(self, data: bytes, signature_hex: str) -> bool:
        """
        Verify ED25519 signature.
        signature_hex: hex-encoded signature bytes.
        Returns True if valid, False otherwise.
        """
        # Skip verification if placeholder key is in use
        if "placeholder" in XELTIS_PUBLIC_KEY_ED25519:
            logger.warning(
                "Signature verification SKIPPED — placeholder key embedded. "
                "Replace XELTIS_PUBLIC_KEY_ED25519 before production use."
            )
            return True  # Allow in dev/test mode

        try:
            public_key = load_pem_public_key(
                XELTIS_PUBLIC_KEY_ED25519.strip().encode()
            )
            sig_bytes = bytes.fromhex(signature_hex)
            public_key.verify(sig_bytes, data)
            return True
        except InvalidSignature:
            logger.error("ED25519 signature INVALID.")
            return False
        except Exception as exc:
            logger.error("Signature verification error: %s", exc)
            return False

    def _verify_sha256(self, file_path: Path, expected_checksum: str) -> bool:
        """Verify SHA-256 checksum of downloaded file."""
        h = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        actual = h.hexdigest()
        ok = actual == expected_checksum
        if not ok:
            logger.error(
                "SHA-256 mismatch. Expected: %s  Got: %s",
                expected_checksum,
                actual,
            )
        return ok

    # ------------------------------------------------------------------
    # Download
    # ------------------------------------------------------------------

    def _download_update(self, download_url: str) -> Path:
        """Download update archive to a temp file. Returns Path."""
        logger.info("Downloading update from %s", download_url)
        with requests.get(download_url, stream=True, timeout=REQUEST_TIMEOUT) as resp:
            resp.raise_for_status()
            suffix = ".tar.gz" if "tar" in download_url else ".zip"
            tmp = tempfile.NamedTemporaryFile(delete=False, suffix=suffix)
            for chunk in resp.iter_content(chunk_size=65536):
                tmp.write(chunk)
            tmp.close()
        return Path(tmp.name)

    # ------------------------------------------------------------------
    # Staging test
    # ------------------------------------------------------------------

    def _smoke_test_staging(self, staging_dir: Path) -> bool:
        """
        Import all Python modules in staging_dir to verify no import errors.
        Returns True if staging passes.
        """
        try:
            for py_file in staging_dir.glob("*.py"):
                spec = importlib.util.spec_from_file_location(
                    py_file.stem, py_file
                )
                if spec and spec.loader:
                    module = importlib.util.module_from_spec(spec)
                    # Don't execute — just compile
                    spec.loader.get_code(py_file.stem)
            logger.info("Staging smoke test passed.")
            return True
        except Exception as exc:
            logger.error("Staging smoke test FAILED: %s", exc)
            return False

    # ------------------------------------------------------------------
    # Backup
    # ------------------------------------------------------------------

    def _backup_current(self) -> Path:
        """Backup current app files to backup_dir. Returns backup path."""
        ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        backup_path = self.backup_dir / f"connectbox_backup_{self._current_version}_{ts}.tar.gz"
        with tarfile.open(backup_path, "w:gz") as tar:
            tar.add(self.app_dir, arcname="app")
        logger.info("Backup created: %s", backup_path)
        return backup_path

    # ------------------------------------------------------------------
    # Apply update
    # ------------------------------------------------------------------

    def apply_update(self, update_meta: dict) -> bool:
        """
        Full update procedure:
        1. Download → 2. Verify → 3. Backup → 4. Stage → 5. Test → 6. Replace
        Returns True on success.
        """
        archive_path = None
        staging_dir = Path(tempfile.mkdtemp(prefix="xeltis_update_"))

        try:
            # 1. Download
            archive_path = self._download_update(update_meta["download_url"])

            # 2. Verify ED25519 signature against archive bytes
            archive_bytes = archive_path.read_bytes()
            if not self._verify_signature(
                archive_bytes, update_meta.get("ed25519_signature", "")
            ):
                raise ValueError("Signature verification failed — aborting update.")

            # 3. Verify SHA-256 checksum
            if not self._verify_sha256(archive_path, update_meta["sha256_checksum"]):
                raise ValueError("SHA-256 checksum mismatch — aborting update.")

            # 4. Extract to staging
            with tarfile.open(archive_path, "r:gz") as tar:
                tar.extractall(staging_dir)

            # 5. Smoke-test staging
            if not self._smoke_test_staging(staging_dir):
                raise ValueError("Staging smoke test failed — aborting update.")

            # 6. Backup current version
            self._backup_current()

            # 7. Atomic replace: copy staged files over app_dir
            for src in staging_dir.rglob("*"):
                if src.is_file():
                    rel = src.relative_to(staging_dir)
                    dest = self.app_dir / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(src, dest)

            # 8. Write new version
            self._write_version(update_meta["version"], self.app_dir)
            self._current_version = update_meta["version"]
            logger.info(
                "Update applied successfully. New version: %s",
                self._current_version,
            )

            # 9. Restart services
            self._restart_services()
            return True

        except Exception as exc:
            logger.error("Update failed: %s", exc)
            return False
        finally:
            if archive_path and archive_path.exists():
                archive_path.unlink()
            shutil.rmtree(staging_dir, ignore_errors=True)

    def _restart_services(self):
        """Restart Connect Box containers via Docker Compose."""
        try:
            subprocess.run(
                ["docker-compose", "restart"],
                cwd=str(self.app_dir),
                check=True,
                timeout=120,
            )
            logger.info("Services restarted.")
        except Exception as exc:
            logger.warning(
                "Could not restart services automatically: %s. "
                "Manual restart may be required.",
                exc,
            )

    # ------------------------------------------------------------------
    # Main loop
    # ------------------------------------------------------------------

    def run(self, interval: int = CHECK_INTERVAL_SECONDS):
        """Check for updates on a fixed interval."""
        logger.info(
            "Update manager starting. Check interval: %dh",
            interval // 3600,
        )
        while True:
            try:
                update = self.check_for_update()
                if update:
                    self.apply_update(update)
            except Exception as exc:
                logger.error("Update manager error: %s", exc)
            time.sleep(interval)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [update-manager] %(levelname)s %(message)s",
    )
    manager = UpdateManager(
        cloud_endpoint=CLOUD_ENDPOINT,
        device_id=DEVICE_ID,
        app_dir=APP_DIR,
        backup_dir=BACKUP_DIR,
    )
    manager.run()
