"""
local_db.py — Encrypted SQLite local storage for XELTIS Connect Box.

Uses cryptography.fernet.Fernet for AES-256-based encryption.
Key derivation: PBKDF2HMAC(ENCRYPTION_KEY, salt, 100000, 32).
"""

import os
import sqlite3
import uuid
import json
import hashlib
import logging
from datetime import datetime, timezone
from typing import Optional

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
import base64

logger = logging.getLogger(__name__)

# Fixed salt embedded in the binary — not a secret; prevents rainbow tables.
# A per-row random IV is handled internally by Fernet.
_KDF_SALT = b"xeltis-connectbox-v1-salt-2026"


def _derive_fernet_key(raw_key: str) -> bytes:
    """Derive a 32-byte Fernet-compatible key from an arbitrary string key."""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_KDF_SALT,
        iterations=100_000,
    )
    derived = kdf.derive(raw_key.encode())
    return base64.urlsafe_b64encode(derived)


_SCHEMA = """
CREATE TABLE IF NOT EXISTS readings (
    id              TEXT PRIMARY KEY,
    device_id       TEXT NOT NULL,
    project_id      TEXT,
    sensor_type     TEXT NOT NULL,
    value           REAL,
    unit            TEXT,
    timestamp       TEXT NOT NULL,
    raw_encrypted   BLOB,
    validated       INTEGER DEFAULT 0,
    validation_json TEXT,
    synced          INTEGER DEFAULT 0,
    sync_timestamp  TEXT
);

CREATE TABLE IF NOT EXISTS workflow_checkpoints (
    id              TEXT PRIMARY KEY,
    project_id      TEXT,
    stage           TEXT NOT NULL,
    evidence_hash   TEXT,
    timestamp       TEXT NOT NULL,
    synced          INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS device_registry (
    device_id           TEXT PRIMARY KEY,
    device_type         TEXT,
    last_seen           TEXT,
    status              TEXT DEFAULT 'unknown',
    calibration_date    TEXT
);

CREATE TABLE IF NOT EXISTS sync_log (
    id              TEXT PRIMARY KEY,
    timestamp       TEXT NOT NULL,
    records_sent    INTEGER DEFAULT 0,
    success         INTEGER DEFAULT 0,
    error_message   TEXT
);
"""


class LocalDB:
    """Encrypted local SQLite store for Connect Box readings and checkpoints."""

    def __init__(self, db_path: str, encryption_key: str):
        self.db_path = db_path
        fernet_key = _derive_fernet_key(encryption_key)
        self._fernet = Fernet(fernet_key)
        self._init_db()

    # ------------------------------------------------------------------
    # Initialisation
    # ------------------------------------------------------------------

    def _init_db(self):
        with self._conn() as conn:
            conn.executescript(_SCHEMA)

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.row_factory = sqlite3.Row
        return conn

    # ------------------------------------------------------------------
    # Encryption helpers
    # ------------------------------------------------------------------

    def _encrypt(self, payload: str) -> bytes:
        return self._fernet.encrypt(payload.encode())

    def _decrypt(self, ciphertext: bytes) -> str:
        return self._fernet.decrypt(ciphertext).decode()

    # ------------------------------------------------------------------
    # Readings
    # ------------------------------------------------------------------

    def store_reading(self, reading: dict) -> str:
        """Persist an instrument reading; returns the generated reading_id."""
        reading_id = str(uuid.uuid4())
        raw_encrypted = self._encrypt(json.dumps(reading.get("raw_reading", reading)))
        validated = int(reading.get("validated", False))
        validation_json = json.dumps(reading.get("validation", {}))

        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO readings
                    (id, device_id, project_id, sensor_type, value, unit,
                     timestamp, raw_encrypted, validated, validation_json, synced)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    reading_id,
                    reading.get("device_id", "unknown"),
                    reading.get("project_id"),
                    reading.get("sensor_type", "unknown"),
                    reading.get("value"),
                    reading.get("unit"),
                    reading.get("timestamp", datetime.now(timezone.utc).isoformat()),
                    raw_encrypted,
                    validated,
                    validation_json,
                ),
            )
        return reading_id

    def get_pending_readings(self, limit: int = 100) -> list:
        """Return readings not yet synced to cloud (up to `limit`)."""
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM readings WHERE synced = 0 ORDER BY timestamp ASC LIMIT ?",
                (limit,),
            ).fetchall()
        result = []
        for row in rows:
            r = dict(row)
            # Decrypt raw payload for transmission
            if r.get("raw_encrypted"):
                try:
                    r["raw_decrypted"] = json.loads(self._decrypt(r["raw_encrypted"]))
                except Exception:
                    r["raw_decrypted"] = None
            # Remove raw_encrypted bytes from transmission dict
            r.pop("raw_encrypted", None)
            result.append(r)
        return result

    def mark_synced(self, reading_ids: list) -> int:
        """Mark a list of reading IDs as synced; returns count updated."""
        if not reading_ids:
            return 0
        now = datetime.now(timezone.utc).isoformat()
        placeholders = ",".join("?" * len(reading_ids))
        with self._conn() as conn:
            cur = conn.execute(
                f"UPDATE readings SET synced = 1, sync_timestamp = ? WHERE id IN ({placeholders})",
                [now] + reading_ids,
            )
        return cur.rowcount

    def get_synced_count(self) -> int:
        with self._conn() as conn:
            row = conn.execute("SELECT COUNT(*) FROM readings WHERE synced = 1").fetchone()
        return row[0]

    # ------------------------------------------------------------------
    # Workflow checkpoints
    # ------------------------------------------------------------------

    def store_checkpoint(self, checkpoint: dict) -> str:
        """Persist a workflow checkpoint; returns the generated id."""
        cp_id = str(uuid.uuid4())
        evidence = json.dumps(checkpoint.get("evidence", {}))
        evidence_hash = hashlib.sha256(evidence.encode()).hexdigest()

        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO workflow_checkpoints
                    (id, project_id, stage, evidence_hash, timestamp, synced)
                VALUES (?, ?, ?, ?, ?, 0)
                """,
                (
                    cp_id,
                    checkpoint.get("project_id"),
                    checkpoint.get("stage", "unknown"),
                    evidence_hash,
                    checkpoint.get("timestamp", datetime.now(timezone.utc).isoformat()),
                ),
            )
        return cp_id

    def get_pending_checkpoints(self, limit: int = 50) -> list:
        with self._conn() as conn:
            rows = conn.execute(
                "SELECT * FROM workflow_checkpoints WHERE synced = 0 ORDER BY timestamp ASC LIMIT ?",
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def mark_checkpoints_synced(self, cp_ids: list) -> int:
        if not cp_ids:
            return 0
        placeholders = ",".join("?" * len(cp_ids))
        with self._conn() as conn:
            cur = conn.execute(
                f"UPDATE workflow_checkpoints SET synced = 1 WHERE id IN ({placeholders})",
                cp_ids,
            )
        return cur.rowcount

    # ------------------------------------------------------------------
    # Device registry
    # ------------------------------------------------------------------

    def upsert_device(
        self,
        device_id: str,
        device_type: str,
        status: str,
        calibration_date: Optional[str] = None,
    ):
        now = datetime.now(timezone.utc).isoformat()
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO device_registry (device_id, device_type, last_seen, status, calibration_date)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(device_id) DO UPDATE SET
                    device_type = excluded.device_type,
                    last_seen = excluded.last_seen,
                    status = excluded.status,
                    calibration_date = COALESCE(excluded.calibration_date, calibration_date)
                """,
                (device_id, device_type, now, status, calibration_date),
            )

    def get_device_registry(self) -> list:
        with self._conn() as conn:
            rows = conn.execute("SELECT * FROM device_registry").fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Sync log
    # ------------------------------------------------------------------

    def log_sync(self, records_sent: int, success: bool, error_message: Optional[str] = None):
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO sync_log (id, timestamp, records_sent, success, error_message)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    str(uuid.uuid4()),
                    datetime.now(timezone.utc).isoformat(),
                    records_sent,
                    int(success),
                    error_message,
                ),
            )

    def get_last_sync(self) -> Optional[dict]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM sync_log ORDER BY timestamp DESC LIMIT 1"
            ).fetchone()
        return dict(row) if row else None

    # ------------------------------------------------------------------
    # Storage stats
    # ------------------------------------------------------------------

    def get_storage_stats(self) -> dict:
        """Return {total_readings, pending, synced, size_mb}."""
        with self._conn() as conn:
            total = conn.execute("SELECT COUNT(*) FROM readings").fetchone()[0]
            pending = conn.execute(
                "SELECT COUNT(*) FROM readings WHERE synced = 0"
            ).fetchone()[0]
            synced = total - pending
        try:
            size_mb = round(os.path.getsize(self.db_path) / 1_048_576, 3)
        except OSError:
            size_mb = 0.0
        return {
            "total_readings": total,
            "pending": pending,
            "synced": synced,
            "size_mb": size_mb,
        }

    # ------------------------------------------------------------------
    # Integrity check
    # ------------------------------------------------------------------

    def integrity_check(self) -> bool:
        """Run SQLite PRAGMA integrity_check; returns True if OK."""
        with self._conn() as conn:
            result = conn.execute("PRAGMA integrity_check").fetchone()
        return result and result[0] == "ok"
