"""
Xeltis Evidence Chain — SHA-256 Hash-Linked Ledger with HMAC-SHA256 signing.

This is an evidence integrity hash chain (SHA-256 linked). It provides tamper
detection and audit trail for mineral sample tracking and custody events. It is
NOT a distributed blockchain. For distributed consensus, integrate with Hyperledger
Fabric or Ethereum (not in scope for this release).
"""

import hashlib
import hmac
import json
import os
import uuid
from datetime import datetime, timezone
from flask import Blueprint, request, jsonify

chain_app = Blueprint('chain', __name__)

# ── Ledger identity constants ─────────────────────────────────────────────────
LEDGER_TYPE = "SHA256_HASH_LINKED_LEDGER"
IS_DISTRIBUTED_BLOCKCHAIN = False

VALID_ACTIONS = ["COLLECTED", "LOGGED", "ASSAYED", "CERTIFIED", "TRANSFERRED", "EXPORTED"]

_ledger = {}           # project_id -> list of entries
_project_keys = {}     # project_id -> bytes (HMAC signing key, generated on first use)


def _get_project_key(project_id: str) -> bytes:
    """Return (or generate) a per-project HMAC signing key."""
    if project_id not in _project_keys:
        _project_keys[project_id] = os.urandom(32)
    return _project_keys[project_id]


def _sha256(data: dict) -> str:
    canonical = json.dumps(data, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(canonical.encode('utf-8')).hexdigest()


def _sign_entry(project_id: str, entry_hash: str) -> str:
    """HMAC-SHA256 sign an entry hash with the project-scoped key."""
    key = _get_project_key(project_id)
    return hmac.new(key, entry_hash.encode('utf-8'), hashlib.sha256).hexdigest()


def _build_entry(project_id, sample_id, action, actor, location, metadata, prev_hash):
    entry_id = str(uuid.uuid4())
    timestamp = datetime.now(timezone.utc).isoformat()
    core = {
        "entry_id":   entry_id,
        "project_id": project_id,
        "sample_id":  sample_id,
        "action":     action,
        "actor":      actor,
        "location":   location,
        "timestamp":  timestamp,
        "metadata":   metadata,
        "prev_hash":  prev_hash,
    }
    entry_hash = _sha256(core)
    entry_signature = _sign_entry(project_id, entry_hash)
    return {**core, "entry_hash": entry_hash, "entry_signature": entry_signature}


def _ledger_meta():
    """Standard ledger identity fields appended to every response."""
    return {
        "ledger_type":              "SHA256_hash_linked_ledger",
        "is_distributed_blockchain": False,
    }


@chain_app.route('/api/chain/entry', methods=['POST'])
def add_entry():
    body = request.get_json(silent=True) or {}
    project_id = (body.get('project_id') or '').strip()
    sample_id  = (body.get('sample_id')  or '').strip()
    action     = (body.get('action')     or '').strip().upper()
    actor      = (body.get('actor')      or '').strip()
    location   = body.get('location') or {}
    metadata   = body.get('metadata') or {}

    if not project_id:
        return jsonify({"error": "project_id is required"}), 400
    if not sample_id:
        return jsonify({"error": "sample_id is required"}), 400
    if action not in VALID_ACTIONS:
        return jsonify({"error": f"action must be one of {VALID_ACTIONS}"}), 400
    if not actor:
        return jsonify({"error": "actor is required"}), 400

    chain = _ledger.setdefault(project_id, [])

    # Duplicate prevention: same sample_id + same action already recorded
    for existing in chain:
        if existing['sample_id'] == sample_id and existing['action'] == action:
            return jsonify({
                "error": "Duplicate entry: sample_id already has this action recorded",
                "existing_entry_id": existing['entry_id'],
                "existing_timestamp": existing['timestamp'],
            }), 409

    prev_hash = chain[-1]['entry_hash'] if chain else '0' * 64
    entry = _build_entry(project_id, sample_id, action, actor, location, metadata, prev_hash)
    chain.append(entry)

    return jsonify({
        "entry_id":        entry['entry_id'],
        "entry_hash":      entry['entry_hash'],
        "entry_signature": entry['entry_signature'],
        "chain_length":    len(chain),
        **_ledger_meta(),
    }), 201


@chain_app.route('/api/chain/project/<project_id>', methods=['GET'])
def get_chain(project_id):
    chain = _ledger.get(project_id, [])
    return jsonify({
        "project_id": project_id,
        "length":     len(chain),
        "entries":    chain,
        **_ledger_meta(),
    })


@chain_app.route('/api/chain/verify/<project_id>', methods=['GET'])
def verify_chain(project_id):
    chain = _ledger.get(project_id, [])
    broken_links = []

    for i, entry in enumerate(chain):
        # Re-compute entry_hash from core fields (excludes entry_hash and entry_signature)
        core = {k: v for k, v in entry.items() if k not in ('entry_hash', 'entry_signature')}
        expected_hash = _sha256(core)
        if entry['entry_hash'] != expected_hash:
            broken_links.append({
                "index":    i,
                "entry_id": entry['entry_id'],
                "reason":   "entry_hash mismatch — data may have been tampered",
            })
            continue

        # Verify prev_hash chain link
        expected_prev = chain[i - 1]['entry_hash'] if i > 0 else '0' * 64
        if entry['prev_hash'] != expected_prev:
            broken_links.append({
                "index":    i,
                "entry_id": entry['entry_id'],
                "reason":   "prev_hash mismatch — chain link broken",
            })

        # Verify HMAC signature
        expected_sig = _sign_entry(project_id, entry['entry_hash'])
        if entry.get('entry_signature') != expected_sig:
            broken_links.append({
                "index":    i,
                "entry_id": entry['entry_id'],
                "reason":   "entry_signature invalid — signing key mismatch or tampering",
            })

    return jsonify({
        "project_id":   project_id,
        "valid":        len(broken_links) == 0,
        "length":       len(chain),
        "broken_links": broken_links,
        **_ledger_meta(),
    })


@chain_app.route('/api/chain/entry/<entry_id>', methods=['GET'])
def get_entry(entry_id):
    """Retrieve a single entry with full signature information."""
    for project_id, chain in _ledger.items():
        for entry in chain:
            if entry['entry_id'] == entry_id:
                # Re-verify signature on retrieval
                expected_sig = _sign_entry(project_id, entry['entry_hash'])
                signature_valid = (entry.get('entry_signature') == expected_sig)
                return jsonify({
                    "entry":             entry,
                    "signature_valid":   signature_valid,
                    "signing_algorithm": "HMAC-SHA256",
                    **_ledger_meta(),
                })
    return jsonify({"error": "Entry not found"}), 404


@chain_app.route('/api/chain/actions', methods=['GET'])
def list_actions():
    return jsonify({"actions": VALID_ACTIONS})
