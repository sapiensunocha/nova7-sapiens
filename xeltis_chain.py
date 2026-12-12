import hashlib
import json
import uuid
from datetime import datetime, timezone
from flask import Flask, Blueprint, request, jsonify

chain_app = Blueprint('chain', __name__)

VALID_ACTIONS = ["COLLECTED", "LOGGED", "ASSAYED", "CERTIFIED", "TRANSFERRED", "EXPORTED"]

_ledger = {}  # project_id -> list of entries


def _sha256(data: dict) -> str:
    canonical = json.dumps(data, sort_keys=True, separators=(',', ':'))
    return hashlib.sha256(canonical.encode('utf-8')).hexdigest()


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
    return {**core, "entry_hash": entry_hash}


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
    prev_hash = chain[-1]['entry_hash'] if chain else '0' * 64

    entry = _build_entry(project_id, sample_id, action, actor, location, metadata, prev_hash)
    chain.append(entry)

    return jsonify({
        "entry_id":     entry['entry_id'],
        "entry_hash":   entry['entry_hash'],
        "chain_length": len(chain),
    }), 201


@chain_app.route('/api/chain/project/<project_id>', methods=['GET'])
def get_chain(project_id):
    chain = _ledger.get(project_id, [])
    return jsonify({
        "project_id": project_id,
        "length":     len(chain),
        "entries":    chain,
    })


@chain_app.route('/api/chain/verify/<project_id>', methods=['GET'])
def verify_chain(project_id):
    chain = _ledger.get(project_id, [])
    broken_links = []

    for i, entry in enumerate(chain):
        core = {k: v for k, v in entry.items() if k != 'entry_hash'}
        expected_hash = _sha256(core)
        if entry['entry_hash'] != expected_hash:
            broken_links.append({
                "index":    i,
                "entry_id": entry['entry_id'],
                "reason":   "entry_hash mismatch",
            })
            continue

        expected_prev = chain[i - 1]['entry_hash'] if i > 0 else '0' * 64
        if entry['prev_hash'] != expected_prev:
            broken_links.append({
                "index":    i,
                "entry_id": entry['entry_id'],
                "reason":   "prev_hash mismatch",
            })

    return jsonify({
        "project_id":   project_id,
        "valid":        len(broken_links) == 0,
        "length":       len(chain),
        "broken_links": broken_links,
    })


@chain_app.route('/api/chain/actions', methods=['GET'])
def list_actions():
    return jsonify({"actions": VALID_ACTIONS})
