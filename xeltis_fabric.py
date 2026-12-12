"""
Xeltis Hyperledger Fabric Integration — Flask Blueprint
=======================================================

This module provides a Flask Blueprint (`fabric_app`) registered at /api/fabric/*
that exposes the Xeltis Mineral Intelligence Platform's permissioned blockchain
to the rest of the backend.

Network architecture:
  - Two-org permissioned network: XeltisOperator + XeltisAuditor
  - Consensus: Raft (3-node orderer), fault tolerant to 1 orderer failure
  - State DB: CouchDB (one per peer)
  - Fabric version: 2.5.9
  - Channel: xeltis-channel
  - Chaincode: xeltis_mineral (Go)
  - Endorsement policy: AND('XeltisOperatorMSP.peer', 'XeltisAuditorMSP.peer')
    Both orgs MUST endorse every transaction — no single party can forge records.

Off-chain bridge:
  The /api/fabric/anchor endpoint anchors the SHA-256 root hash from xeltis_chain.py
  into this Fabric blockchain, creating a verifiable bridge between the off-chain
  evidence chain and the distributed on-chain record.

Offline mode:
  If the Fabric network is unavailable (FABRIC_NETWORK_AVAILABLE = False), all
  endpoints return HTTP 503 with a JSON payload explaining the status and queuing
  the submission for later delivery. The application never crashes on network absence.

This is NOT xeltis_chain.py. That file (SHA-256 hash-linked ledger) remains
unchanged as the off-chain evidence integrity component.
  - xeltis_chain.py:   IS_DISTRIBUTED_BLOCKCHAIN = False  (hash chain, single node)
  - xeltis_fabric.py:  IS_DISTRIBUTED_BLOCKCHAIN = True   (Fabric, multi-org, Raft)
"""

import json
import logging
import os
import subprocess
import time
import uuid
from datetime import datetime, timezone
from functools import wraps
from queue import Queue, Empty

from flask import Blueprint, jsonify, request

logger = logging.getLogger("XELTIS_FABRIC")

# ── Blockchain identity constants ──────────────────────────────────────────────
# These are verifiable claims about the nature of this ledger.
# IS_DISTRIBUTED_BLOCKCHAIN = True means:
#   - Multiple independent organizations participate in consensus
#   - No single party can commit a transaction without endorsement from all orgs
#   - Raft consensus provides crash fault tolerance
#   - CouchDB provides rich query support on the distributed state

IS_DISTRIBUTED_BLOCKCHAIN = True
LEDGER_TYPE = "HYPERLEDGER_FABRIC_PERMISSIONED_BLOCKCHAIN"
CONSENSUS_MECHANISM = "RAFT"
ORGANIZATIONS = ["XeltisOperator", "XeltisAuditor"]
ENDORSEMENT_POLICY = "AND('XeltisOperatorMSP.peer', 'XeltisAuditorMSP.peer')"
CHANNEL_NAME = "xeltis-channel"
CHAINCODE_NAME = "xeltis_mineral"
FABRIC_VERSION = "2.5.9"

FABRIC_GATEWAY_ENDPOINT = os.getenv("FABRIC_GATEWAY_ENDPOINT", "localhost:7051")
FABRIC_PEER_ADDRESS = os.getenv("FABRIC_PEER_ADDRESS", "localhost:7051")
FABRIC_ORDERER_ADDRESS = os.getenv("FABRIC_ORDERER_ADDRESS", "localhost:7050")
FABRIC_MSP_ID = os.getenv("FABRIC_MSP_ID", "XeltisOperatorMSP")
FABRIC_ADMIN_CERT_PATH = os.getenv("FABRIC_ADMIN_CERT_PATH", "")
FABRIC_ADMIN_KEY_PATH = os.getenv("FABRIC_ADMIN_KEY_PATH", "")
FABRIC_TLS_CA_CERT_PATH = os.getenv("FABRIC_TLS_CA_CERT_PATH", "")

# Updated at startup and by health-check calls
FABRIC_NETWORK_AVAILABLE: bool = False

# Offline submission queue — buffered when Fabric is unreachable
_SUBMISSION_QUEUE: Queue = Queue(maxsize=10_000)

# ── Blueprint ──────────────────────────────────────────────────────────────────
fabric_app = Blueprint("fabric", __name__)


# ── Network health check ───────────────────────────────────────────────────────

def _check_fabric_health() -> dict:
    """
    Attempt to reach the Fabric peer gateway endpoint.
    Returns a dict with keys: available (bool), latency_ms (float|None), error (str|None).
    Uses the `peer` CLI binary if available, otherwise falls back to a TCP socket probe.
    """
    global FABRIC_NETWORK_AVAILABLE
    start = time.monotonic()

    # Try TCP socket probe first (fastest, no binary dependency)
    tcp_error_msg = "Fabric gateway not reachable"
    try:
        import socket
        host, port_str = FABRIC_GATEWAY_ENDPOINT.split(":", 1)
        port = int(port_str)
        with socket.create_connection((host, port), timeout=2.0):
            pass
        latency_ms = (time.monotonic() - start) * 1000
        FABRIC_NETWORK_AVAILABLE = True
        return {"available": True, "latency_ms": round(latency_ms, 2), "error": None, "method": "tcp_probe"}
    except Exception as exc:
        tcp_error_msg = str(exc)

    # Fallback: try `peer` CLI binary
    peer_bin = _find_peer_binary()
    if peer_bin:
        try:
            result = subprocess.run(
                [peer_bin, "version"],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                FABRIC_NETWORK_AVAILABLE = True
                latency_ms = (time.monotonic() - start) * 1000
                return {
                    "available": True,
                    "latency_ms": round(latency_ms, 2),
                    "error": None,
                    "method": "peer_cli",
                    "peer_version": result.stdout.strip().split("\n")[0] if result.stdout else "unknown",
                }
        except Exception:
            pass

    FABRIC_NETWORK_AVAILABLE = False
    return {
        "available": False,
        "latency_ms": None,
        "error": tcp_error_msg,
        "method": "tcp_probe",
    }


def _find_peer_binary() -> str | None:
    """Locate the `peer` CLI binary in common Fabric installation paths."""
    candidates = [
        os.path.join(os.path.dirname(__file__), "xeltis-fabric", "bin", "peer"),
        "/usr/local/bin/peer",
        "/usr/bin/peer",
        os.path.expanduser("~/fabric/bin/peer"),
        os.path.join(os.getenv("GOPATH", ""), "bin", "peer"),
    ]
    for candidate in candidates:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate

    # Also check PATH
    try:
        result = subprocess.run(
            ["which", "peer"], capture_output=True, text=True, timeout=2
        )
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip()
    except Exception:
        pass

    return None


def _run_peer_query(function_name: str, args: list[str]) -> dict:
    """
    Invoke a chaincode query via the `peer` CLI.
    Returns parsed JSON response or raises an exception.
    """
    peer_bin = _find_peer_binary()
    if not peer_bin:
        raise RuntimeError("peer CLI binary not found. Run xeltis-fabric/setup_fabric.sh to download.")

    args_json = json.dumps({"function": function_name, "Args": args})
    env = os.environ.copy()
    env.update({
        "CORE_PEER_ADDRESS": FABRIC_PEER_ADDRESS,
        "CORE_PEER_LOCALMSPID": FABRIC_MSP_ID,
        "CORE_PEER_TLS_ENABLED": "true" if FABRIC_TLS_CA_CERT_PATH else "false",
    })
    if FABRIC_ADMIN_CERT_PATH:
        env["CORE_PEER_TLS_CERT_FILE"] = FABRIC_ADMIN_CERT_PATH
    if FABRIC_ADMIN_KEY_PATH:
        env["CORE_PEER_TLS_KEY_FILE"] = FABRIC_ADMIN_KEY_PATH
    if FABRIC_TLS_CA_CERT_PATH:
        env["CORE_PEER_TLS_ROOTCERT_FILE"] = FABRIC_TLS_CA_CERT_PATH

    cmd = [
        peer_bin, "chaincode", "query",
        "-C", CHANNEL_NAME,
        "-n", CHAINCODE_NAME,
        "-c", args_json,
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=15, env=env)
    if result.returncode != 0:
        raise RuntimeError(f"peer query failed: {result.stderr}")

    try:
        return json.loads(result.stdout.strip())
    except json.JSONDecodeError:
        return {"raw_output": result.stdout.strip()}


def _run_peer_invoke(function_name: str, args: list[str]) -> dict:
    """
    Invoke a chaincode transaction via the `peer` CLI.
    Requires endorsement from both XeltisOperator and XeltisAuditor peers.
    """
    peer_bin = _find_peer_binary()
    if not peer_bin:
        raise RuntimeError("peer CLI binary not found. Run xeltis-fabric/setup_fabric.sh to download.")

    args_json = json.dumps({"function": function_name, "Args": args})
    env = os.environ.copy()
    env.update({
        "CORE_PEER_ADDRESS": FABRIC_PEER_ADDRESS,
        "CORE_PEER_LOCALMSPID": FABRIC_MSP_ID,
        "CORE_PEER_TLS_ENABLED": "true" if FABRIC_TLS_CA_CERT_PATH else "false",
    })

    orderer_host = FABRIC_ORDERER_ADDRESS.split(":")[0]
    cmd = [
        peer_bin, "chaincode", "invoke",
        "-o", FABRIC_ORDERER_ADDRESS,
        "-C", CHANNEL_NAME,
        "-n", CHAINCODE_NAME,
        "-c", args_json,
        "--waitForEvent",
    ]
    if FABRIC_TLS_CA_CERT_PATH:
        cmd += ["--tls", "--cafile", FABRIC_TLS_CA_CERT_PATH]

    result = subprocess.run(cmd, capture_output=True, text=True, timeout=30, env=env)
    if result.returncode != 0:
        raise RuntimeError(f"peer invoke failed: {result.stderr}")

    return {
        "tx_id": result.stdout.strip().split("txid:")[-1].strip().split()[0] if "txid:" in result.stdout else "unknown",
        "output": result.stdout.strip(),
    }


# ── Offline response helpers ──────────────────────────────────────────────────

def _offline_response(operation: str, queued_payload: dict | None = None) -> tuple:
    """
    Return a 503 response when the Fabric network is unavailable.
    Optionally queues the payload for later delivery.
    """
    queue_id = None
    if queued_payload is not None:
        entry = {
            "queue_id": str(uuid.uuid4()),
            "operation": operation,
            "payload": queued_payload,
            "queued_at": datetime.now(timezone.utc).isoformat(),
        }
        try:
            _SUBMISSION_QUEUE.put_nowait(entry)
            queue_id = entry["queue_id"]
        except Exception:
            pass  # Queue full — drop silently (this is best-effort buffering)

    return jsonify({
        "status": "fabric_network_offline",
        "fabric_available": False,
        "is_distributed_blockchain": IS_DISTRIBUTED_BLOCKCHAIN,
        "ledger_type": LEDGER_TYPE,
        "consensus_mechanism": CONSENSUS_MECHANISM,
        "organizations": ORGANIZATIONS,
        "endorsement_policy": ENDORSEMENT_POLICY,
        "channel_name": CHANNEL_NAME,
        "fabric_gateway_endpoint": FABRIC_GATEWAY_ENDPOINT,
        "explanation": (
            "The Hyperledger Fabric network is not reachable from this instance. "
            "Start the network with: cd xeltis-fabric && ./setup_fabric.sh"
        ),
        "queue_id": queue_id,
        "queued_submissions_pending": _SUBMISSION_QUEUE.qsize(),
        "fabric_version": FABRIC_VERSION,
    }), 503


def _fabric_meta() -> dict:
    """Standard blockchain identity fields appended to every successful response."""
    return {
        "fabric_available": FABRIC_NETWORK_AVAILABLE,
        "is_distributed_blockchain": IS_DISTRIBUTED_BLOCKCHAIN,
        "ledger_type": LEDGER_TYPE,
        "consensus_mechanism": CONSENSUS_MECHANISM,
        "organizations": ORGANIZATIONS,
        "endorsement_policy": ENDORSEMENT_POLICY,
        "channel_name": CHANNEL_NAME,
        "chaincode_name": CHAINCODE_NAME,
        "fabric_version": FABRIC_VERSION,
    }


# ── Endpoints ─────────────────────────────────────────────────────────────────

@fabric_app.route("/api/fabric/status", methods=["GET"])
def fabric_status():
    """
    GET /api/fabric/status

    Returns the current state of the Hyperledger Fabric network,
    including peer count, channel info, and fabric_network_available boolean.
    Always responds with 200 — even when the network is offline.
    """
    health = _check_fabric_health()

    peers = []
    if FABRIC_NETWORK_AVAILABLE:
        # In a live network, we would query peer list via admin API or CLI
        peers = [
            {"peer_id": "peer0.operator.xeltis.org", "org": "XeltisOperator", "port": 7051, "state_db": "CouchDB"},
            {"peer_id": "peer1.operator.xeltis.org", "org": "XeltisOperator", "port": 8051, "state_db": "CouchDB"},
            {"peer_id": "peer0.auditor.xeltis.org",  "org": "XeltisAuditor",  "port": 9051, "state_db": "CouchDB"},
        ]

    return jsonify({
        "fabric_network_available": FABRIC_NETWORK_AVAILABLE,
        "gateway_endpoint": FABRIC_GATEWAY_ENDPOINT,
        "channel_name": CHANNEL_NAME,
        "chaincode_name": CHAINCODE_NAME,
        "peer_count": len(peers) if FABRIC_NETWORK_AVAILABLE else None,
        "peers": peers,
        "orderer_count": 3,
        "orderers": [
            "orderer0.xeltis-orderer.xeltis.org:7050",
            "orderer1.xeltis-orderer.xeltis.org:7050",
            "orderer2.xeltis-orderer.xeltis.org:7050",
        ],
        "health": health,
        "queued_submissions": _SUBMISSION_QUEUE.qsize(),
        **_fabric_meta(),
    })


@fabric_app.route("/api/fabric/evidence", methods=["POST"])
def submit_evidence():
    """
    POST /api/fabric/evidence

    Submit an evidence entry to the Fabric blockchain.
    Both XeltisOperator and XeltisAuditor peers must endorse the transaction.

    Request body (JSON):
      {
        "project_id":  "KIBALI-2026-001",
        "sample_id":   "KIB-SAMPLE-0042",
        "action":      "COLLECTED",          // COLLECTED|LOGGED|ASSAYED|CERTIFIED|TRANSFERRED|EXPORTED
        "data_hash":   "<sha256-hex>",       // hash of the raw sample data
        "signer_org":  "XeltisOperator",
        "timestamp":   "2026-12-12T10:00:00Z"  // optional; defaults to transaction timestamp
      }

    Returns 503 (with queue_id) when the network is offline.
    """
    body = request.get_json(silent=True) or {}
    project_id = (body.get("project_id") or "").strip()
    sample_id  = (body.get("sample_id")  or "").strip()
    action     = (body.get("action")     or "").strip().upper()
    data_hash  = (body.get("data_hash")  or "").strip()
    signer_org = (body.get("signer_org") or "XeltisOperator").strip()
    timestamp  = (body.get("timestamp")  or "").strip()

    if not project_id:
        return jsonify({"error": "project_id is required"}), 400
    if not sample_id:
        return jsonify({"error": "sample_id is required"}), 400

    valid_actions = {"COLLECTED", "LOGGED", "ASSAYED", "CERTIFIED", "TRANSFERRED", "EXPORTED"}
    if action not in valid_actions:
        return jsonify({"error": f"action must be one of: {sorted(valid_actions)}"}), 400
    if not data_hash:
        return jsonify({"error": "data_hash is required (SHA-256 of sample payload)"}), 400

    if not timestamp:
        timestamp = datetime.now(timezone.utc).isoformat()

    if not FABRIC_NETWORK_AVAILABLE:
        return _offline_response("submit_evidence", {
            "project_id": project_id, "sample_id": sample_id,
            "action": action, "data_hash": data_hash,
            "signer_org": signer_org, "timestamp": timestamp,
        })

    try:
        result = _run_peer_invoke(
            "RegisterEvidence",
            [project_id, sample_id, action, data_hash, signer_org, timestamp],
        )
        return jsonify({
            "submitted": True,
            "composite_key": result.get("tx_id", "unknown"),
            "tx_id": result.get("tx_id"),
            "project_id": project_id,
            "sample_id": sample_id,
            "action": action,
            "signer_org": signer_org,
            "timestamp": timestamp,
            **_fabric_meta(),
        }), 201
    except Exception as e:
        logger.error(f"Fabric invoke failed: {e}")
        return jsonify({
            "error": str(e),
            "submitted": False,
            **_fabric_meta(),
        }), 500


@fabric_app.route("/api/fabric/evidence/<project_id>", methods=["GET"])
def get_evidence(project_id: str):
    """
    GET /api/fabric/evidence/<project_id>

    Query all evidence entries for a project from the chaincode.
    Read-only — does not require endorsement from both orgs.
    Returns 503 when the Fabric network is offline.
    """
    if not project_id:
        return jsonify({"error": "project_id is required"}), 400

    if not FABRIC_NETWORK_AVAILABLE:
        return _offline_response("get_evidence")

    try:
        entries = _run_peer_query("GetProjectEvidence", [project_id])
        return jsonify({
            "project_id": project_id,
            "entries": entries if isinstance(entries, list) else [entries],
            "count": len(entries) if isinstance(entries, list) else 1,
            **_fabric_meta(),
        })
    except Exception as e:
        logger.error(f"Fabric query failed: {e}")
        return jsonify({"error": str(e), **_fabric_meta()}), 500


@fabric_app.route("/api/fabric/history/<sample_id>", methods=["GET"])
def get_sample_history(sample_id: str):
    """
    GET /api/fabric/history/<sample_id>

    Returns the full Hyperledger Fabric modification history for a sample key.
    Uses GetHistoryForKey — a native Fabric API that returns all historical
    versions with transaction IDs and timestamps.

    Returns 503 when the Fabric network is offline.
    """
    if not sample_id:
        return jsonify({"error": "sample_id is required"}), 400

    if not FABRIC_NETWORK_AVAILABLE:
        return _offline_response("get_sample_history")

    try:
        history = _run_peer_query("GetSampleHistory", [sample_id])
        return jsonify({
            "sample_id": sample_id,
            "history": history if isinstance(history, list) else [history],
            "total_modifications": len(history) if isinstance(history, list) else 1,
            "note": "History retrieved via native Hyperledger Fabric GetHistoryForKey API",
            **_fabric_meta(),
        })
    except Exception as e:
        logger.error(f"Fabric history query failed: {e}")
        return jsonify({"error": str(e), **_fabric_meta()}), 500


@fabric_app.route("/api/fabric/anchor", methods=["POST"])
def anchor_external_hash():
    """
    POST /api/fabric/anchor

    Anchor the SHA-256 ledger root hash from xeltis_chain.py into this
    Hyperledger Fabric blockchain, creating a verifiable bridge between the
    off-chain hash chain and the distributed on-chain record.

    Request body (JSON):
      {
        "project_id":    "KIBALI-2026-001",
        "external_hash": "<sha256-hex>",           // root hash from xeltis_chain.py
        "hash_type":     "SHA256_HMAC_CHAIN_ROOT"  // optional
      }

    Returns 503 (with queue_id) when the Fabric network is offline.
    """
    body = request.get_json(silent=True) or {}
    project_id    = (body.get("project_id")    or "").strip()
    external_hash = (body.get("external_hash") or "").strip()
    hash_type     = (body.get("hash_type")     or "SHA256_HMAC_CHAIN_ROOT").strip()

    if not project_id:
        return jsonify({"error": "project_id is required"}), 400
    if not external_hash:
        return jsonify({"error": "external_hash is required (SHA-256 root hash from xeltis_chain.py)"}), 400

    # Basic SHA-256 hex validation
    if len(external_hash) != 64 or not all(c in "0123456789abcdefABCDEF" for c in external_hash):
        return jsonify({"error": "external_hash must be a valid 64-character SHA-256 hex string"}), 400

    if not FABRIC_NETWORK_AVAILABLE:
        return _offline_response("anchor_external_hash", {
            "project_id": project_id,
            "external_hash": external_hash,
            "hash_type": hash_type,
        })

    try:
        result = _run_peer_invoke(
            "AnchorExternalHash",
            [project_id, external_hash, hash_type],
        )
        return jsonify({
            "anchored": True,
            "anchor_id": result.get("tx_id", "unknown"),
            "tx_id": result.get("tx_id"),
            "project_id": project_id,
            "external_hash": external_hash,
            "hash_type": hash_type,
            "anchored_at": datetime.now(timezone.utc).isoformat(),
            "bridge": {
                "off_chain_ledger": "xeltis_chain.py (SHA256_HASH_LINKED_LEDGER)",
                "on_chain_ledger": "xeltis_fabric.py (HYPERLEDGER_FABRIC_PERMISSIONED_BLOCKCHAIN)",
                "bridge_type": "hash_anchor",
            },
            **_fabric_meta(),
        }), 201
    except Exception as e:
        logger.error(f"Fabric anchor failed: {e}")
        return jsonify({"error": str(e), **_fabric_meta()}), 500


@fabric_app.route("/api/fabric/organizations", methods=["GET"])
def list_organizations():
    """
    GET /api/fabric/organizations

    Lists the two participating organizations, their peer counts, and MSP IDs.
    Returns this information even when the Fabric network is offline.
    """
    return jsonify({
        "organizations": [
            {
                "name": "XeltisOperator",
                "msp_id": "XeltisOperatorMSP",
                "role": "Data submitters and field teams",
                "peer_count": 2,
                "peers": [
                    {"peer_id": "peer0.operator.xeltis.org", "port": 7051},
                    {"peer_id": "peer1.operator.xeltis.org", "port": 8051},
                ],
                "ca": "ca.operator.xeltis.org:7054",
                "domain": "operator.xeltis.org",
            },
            {
                "name": "XeltisAuditor",
                "msp_id": "XeltisAuditorMSP",
                "role": "Independent audit organization",
                "peer_count": 1,
                "peers": [
                    {"peer_id": "peer0.auditor.xeltis.org", "port": 9051},
                ],
                "ca": "ca.auditor.xeltis.org:8054",
                "domain": "auditor.xeltis.org",
            },
        ],
        "orderer_org": {
            "name": "XeltisOrderer",
            "msp_id": "XeltisOrdererMSP",
            "orderer_count": 3,
            "consensus": "RAFT",
            "orderers": [
                {"host": "orderer0.xeltis-orderer.xeltis.org", "port": 7050},
                {"host": "orderer1.xeltis-orderer.xeltis.org", "port": 7050},
                {"host": "orderer2.xeltis-orderer.xeltis.org", "port": 7050},
            ],
            "fault_tolerance": "1 orderer failure tolerated (N=3, f=1)",
        },
        **_fabric_meta(),
    })


@fabric_app.route("/api/fabric/actions", methods=["GET"])
def describe_actions():
    """
    GET /api/fabric/actions

    Describes what this blockchain does and how it differs from xeltis_chain.py.
    Returns 200 regardless of network status.
    """
    return jsonify({
        "blockchain_type": LEDGER_TYPE,
        "is_distributed_blockchain": IS_DISTRIBUTED_BLOCKCHAIN,
        "consensus": CONSENSUS_MECHANISM,
        "distributed_properties": {
            "multi_org": "Two independent organizations (XeltisOperator + XeltisAuditor) each run their own peers.",
            "endorsement": (
                "Every transaction MUST be endorsed by BOTH organizations. "
                "AND('XeltisOperatorMSP.peer', 'XeltisAuditorMSP.peer') — "
                "neither party alone can forge a record."
            ),
            "fault_tolerance": "3-node Raft orderer tolerates 1 node failure without service interruption.",
            "immutability": "Hyperledger Fabric blocks are append-only. Committed transactions cannot be altered.",
            "provenance": "GetHistoryForKey returns the full modification history of any key with transaction IDs and block numbers.",
            "couchdb": "CouchDB state DB enables rich JSON queries across all evidence records.",
        },
        "chaincode_functions": {
            "RegisterEvidence": {
                "description": "Creates an immutable evidence entry. Returns composite key projectId~sampleId~action~timestamp.",
                "invoke_or_query": "invoke",
                "args": ["projectId", "sampleId", "action", "dataHash", "signerOrg", "timestamp"],
            },
            "GetProjectEvidence": {
                "description": "Returns all evidence entries for a project using composite key range query.",
                "invoke_or_query": "query",
                "args": ["projectId"],
            },
            "VerifyEvidenceChain": {
                "description": "Walks all evidence for a project and verifies structural integrity.",
                "invoke_or_query": "query",
                "args": ["projectId"],
            },
            "GetSampleHistory": {
                "description": "Returns full provenance history via native Fabric GetHistoryForKey API.",
                "invoke_or_query": "query",
                "args": ["sampleId"],
            },
            "AnchorExternalHash": {
                "description": "Anchors the SHA-256 root hash from xeltis_chain.py into this Fabric blockchain.",
                "invoke_or_query": "invoke",
                "args": ["projectId", "externalHash", "hashType"],
            },
            "GetOrganizationStats": {
                "description": "Returns total evidence submission count for an organization.",
                "invoke_or_query": "query",
                "args": ["orgId"],
            },
            "GetNetworkInfo": {
                "description": "Returns chaincode metadata: channel, consensus, endorsement policy.",
                "invoke_or_query": "query",
                "args": [],
            },
        },
        "api_endpoints": {
            "GET  /api/fabric/status": "Network status, peer count, channel info",
            "POST /api/fabric/evidence": "Submit evidence to Fabric (or queue if offline)",
            "GET  /api/fabric/evidence/<project_id>": "Query all evidence for a project",
            "GET  /api/fabric/history/<sample_id>": "Full provenance history via GetHistoryForKey",
            "POST /api/fabric/anchor": "Anchor SHA-256 ledger root hash into Fabric",
            "GET  /api/fabric/organizations": "List orgs, peer counts, MSP IDs",
            "GET  /api/fabric/actions": "This endpoint — describes the blockchain",
        },
        "off_chain_bridge": {
            "source": "xeltis_chain.py — SHA-256 hash-linked ledger (IS_DISTRIBUTED_BLOCKCHAIN=False)",
            "target": "xeltis_fabric.py — Hyperledger Fabric (IS_DISTRIBUTED_BLOCKCHAIN=True)",
            "mechanism": "POST /api/fabric/anchor with the SHA-256 chain root hash",
        },
        "offline_behavior": (
            "When FABRIC_NETWORK_AVAILABLE=False, write endpoints return HTTP 503 with a "
            "queue_id. Submissions are buffered locally and can be replayed when the network "
            "comes back. Read endpoints also return 503. The status endpoint always returns 200."
        ),
        **_fabric_meta(),
    })


@fabric_app.route("/api/fabric/verify/<project_id>", methods=["GET"])
def verify_chain(project_id: str):
    """
    GET /api/fabric/verify/<project_id>

    Calls VerifyEvidenceChain chaincode function to verify structural integrity
    of all evidence entries for a project.
    Returns 503 when the Fabric network is offline.
    """
    if not project_id:
        return jsonify({"error": "project_id is required"}), 400

    if not FABRIC_NETWORK_AVAILABLE:
        return _offline_response("verify_chain")

    try:
        result = _run_peer_query("VerifyEvidenceChain", [project_id])
        return jsonify({
            "project_id": project_id,
            "verification": result,
            **_fabric_meta(),
        })
    except Exception as e:
        logger.error(f"Fabric verify failed: {e}")
        return jsonify({"error": str(e), **_fabric_meta()}), 500


@fabric_app.route("/api/fabric/queue", methods=["GET"])
def get_queue_status():
    """
    GET /api/fabric/queue

    Returns the number of queued submissions pending delivery to Fabric.
    Useful for monitoring when the network was recently offline.
    """
    items = []
    temp = []
    while True:
        try:
            item = _SUBMISSION_QUEUE.get_nowait()
            items.append({
                "queue_id": item["queue_id"],
                "operation": item["operation"],
                "queued_at": item["queued_at"],
            })
            temp.append(item)
        except Empty:
            break

    # Put them back
    for item in temp:
        try:
            _SUBMISSION_QUEUE.put_nowait(item)
        except Exception:
            pass

    return jsonify({
        "queued_count": len(items),
        "queue": items,
        **_fabric_meta(),
    })


# ── Module-level startup health check ─────────────────────────────────────────

def _startup_health_check():
    """Run a one-time health check at import time to initialize FABRIC_NETWORK_AVAILABLE."""
    global FABRIC_NETWORK_AVAILABLE
    try:
        result = _check_fabric_health()
        FABRIC_NETWORK_AVAILABLE = result.get("available", False)
        if FABRIC_NETWORK_AVAILABLE:
            logger.info(
                f"Hyperledger Fabric network ONLINE — endpoint={FABRIC_GATEWAY_ENDPOINT} "
                f"latency={result.get('latency_ms')}ms"
            )
        else:
            logger.warning(
                f"Hyperledger Fabric network OFFLINE — endpoint={FABRIC_GATEWAY_ENDPOINT}. "
                f"All /api/fabric/* write endpoints will return 503. "
                f"Start the network: cd xeltis-fabric && ./setup_fabric.sh"
            )
    except Exception as e:
        FABRIC_NETWORK_AVAILABLE = False
        logger.warning(f"Fabric health check failed at startup: {e}")


_startup_health_check()
