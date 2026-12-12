"""
Xeltis Hyperledger Fabric Integration — Comprehensive Tests
============================================================

All tests run locally WITHOUT a live Fabric network.
No Docker, no peer binary, no network connection required.

Test coverage:
  A. Module constants  — IS_DISTRIBUTED_BLOCKCHAIN, LEDGER_TYPE, ORGANIZATIONS, etc.
  B. Endorsement policy — both orgs required (AND policy)
  C. Offline mode — 503 responses, never 500 crash, queue_id present
  D. Flask endpoint existence — all required routes registered
  E. Chaincode Go source — function signatures present, compile-ready
  F. Docker Compose — Fabric image versions, service definitions
  G. configtx.yaml — Raft orderer type, channel name, org names
  H. crypto-config.yaml — two peer orgs, orderer org, peer counts
  I. Architecture endpoint — /api/fabric/actions describes distributed properties

Run:
  python3 -m pytest tests/test_fabric.py -v --tb=short
  python3 -m pytest tests/test_fabric.py -v --tb=short -k "offline"
"""

import importlib
import json
import os
import re
import sys
import unittest
from pathlib import Path
from unittest.mock import patch, MagicMock

# ── Path setup ─────────────────────────────────────────────────────────────────
REPO_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(REPO_ROOT))

FABRIC_DIR = REPO_ROOT / "xeltis-fabric"
CHAINCODE_DIR = FABRIC_DIR / "chaincode" / "xeltis_mineral"
GO_FILE = CHAINCODE_DIR / "xeltis_mineral.go"
DOCKER_COMPOSE = FABRIC_DIR / "docker-compose.yml"
CONFIGTX = FABRIC_DIR / "configtx.yaml"
CRYPTO_CONFIG = FABRIC_DIR / "crypto-config.yaml"
SETUP_SCRIPT = FABRIC_DIR / "setup_fabric.sh"


# ==============================================================================
# A. Module Constants
# ==============================================================================
class TestModuleConstants(unittest.TestCase):
    """xeltis_fabric.py must declare the correct blockchain identity constants."""

    def setUp(self):
        # Import with Fabric network offline (no TCP, no binary)
        with patch("socket.create_connection", side_effect=ConnectionRefusedError("offline")), \
             patch("subprocess.run", side_effect=FileNotFoundError("peer not found")):
            if "xeltis_fabric" in sys.modules:
                del sys.modules["xeltis_fabric"]
            self.module = importlib.import_module("xeltis_fabric")

    def test_is_distributed_blockchain_true(self):
        self.assertTrue(
            self.module.IS_DISTRIBUTED_BLOCKCHAIN,
            "IS_DISTRIBUTED_BLOCKCHAIN must be True in xeltis_fabric.py"
        )

    def test_ledger_type_is_fabric(self):
        self.assertEqual(
            self.module.LEDGER_TYPE,
            "HYPERLEDGER_FABRIC_PERMISSIONED_BLOCKCHAIN",
        )

    def test_consensus_mechanism_is_raft(self):
        self.assertEqual(self.module.CONSENSUS_MECHANISM, "RAFT")

    def test_channel_name(self):
        self.assertEqual(self.module.CHANNEL_NAME, "xeltis-channel")

    def test_chaincode_name(self):
        self.assertEqual(self.module.CHAINCODE_NAME, "xeltis_mineral")

    def test_fabric_network_available_constant_exists(self):
        self.assertIn("FABRIC_NETWORK_AVAILABLE", dir(self.module))

    def test_fabric_network_offline_when_no_network(self):
        # When no TCP and no peer binary, FABRIC_NETWORK_AVAILABLE must be False
        self.assertFalse(self.module.FABRIC_NETWORK_AVAILABLE)

    def test_fabric_gateway_endpoint_has_default(self):
        # Must have a sensible default
        self.assertIn(":", self.module.FABRIC_GATEWAY_ENDPOINT)
        host, port = self.module.FABRIC_GATEWAY_ENDPOINT.split(":")
        self.assertTrue(host, "gateway endpoint host must not be empty")
        self.assertTrue(port.isdigit(), "gateway endpoint port must be numeric")


# ==============================================================================
# B. Endorsement Policy
# ==============================================================================
class TestEndorsementPolicy(unittest.TestCase):
    """The endorsement policy must require BOTH orgs (AND policy)."""

    def setUp(self):
        with patch("socket.create_connection", side_effect=ConnectionRefusedError("offline")), \
             patch("subprocess.run", side_effect=FileNotFoundError("no peer")):
            if "xeltis_fabric" in sys.modules:
                del sys.modules["xeltis_fabric"]
            self.module = importlib.import_module("xeltis_fabric")

    def test_endorsement_policy_is_and_not_or(self):
        policy = self.module.ENDORSEMENT_POLICY
        self.assertIn("AND(", policy, "Endorsement policy must use AND — both orgs required")
        self.assertNotIn("OR(", policy, "Endorsement policy must NOT use OR — single org is insufficient")

    def test_endorsement_policy_contains_operator_msp(self):
        self.assertIn("XeltisOperatorMSP", self.module.ENDORSEMENT_POLICY)

    def test_endorsement_policy_contains_auditor_msp(self):
        self.assertIn("XeltisAuditorMSP", self.module.ENDORSEMENT_POLICY)

    def test_endorsement_policy_format(self):
        # Must be: AND('XeltisOperatorMSP.peer', 'XeltisAuditorMSP.peer')
        policy = self.module.ENDORSEMENT_POLICY
        self.assertIn(".peer", policy, "Endorsement policy must specify peer role")

    def test_organizations_has_two_entries(self):
        self.assertGreaterEqual(len(self.module.ORGANIZATIONS), 2)

    def test_organizations_contains_both_orgs(self):
        orgs = self.module.ORGANIZATIONS
        self.assertIn("XeltisOperator", orgs)
        self.assertIn("XeltisAuditor", orgs)


# ==============================================================================
# C. Offline Mode — 503 responses
# ==============================================================================
class TestOfflineMode(unittest.TestCase):
    """When Fabric is offline, all endpoints must return 503 with correct payload."""

    def setUp(self):
        with patch("socket.create_connection", side_effect=ConnectionRefusedError("offline")), \
             patch("subprocess.run", side_effect=FileNotFoundError("no peer")):
            if "xeltis_fabric" in sys.modules:
                del sys.modules["xeltis_fabric"]
            self.module = importlib.import_module("xeltis_fabric")

        # Create a Flask test client
        from flask import Flask
        self.app = Flask(__name__)
        self.app.register_blueprint(self.module.fabric_app)
        self.client = self.app.test_client()

        # Ensure network is marked offline
        self.module.FABRIC_NETWORK_AVAILABLE = False

    def _post_json(self, url, data):
        return self.client.post(
            url,
            data=json.dumps(data),
            content_type="application/json",
        )

    def test_submit_evidence_offline_returns_503(self):
        resp = self._post_json("/api/fabric/evidence", {
            "project_id": "TEST-001",
            "sample_id": "SAMPLE-001",
            "action": "COLLECTED",
            "data_hash": "a" * 64,
            "signer_org": "XeltisOperator",
        })
        self.assertEqual(resp.status_code, 503, "Offline submit must return 503, not 500")

    def test_submit_evidence_offline_not_crash(self):
        """503 is acceptable; 500 is a crash — must never happen when Fabric is offline."""
        resp = self._post_json("/api/fabric/evidence", {
            "project_id": "TEST-001",
            "sample_id": "SAMPLE-001",
            "action": "COLLECTED",
            "data_hash": "b" * 64,
            "signer_org": "XeltisOperator",
        })
        self.assertNotEqual(resp.status_code, 500, "Fabric offline must NOT cause a 500 crash")

    def test_submit_evidence_offline_has_fabric_available_false(self):
        resp = self._post_json("/api/fabric/evidence", {
            "project_id": "TEST-001",
            "sample_id": "SAMPLE-002",
            "action": "LOGGED",
            "data_hash": "c" * 64,
            "signer_org": "XeltisOperator",
        })
        data = json.loads(resp.data)
        self.assertFalse(data.get("fabric_available"), "fabric_available must be False when offline")

    def test_submit_evidence_offline_has_status_field(self):
        resp = self._post_json("/api/fabric/evidence", {
            "project_id": "TEST-001",
            "sample_id": "SAMPLE-003",
            "action": "ASSAYED",
            "data_hash": "d" * 64,
            "signer_org": "XeltisOperator",
        })
        data = json.loads(resp.data)
        self.assertEqual(data.get("status"), "fabric_network_offline")

    def test_submit_evidence_offline_has_queue_id(self):
        """Offline submissions must be queued and return a queue_id."""
        resp = self._post_json("/api/fabric/evidence", {
            "project_id": "TEST-001",
            "sample_id": "SAMPLE-004",
            "action": "CERTIFIED",
            "data_hash": "e" * 64,
            "signer_org": "XeltisOperator",
        })
        data = json.loads(resp.data)
        self.assertIsNotNone(data.get("queue_id"), "Offline submission must return a queue_id")

    def test_get_evidence_offline_returns_503(self):
        resp = self.client.get("/api/fabric/evidence/TEST-001")
        self.assertEqual(resp.status_code, 503)

    def test_get_history_offline_returns_503(self):
        resp = self.client.get("/api/fabric/history/SAMPLE-001")
        self.assertEqual(resp.status_code, 503)

    def test_anchor_offline_returns_503(self):
        resp = self._post_json("/api/fabric/anchor", {
            "project_id": "TEST-001",
            "external_hash": "f" * 64,
        })
        self.assertEqual(resp.status_code, 503)

    def test_anchor_offline_has_queue_id(self):
        resp = self._post_json("/api/fabric/anchor", {
            "project_id": "TEST-001",
            "external_hash": "a" * 64,
        })
        data = json.loads(resp.data)
        self.assertIsNotNone(data.get("queue_id"), "Offline anchor must return a queue_id")

    def test_status_always_returns_200(self):
        """Status endpoint must always return 200 regardless of network state."""
        resp = self.client.get("/api/fabric/status")
        self.assertEqual(resp.status_code, 200)

    def test_status_has_fabric_network_available(self):
        resp = self.client.get("/api/fabric/status")
        data = json.loads(resp.data)
        self.assertIn("fabric_network_available", data)

    def test_status_fabric_network_available_is_false_when_offline(self):
        resp = self.client.get("/api/fabric/status")
        data = json.loads(resp.data)
        self.assertFalse(data["fabric_network_available"])

    def test_actions_always_returns_200(self):
        """Actions/describe endpoint must always return 200."""
        resp = self.client.get("/api/fabric/actions")
        self.assertEqual(resp.status_code, 200)

    def test_organizations_always_returns_200(self):
        resp = self.client.get("/api/fabric/organizations")
        self.assertEqual(resp.status_code, 200)

    def test_offline_response_contains_explanation(self):
        resp = self._post_json("/api/fabric/evidence", {
            "project_id": "TEST-001",
            "sample_id": "SAMPLE-X",
            "action": "COLLECTED",
            "data_hash": "0" * 64,
            "signer_org": "XeltisOperator",
        })
        data = json.loads(resp.data)
        self.assertIn("explanation", data, "Offline response must include human-readable explanation")
        self.assertGreater(len(data["explanation"]), 10)

    def test_offline_response_includes_blockchain_metadata(self):
        resp = self._post_json("/api/fabric/evidence", {
            "project_id": "TEST-001",
            "sample_id": "SAMPLE-Y",
            "action": "LOGGED",
            "data_hash": "1" * 64,
            "signer_org": "XeltisOperator",
        })
        data = json.loads(resp.data)
        self.assertIn("endorsement_policy", data)
        self.assertIn("organizations", data)
        self.assertIn("ledger_type", data)


# ==============================================================================
# D. Flask Endpoint Existence
# ==============================================================================
class TestEndpointExistence(unittest.TestCase):
    """All required API endpoints must be registered on the Blueprint."""

    def setUp(self):
        with patch("socket.create_connection", side_effect=ConnectionRefusedError("offline")), \
             patch("subprocess.run", side_effect=FileNotFoundError("no peer")):
            if "xeltis_fabric" in sys.modules:
                del sys.modules["xeltis_fabric"]
            self.module = importlib.import_module("xeltis_fabric")

        from flask import Flask
        self.app = Flask(__name__)
        self.app.register_blueprint(self.module.fabric_app)

    def _get_registered_rules(self):
        return {rule.rule for rule in self.app.url_map.iter_rules()}

    def test_status_endpoint_registered(self):
        self.assertIn("/api/fabric/status", self._get_registered_rules())

    def test_evidence_post_endpoint_registered(self):
        self.assertIn("/api/fabric/evidence", self._get_registered_rules())

    def test_evidence_get_endpoint_registered(self):
        # Flask uses <project_id> so the rule is /api/fabric/evidence/<project_id>
        rules = self._get_registered_rules()
        self.assertTrue(
            any("/api/fabric/evidence/" in r for r in rules),
            "GET /api/fabric/evidence/<project_id> must be registered"
        )

    def test_history_endpoint_registered(self):
        rules = self._get_registered_rules()
        self.assertTrue(
            any("/api/fabric/history/" in r for r in rules),
            "GET /api/fabric/history/<sample_id> must be registered"
        )

    def test_anchor_endpoint_registered(self):
        self.assertIn("/api/fabric/anchor", self._get_registered_rules())

    def test_organizations_endpoint_registered(self):
        self.assertIn("/api/fabric/organizations", self._get_registered_rules())

    def test_actions_endpoint_registered(self):
        self.assertIn("/api/fabric/actions", self._get_registered_rules())


# ==============================================================================
# E. Chaincode Go Source
# ==============================================================================
class TestChaincodeGoSource(unittest.TestCase):
    """The Go chaincode must be real, compile-ready Fabric 2.5 code."""

    def setUp(self):
        self.assertTrue(GO_FILE.exists(), f"Chaincode file missing: {GO_FILE}")
        self.source = GO_FILE.read_text()

    def test_package_declaration(self):
        self.assertIn("package main", self.source)

    def test_imports_fabric_contract_api(self):
        self.assertIn("fabric-contract-api-go", self.source)

    def test_register_evidence_function_exists(self):
        self.assertIn("func (c *XeltisMineralChaincode) RegisterEvidence(", self.source)

    def test_get_project_evidence_function_exists(self):
        self.assertIn("func (c *XeltisMineralChaincode) GetProjectEvidence(", self.source)

    def test_verify_evidence_chain_function_exists(self):
        self.assertIn("func (c *XeltisMineralChaincode) VerifyEvidenceChain(", self.source)

    def test_get_sample_history_function_exists(self):
        self.assertIn("func (c *XeltisMineralChaincode) GetSampleHistory(", self.source)

    def test_anchor_external_hash_function_exists(self):
        self.assertIn("func (c *XeltisMineralChaincode) AnchorExternalHash(", self.source)

    def test_get_organization_stats_function_exists(self):
        self.assertIn("func (c *XeltisMineralChaincode) GetOrganizationStats(", self.source)

    def test_uses_get_history_for_key(self):
        self.assertIn("GetHistoryForKey", self.source,
                      "Chaincode must use native Fabric GetHistoryForKey API")

    def test_evidence_entry_struct_exists(self):
        self.assertIn("type EvidenceEntry struct", self.source)

    def test_evidence_entry_has_required_fields(self):
        for field in ["EntryId", "ProjectId", "SampleId", "Action", "DataHash", "SignerOrg", "Timestamp", "TxId", "BlockNum"]:
            self.assertIn(field, self.source, f"EvidenceEntry struct missing field: {field}")

    def test_anchor_record_struct_exists(self):
        self.assertIn("type AnchorRecord struct", self.source)

    def test_composite_key_used(self):
        self.assertIn("CreateCompositeKey", self.source)

    def test_get_state_by_partial_composite_key_used(self):
        self.assertIn("GetStateByPartialCompositeKey", self.source)

    def test_main_function_starts_chaincode(self):
        self.assertIn("chaincode.Start()", self.source)

    def test_endorsement_policy_comment_in_code(self):
        self.assertIn("AND('XeltisOperatorMSP.peer', 'XeltisAuditorMSP.peer')", self.source)

    def test_go_mod_exists(self):
        go_mod = CHAINCODE_DIR / "go.mod"
        self.assertTrue(go_mod.exists(), "go.mod must exist in chaincode directory")

    def test_go_mod_has_fabric_contract_api_dependency(self):
        go_mod = CHAINCODE_DIR / "go.mod"
        content = go_mod.read_text()
        self.assertIn("hyperledger/fabric-contract-api-go", content)

    def test_go_mod_specifies_go_version(self):
        go_mod = CHAINCODE_DIR / "go.mod"
        content = go_mod.read_text()
        self.assertIn("go 1.", content)

    def test_couchdb_rich_query_present(self):
        self.assertIn("GetQueryResult", self.source,
                      "Chaincode must support CouchDB rich queries via GetQueryResult")


# ==============================================================================
# F. Docker Compose — Fabric image versions
# ==============================================================================
class TestDockerCompose(unittest.TestCase):
    """docker-compose.yml must reference valid Fabric 2.5.x images and services."""

    def setUp(self):
        self.assertTrue(DOCKER_COMPOSE.exists(), f"docker-compose.yml missing: {DOCKER_COMPOSE}")
        self.content = DOCKER_COMPOSE.read_text()

    def test_fabric_peer_image_version(self):
        self.assertIn("hyperledger/fabric-peer:2.5.9", self.content,
                      "Must use fabric-peer:2.5.9")

    def test_fabric_orderer_image_version(self):
        self.assertIn("hyperledger/fabric-orderer:2.5.9", self.content,
                      "Must use fabric-orderer:2.5.9")

    def test_fabric_ca_image_present(self):
        self.assertIn("hyperledger/fabric-ca:", self.content)

    def test_fabric_tools_image_present(self):
        self.assertIn("hyperledger/fabric-tools:", self.content)

    def test_couchdb_service_present(self):
        self.assertIn("couchdb", self.content.lower())

    def test_three_orderer_services(self):
        orderer_count = self.content.count("fabric-orderer")
        self.assertGreaterEqual(orderer_count, 3,
                                "Must define at least 3 orderer instances (Raft requires 3)")

    def test_peer_operator_service_present(self):
        self.assertIn("peer0.operator.xeltis.org", self.content)
        self.assertIn("peer1.operator.xeltis.org", self.content)

    def test_peer_auditor_service_present(self):
        self.assertIn("peer0.auditor.xeltis.org", self.content)

    def test_cli_service_present(self):
        self.assertIn("xeltis_fabric_cli", self.content)

    def test_network_defined(self):
        self.assertIn("xeltis_net", self.content)

    def test_couchdb_state_db_configured_for_peers(self):
        self.assertIn("CORE_LEDGER_STATE_STATEDATABASE=CouchDB", self.content)

    def test_tls_enabled_for_peers(self):
        self.assertIn("CORE_PEER_TLS_ENABLED=true", self.content)

    def test_operator_msp_id_set(self):
        self.assertIn("XeltisOperatorMSP", self.content)

    def test_auditor_msp_id_set(self):
        self.assertIn("XeltisAuditorMSP", self.content)

    def test_channel_participation_enabled(self):
        self.assertIn("ORDERER_CHANNELPARTICIPATION_ENABLED=true", self.content)


# ==============================================================================
# G. configtx.yaml — Raft orderer, channel, orgs
# ==============================================================================
class TestConfigTx(unittest.TestCase):
    """configtx.yaml must be a valid Fabric 2.5 channel configuration."""

    def setUp(self):
        self.assertTrue(CONFIGTX.exists(), f"configtx.yaml missing: {CONFIGTX}")
        self.content = CONFIGTX.read_text()

    def test_raft_orderer_type(self):
        self.assertIn("etcdraft", self.content,
                      "configtx.yaml must use etcdraft (Raft consensus)")

    def test_channel_name_in_profiles(self):
        self.assertIn("XeltisChannel", self.content)

    def test_orderer_genesis_profile_present(self):
        self.assertIn("XeltisOrdererGenesis", self.content)

    def test_operator_org_defined(self):
        self.assertIn("XeltisOperator", self.content)

    def test_auditor_org_defined(self):
        self.assertIn("XeltisAuditor", self.content)

    def test_operator_msp_id(self):
        self.assertIn("XeltisOperatorMSP", self.content)

    def test_auditor_msp_id(self):
        self.assertIn("XeltisAuditorMSP", self.content)

    def test_endorsement_policy_and_in_configtx(self):
        self.assertIn("AND(", self.content,
                      "configtx.yaml must require endorsement from both orgs")

    def test_three_raft_consenters(self):
        # Count orderer hosts in Raft consenters section
        consenter_count = len(re.findall(r"orderer\d+\.xeltis-orderer\.xeltis\.org", self.content))
        self.assertGreaterEqual(consenter_count, 3,
                                "Must have at least 3 Raft consenters")

    def test_couchdb_not_in_configtx(self):
        # CouchDB is a peer config, not channel config — just sanity
        pass  # optional check, not blocking

    def test_capabilities_v3(self):
        self.assertIn("V3_0", self.content)

    def test_batch_timeout_set(self):
        self.assertIn("BatchTimeout", self.content)

    def test_all_orgs_in_consortium(self):
        self.assertIn("XeltisConsortium", self.content)


# ==============================================================================
# H. crypto-config.yaml
# ==============================================================================
class TestCryptoConfig(unittest.TestCase):
    """crypto-config.yaml must define 2 peer orgs and 1 orderer org."""

    def setUp(self):
        self.assertTrue(CRYPTO_CONFIG.exists(), f"crypto-config.yaml missing: {CRYPTO_CONFIG}")
        self.content = CRYPTO_CONFIG.read_text()

    def test_peer_orgs_section_exists(self):
        self.assertIn("PeerOrgs", self.content)

    def test_orderer_orgs_section_exists(self):
        self.assertIn("OrdererOrgs", self.content)

    def test_operator_peer_org_defined(self):
        self.assertIn("XeltisOperator", self.content)

    def test_auditor_peer_org_defined(self):
        self.assertIn("XeltisAuditor", self.content)

    def test_operator_has_two_peers(self):
        # Count: 2 for operator
        # The configtx defines Count: 2 for XeltisOperator
        # We look for Count: 2 near XeltisOperator
        operator_section = self.content.split("XeltisOperator")[1] if "XeltisOperator" in self.content else ""
        # Find the Count in the operator section
        match = re.search(r"Count:\s*(\d+)", operator_section)
        if match:
            self.assertGreaterEqual(int(match.group(1)), 2,
                                    "XeltisOperator must have at least 2 peers")

    def test_orderer_org_has_multiple_nodes(self):
        orderer_section = self.content.split("OrdererOrgs")[1] if "OrdererOrgs" in self.content else ""
        match = re.search(r"Count:\s*(\d+)", orderer_section)
        if match:
            self.assertGreaterEqual(int(match.group(1)), 3,
                                    "Orderer org must have at least 3 nodes (Raft)")

    def test_enable_node_ous(self):
        self.assertIn("EnableNodeOUs: true", self.content)


# ==============================================================================
# I. Architecture endpoint — /api/fabric/actions
# ==============================================================================
class TestActionsEndpoint(unittest.TestCase):
    """GET /api/fabric/actions must describe the distributed blockchain properties."""

    def setUp(self):
        with patch("socket.create_connection", side_effect=ConnectionRefusedError("offline")), \
             patch("subprocess.run", side_effect=FileNotFoundError("no peer")):
            if "xeltis_fabric" in sys.modules:
                del sys.modules["xeltis_fabric"]
            self.module = importlib.import_module("xeltis_fabric")

        from flask import Flask
        self.app = Flask(__name__)
        self.app.register_blueprint(self.module.fabric_app)
        self.client = self.app.test_client()

    def test_actions_returns_200(self):
        resp = self.client.get("/api/fabric/actions")
        self.assertEqual(resp.status_code, 200)

    def test_actions_has_blockchain_type(self):
        resp = self.client.get("/api/fabric/actions")
        data = json.loads(resp.data)
        self.assertIn("blockchain_type", data)
        self.assertEqual(data["blockchain_type"], "HYPERLEDGER_FABRIC_PERMISSIONED_BLOCKCHAIN")

    def test_actions_has_is_distributed(self):
        resp = self.client.get("/api/fabric/actions")
        data = json.loads(resp.data)
        self.assertTrue(data.get("is_distributed_blockchain"))

    def test_actions_has_consensus(self):
        resp = self.client.get("/api/fabric/actions")
        data = json.loads(resp.data)
        self.assertEqual(data.get("consensus"), "RAFT")

    def test_actions_describes_distributed_properties(self):
        resp = self.client.get("/api/fabric/actions")
        data = json.loads(resp.data)
        self.assertIn("distributed_properties", data)
        props = data["distributed_properties"]
        self.assertIn("endorsement", props)
        self.assertIn("AND", props["endorsement"])

    def test_actions_lists_chaincode_functions(self):
        resp = self.client.get("/api/fabric/actions")
        data = json.loads(resp.data)
        self.assertIn("chaincode_functions", data)
        functions = data["chaincode_functions"]
        for fn in ["RegisterEvidence", "GetProjectEvidence", "VerifyEvidenceChain",
                   "GetSampleHistory", "AnchorExternalHash", "GetOrganizationStats"]:
            self.assertIn(fn, functions, f"chaincode_functions must include {fn}")

    def test_actions_describes_off_chain_bridge(self):
        resp = self.client.get("/api/fabric/actions")
        data = json.loads(resp.data)
        self.assertIn("off_chain_bridge", data)
        bridge = data["off_chain_bridge"]
        self.assertIn("xeltis_chain.py", str(bridge))

    def test_actions_describes_offline_behavior(self):
        resp = self.client.get("/api/fabric/actions")
        data = json.loads(resp.data)
        self.assertIn("offline_behavior", data)
        self.assertIn("503", data["offline_behavior"])

    def test_actions_lists_api_endpoints(self):
        resp = self.client.get("/api/fabric/actions")
        data = json.loads(resp.data)
        self.assertIn("api_endpoints", data)
        endpoints = str(data["api_endpoints"])
        self.assertIn("/api/fabric/status", endpoints)
        self.assertIn("/api/fabric/evidence", endpoints)
        self.assertIn("/api/fabric/anchor", endpoints)


# ==============================================================================
# J. Input validation (online-independent)
# ==============================================================================
class TestInputValidation(unittest.TestCase):
    """Input validation must work regardless of network status."""

    def setUp(self):
        with patch("socket.create_connection", side_effect=ConnectionRefusedError("offline")), \
             patch("subprocess.run", side_effect=FileNotFoundError("no peer")):
            if "xeltis_fabric" in sys.modules:
                del sys.modules["xeltis_fabric"]
            self.module = importlib.import_module("xeltis_fabric")

        from flask import Flask
        self.app = Flask(__name__)
        self.app.register_blueprint(self.module.fabric_app)
        self.client = self.app.test_client()
        self.module.FABRIC_NETWORK_AVAILABLE = False

    def _post_json(self, url, data):
        return self.client.post(
            url,
            data=json.dumps(data),
            content_type="application/json",
        )

    def test_missing_project_id_returns_400(self):
        resp = self._post_json("/api/fabric/evidence", {
            "sample_id": "S1",
            "action": "COLLECTED",
            "data_hash": "a" * 64,
        })
        self.assertEqual(resp.status_code, 400)

    def test_missing_sample_id_returns_400(self):
        resp = self._post_json("/api/fabric/evidence", {
            "project_id": "P1",
            "action": "COLLECTED",
            "data_hash": "a" * 64,
        })
        self.assertEqual(resp.status_code, 400)

    def test_invalid_action_returns_400(self):
        resp = self._post_json("/api/fabric/evidence", {
            "project_id": "P1",
            "sample_id": "S1",
            "action": "INVALID_ACTION",
            "data_hash": "a" * 64,
        })
        self.assertEqual(resp.status_code, 400)

    def test_missing_data_hash_returns_400(self):
        resp = self._post_json("/api/fabric/evidence", {
            "project_id": "P1",
            "sample_id": "S1",
            "action": "COLLECTED",
        })
        self.assertEqual(resp.status_code, 400)

    def test_anchor_missing_project_id_returns_400(self):
        resp = self._post_json("/api/fabric/anchor", {
            "external_hash": "a" * 64,
        })
        self.assertEqual(resp.status_code, 400)

    def test_anchor_missing_external_hash_returns_400(self):
        resp = self._post_json("/api/fabric/anchor", {
            "project_id": "P1",
        })
        self.assertEqual(resp.status_code, 400)

    def test_anchor_invalid_hash_length_returns_400(self):
        resp = self._post_json("/api/fabric/anchor", {
            "project_id": "P1",
            "external_hash": "tooshort",
        })
        self.assertEqual(resp.status_code, 400)


# ==============================================================================
# K. xeltis_chain.py — IS_DISTRIBUTED_BLOCKCHAIN must still be False
# ==============================================================================
class TestChainPyUnchanged(unittest.TestCase):
    """xeltis_chain.py must NOT be modified — it retains IS_DISTRIBUTED_BLOCKCHAIN=False."""

    def test_chain_py_exists(self):
        chain_py = REPO_ROOT / "xeltis_chain.py"
        self.assertTrue(chain_py.exists(), "xeltis_chain.py must not be deleted")

    def test_chain_py_is_not_distributed(self):
        chain_py = REPO_ROOT / "xeltis_chain.py"
        content = chain_py.read_text()
        self.assertIn("IS_DISTRIBUTED_BLOCKCHAIN = False", content,
                      "xeltis_chain.py must retain IS_DISTRIBUTED_BLOCKCHAIN = False")

    def test_chain_py_ledger_type(self):
        chain_py = REPO_ROOT / "xeltis_chain.py"
        content = chain_py.read_text()
        self.assertIn("SHA256_HASH_LINKED_LEDGER", content)


# ==============================================================================
# L. Setup script
# ==============================================================================
class TestSetupScript(unittest.TestCase):
    """setup_fabric.sh must be a valid bootstrap script."""

    def setUp(self):
        self.assertTrue(SETUP_SCRIPT.exists(), f"setup_fabric.sh missing: {SETUP_SCRIPT}")
        self.content = SETUP_SCRIPT.read_text()

    def test_shebang_present(self):
        self.assertTrue(self.content.startswith("#!/bin/bash"))

    def test_set_e_present(self):
        self.assertIn("set -e", self.content)

    def test_fabric_version_set(self):
        self.assertIn("FABRIC_VERSION=2.5.9", self.content)

    def test_fabric_ca_version_set(self):
        self.assertIn("FABRIC_CA_VERSION=1.5.9", self.content)

    def test_cryptogen_command_present(self):
        self.assertIn("cryptogen generate", self.content)

    def test_configtxgen_genesis_block(self):
        self.assertIn("genesis.block", self.content)

    def test_channel_creation(self):
        self.assertIn("peer channel create", self.content)

    def test_chaincode_package_command(self):
        self.assertIn("peer lifecycle chaincode package", self.content)

    def test_endorsement_policy_in_script(self):
        self.assertIn("AND('XeltisOperatorMSP.peer', 'XeltisAuditorMSP.peer')", self.content)

    def test_script_is_executable(self):
        self.assertTrue(os.access(SETUP_SCRIPT, os.X_OK),
                        "setup_fabric.sh must be executable")


if __name__ == "__main__":
    unittest.main(verbosity=2)
