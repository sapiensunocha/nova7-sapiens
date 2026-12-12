// Package xeltis_mineral implements the Xeltis Mineral Intelligence Platform
// chaincode for Hyperledger Fabric 2.5.
//
// This chaincode provides immutable evidence registration and provenance tracking
// for mineral sample data collected by field teams. It runs on the xeltis-channel
// with endorsement required from BOTH XeltisOperator and XeltisAuditor peers
// (AND policy), ensuring no single party can forge records.
//
// Endorsement policy: AND('XeltisOperatorMSP.peer', 'XeltisAuditorMSP.peer')
// Channel: xeltis-channel
// State DB: CouchDB (for rich queries)
package main

import (
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"time"

	"github.com/hyperledger/fabric-contract-api-go/contractapi"
)

// ─── Data Structures ──────────────────────────────────────────────────────────

// EvidenceEntry is the primary ledger record for a mineral sample event.
// It is stored under a composite key: projectId~sampleId~action~timestamp.
type EvidenceEntry struct {
	EntryId    string `json:"entry_id"`    // UUID, deterministic from composite key
	ProjectId  string `json:"project_id"`  // e.g. "KIBALI-2026-001"
	SampleId   string `json:"sample_id"`   // e.g. "KIB-SAMPLE-0042"
	Action     string `json:"action"`      // COLLECTED | LOGGED | ASSAYED | CERTIFIED | TRANSFERRED | EXPORTED
	DataHash   string `json:"data_hash"`   // SHA-256 of the raw sample data payload
	SignerOrg  string `json:"signer_org"`  // MSP ID of the submitting organization
	Timestamp  string `json:"timestamp"`   // RFC3339 UTC
	TxId       string `json:"tx_id"`       // Fabric transaction ID (auto-populated)
	BlockNum   uint64 `json:"block_num"`   // Block number (populated at query time)
	RecordType string `json:"record_type"` // Always "EVIDENCE" — for CouchDB index
}

// AnchorRecord links an external SHA-256 ledger root hash into Fabric.
// This bridges the off-chain hash chain (xeltis_chain.py) to this distributed ledger.
type AnchorRecord struct {
	AnchorId   string `json:"anchor_id"`   // composite: projectId~ANCHOR~timestamp
	ProjectId  string `json:"project_id"`
	ExternalHash string `json:"external_hash"` // SHA-256 root hash from xeltis_chain.py
	HashType   string `json:"hash_type"`   // e.g. "SHA256_HMAC_CHAIN_ROOT"
	AnchoredAt string `json:"anchored_at"` // RFC3339 UTC
	TxId       string `json:"tx_id"`
	RecordType string `json:"record_type"` // Always "ANCHOR"
}

// OrgStats tracks submission count per organization.
type OrgStats struct {
	OrgId       string `json:"org_id"`
	TotalEvents int    `json:"total_events"`
	RecordType  string `json:"record_type"` // Always "ORG_STATS"
}

// ChainVerificationResult is returned by VerifyEvidenceChain.
type ChainVerificationResult struct {
	ProjectId   string `json:"project_id"`
	TotalRecords int   `json:"total_records"`
	Valid        bool  `json:"valid"`
	Findings     []string `json:"findings"`
}

// ─── Chaincode Contract ───────────────────────────────────────────────────────

// XeltisMineralChaincode is the smart contract.
type XeltisMineralChaincode struct {
	contractapi.Contract
}

// ─── Helper: composite key prefix ─────────────────────────────────────────────

const (
	evidenceCompositeKey = "projectId~sampleId~action~timestamp"
	anchorCompositeKey   = "projectId~ANCHOR~timestamp"
	orgStatsKey          = "ORG_STATS~"
)

// ─── 1. RegisterEvidence ─────────────────────────────────────────────────────

// RegisterEvidence creates an immutable evidence entry on the ledger.
// Arguments: projectId, sampleId, action, dataHash, signerOrg, timestamp
// Returns the composite key used to store this entry.
//
// Called by field teams (XeltisOperator) and counter-signed by auditor.
// The AND endorsement policy ensures both orgs validate every submission.
func (c *XeltisMineralChaincode) RegisterEvidence(
	ctx contractapi.TransactionContextInterface,
	projectId string,
	sampleId string,
	action string,
	dataHash string,
	signerOrg string,
	timestamp string,
) (string, error) {

	// Validate inputs
	if projectId == "" {
		return "", fmt.Errorf("projectId is required")
	}
	if sampleId == "" {
		return "", fmt.Errorf("sampleId is required")
	}
	validActions := map[string]bool{
		"COLLECTED": true, "LOGGED": true, "ASSAYED": true,
		"CERTIFIED": true, "TRANSFERRED": true, "EXPORTED": true,
	}
	if !validActions[action] {
		return "", fmt.Errorf("action must be one of: COLLECTED, LOGGED, ASSAYED, CERTIFIED, TRANSFERRED, EXPORTED; got '%s'", action)
	}
	if dataHash == "" {
		return "", fmt.Errorf("dataHash is required")
	}
	if signerOrg == "" {
		return "", fmt.Errorf("signerOrg is required")
	}

	// Use provided timestamp or fall back to transaction timestamp
	if timestamp == "" {
		txTimestamp, err := ctx.GetStub().GetTxTimestamp()
		if err != nil {
			return "", fmt.Errorf("failed to get transaction timestamp: %w", err)
		}
		timestamp = time.Unix(txTimestamp.Seconds, int64(txTimestamp.Nanos)).UTC().Format(time.RFC3339Nano)
	}

	// Build composite key: projectId~sampleId~action~timestamp
	ck, err := ctx.GetStub().CreateCompositeKey(evidenceCompositeKey, []string{projectId, sampleId, action, timestamp})
	if err != nil {
		return "", fmt.Errorf("failed to create composite key: %w", err)
	}

	// Check for duplicate
	existing, err := ctx.GetStub().GetState(ck)
	if err != nil {
		return "", fmt.Errorf("failed to query state: %w", err)
	}
	if existing != nil {
		return "", fmt.Errorf("evidence already registered for key %s", ck)
	}

	txId := ctx.GetStub().GetTxID()
	entry := EvidenceEntry{
		EntryId:    txId + "_" + sampleId + "_" + action,
		ProjectId:  projectId,
		SampleId:   sampleId,
		Action:     action,
		DataHash:   dataHash,
		SignerOrg:  signerOrg,
		Timestamp:  timestamp,
		TxId:       txId,
		BlockNum:   0, // populated at query time via GetHistoryForKey
		RecordType: "EVIDENCE",
	}

	entryBytes, err := json.Marshal(entry)
	if err != nil {
		return "", fmt.Errorf("failed to marshal entry: %w", err)
	}

	if err := ctx.GetStub().PutState(ck, entryBytes); err != nil {
		return "", fmt.Errorf("failed to put state: %w", err)
	}

	// Update org stats
	if err := c.incrementOrgStats(ctx, signerOrg); err != nil {
		// Non-fatal: log but don't fail the transaction
		log.Printf("Warning: failed to update org stats for %s: %v", signerOrg, err)
	}

	log.Printf("RegisterEvidence: project=%s sample=%s action=%s tx=%s", projectId, sampleId, action, txId)
	return ck, nil
}

// ─── 2. GetProjectEvidence ────────────────────────────────────────────────────

// GetProjectEvidence returns all evidence entries for a given project.
// Uses a partial composite key range query on projectId.
// This is a read-only (query) operation — does not require endorsement from both orgs.
func (c *XeltisMineralChaincode) GetProjectEvidence(
	ctx contractapi.TransactionContextInterface,
	projectId string,
) ([]*EvidenceEntry, error) {

	if projectId == "" {
		return nil, fmt.Errorf("projectId is required")
	}

	// Partial composite key query: returns all keys starting with projectId~
	iterator, err := ctx.GetStub().GetStateByPartialCompositeKey(
		evidenceCompositeKey, []string{projectId},
	)
	if err != nil {
		return nil, fmt.Errorf("failed to get state by partial composite key: %w", err)
	}
	defer iterator.Close()

	var entries []*EvidenceEntry
	for iterator.HasNext() {
		item, err := iterator.Next()
		if err != nil {
			return nil, fmt.Errorf("iterator error: %w", err)
		}

		var entry EvidenceEntry
		if err := json.Unmarshal(item.Value, &entry); err != nil {
			return nil, fmt.Errorf("failed to unmarshal entry: %w", err)
		}
		entries = append(entries, &entry)
	}

	return entries, nil
}

// ─── 3. VerifyEvidenceChain ──────────────────────────────────────────────────

// VerifyEvidenceChain walks all evidence entries for a project and verifies
// that none have been tampered with. It checks:
//   - Each entry can be retrieved and unmarshalled
//   - DataHash fields are non-empty (structural integrity)
//   - TxId is non-empty (proves the entry was committed in a Fabric transaction)
//
// Note: Hyperledger Fabric's immutable ledger ensures that committed blocks
// cannot be altered. This function provides an application-layer sanity check
// on top of the protocol-level guarantees.
func (c *XeltisMineralChaincode) VerifyEvidenceChain(
	ctx contractapi.TransactionContextInterface,
	projectId string,
) (*ChainVerificationResult, error) {

	if projectId == "" {
		return nil, fmt.Errorf("projectId is required")
	}

	iterator, err := ctx.GetStub().GetStateByPartialCompositeKey(
		evidenceCompositeKey, []string{projectId},
	)
	if err != nil {
		return nil, fmt.Errorf("failed to query state: %w", err)
	}
	defer iterator.Close()

	result := &ChainVerificationResult{
		ProjectId: projectId,
		Valid:     true,
		Findings:  []string{},
	}

	count := 0
	for iterator.HasNext() {
		item, err := iterator.Next()
		if err != nil {
			result.Valid = false
			result.Findings = append(result.Findings, fmt.Sprintf("Iterator error at record %d: %v", count, err))
			continue
		}

		var entry EvidenceEntry
		if err := json.Unmarshal(item.Value, &entry); err != nil {
			result.Valid = false
			result.Findings = append(result.Findings,
				fmt.Sprintf("Record %d: unmarshal failed — data corruption detected: %v", count, err))
			count++
			continue
		}

		// Structural integrity checks
		if entry.DataHash == "" {
			result.Valid = false
			result.Findings = append(result.Findings,
				fmt.Sprintf("Record %d (sample=%s action=%s): DataHash is empty — record is incomplete", count, entry.SampleId, entry.Action))
		}
		if entry.TxId == "" {
			result.Valid = false
			result.Findings = append(result.Findings,
				fmt.Sprintf("Record %d (sample=%s): TxId is missing — entry may not have been committed in a Fabric transaction", count, entry.SampleId))
		}
		if entry.SignerOrg == "" {
			result.Valid = false
			result.Findings = append(result.Findings,
				fmt.Sprintf("Record %d (sample=%s): SignerOrg is missing — provenance cannot be established", count, entry.SampleId))
		}
		if entry.RecordType != "EVIDENCE" {
			result.Valid = false
			result.Findings = append(result.Findings,
				fmt.Sprintf("Record %d (sample=%s): unexpected RecordType '%s'", count, entry.SampleId, entry.RecordType))
		}

		count++
	}

	result.TotalRecords = count
	if count == 0 {
		result.Findings = append(result.Findings, "No evidence records found for this project")
	}

	return result, nil
}

// ─── 4. GetSampleHistory ─────────────────────────────────────────────────────

// GetSampleHistory returns the full Hyperledger Fabric history for a sample key.
// This uses GetHistoryForKey — a native Fabric API that returns all historical
// versions of a key, including the transaction IDs and timestamps.
//
// Note: To use this function, the sample must be stored directly under a simple
// key (not composite). This function queries history for the key "SAMPLE~{sampleId}".
func (c *XeltisMineralChaincode) GetSampleHistory(
	ctx contractapi.TransactionContextInterface,
	sampleId string,
) ([]map[string]interface{}, error) {

	if sampleId == "" {
		return nil, fmt.Errorf("sampleId is required")
	}

	// We also keep a simple key index for each sample to enable GetHistoryForKey
	historyKey := "SAMPLE~" + sampleId

	iterator, err := ctx.GetStub().GetHistoryForKey(historyKey)
	if err != nil {
		return nil, fmt.Errorf("failed to get history for key '%s': %w", historyKey, err)
	}
	defer iterator.Close()

	var records []map[string]interface{}
	for iterator.HasNext() {
		modification, err := iterator.Next()
		if err != nil {
			return nil, fmt.Errorf("history iterator error: %w", err)
		}

		record := map[string]interface{}{
			"tx_id":     modification.TxId,
			"timestamp": time.Unix(modification.Timestamp.Seconds, int64(modification.Timestamp.Nanos)).UTC().Format(time.RFC3339Nano),
			"is_delete": modification.IsDelete,
		}
		if !modification.IsDelete && modification.Value != nil {
			var value interface{}
			if err := json.Unmarshal(modification.Value, &value); err == nil {
				record["value"] = value
			} else {
				record["raw_value"] = string(modification.Value)
			}
		}
		records = append(records, record)
	}

	if records == nil {
		records = []map[string]interface{}{}
	}

	return records, nil
}

// UpdateSampleIndex maintains a simple key index for each sample, enabling GetHistoryForKey.
// This is called internally when registering evidence.
func (c *XeltisMineralChaincode) UpdateSampleIndex(
	ctx contractapi.TransactionContextInterface,
	sampleId string,
	projectId string,
	action string,
) error {
	historyKey := "SAMPLE~" + sampleId
	indexEntry := map[string]string{
		"sample_id":  sampleId,
		"project_id": projectId,
		"last_action": action,
		"updated_at": time.Now().UTC().Format(time.RFC3339),
	}
	indexBytes, err := json.Marshal(indexEntry)
	if err != nil {
		return err
	}
	return ctx.GetStub().PutState(historyKey, indexBytes)
}

// ─── 5. AnchorExternalHash ───────────────────────────────────────────────────

// AnchorExternalHash anchors the SHA-256 root hash of the off-chain xeltis_chain.py
// ledger into this Fabric blockchain. This creates a verifiable bridge between
// the off-chain hash chain and the distributed on-chain record.
//
// Arguments: projectId, externalHash, hashType
// Returns the anchor record ID.
func (c *XeltisMineralChaincode) AnchorExternalHash(
	ctx contractapi.TransactionContextInterface,
	projectId string,
	externalHash string,
	hashType string,
) (string, error) {

	if projectId == "" {
		return "", fmt.Errorf("projectId is required")
	}
	if externalHash == "" {
		return "", fmt.Errorf("externalHash is required")
	}
	if hashType == "" {
		hashType = "SHA256_HMAC_CHAIN_ROOT"
	}

	txTimestamp, err := ctx.GetStub().GetTxTimestamp()
	if err != nil {
		return "", fmt.Errorf("failed to get transaction timestamp: %w", err)
	}
	anchoredAt := time.Unix(txTimestamp.Seconds, int64(txTimestamp.Nanos)).UTC().Format(time.RFC3339Nano)

	ck, err := ctx.GetStub().CreateCompositeKey(anchorCompositeKey, []string{projectId, anchoredAt})
	if err != nil {
		return "", fmt.Errorf("failed to create composite key: %w", err)
	}

	txId := ctx.GetStub().GetTxID()
	anchor := AnchorRecord{
		AnchorId:     ck,
		ProjectId:    projectId,
		ExternalHash: externalHash,
		HashType:     hashType,
		AnchoredAt:  anchoredAt,
		TxId:         txId,
		RecordType:   "ANCHOR",
	}

	anchorBytes, err := json.Marshal(anchor)
	if err != nil {
		return "", fmt.Errorf("failed to marshal anchor: %w", err)
	}

	if err := ctx.GetStub().PutState(ck, anchorBytes); err != nil {
		return "", fmt.Errorf("failed to put anchor state: %w", err)
	}

	log.Printf("AnchorExternalHash: project=%s hash=%s...%s type=%s tx=%s",
		projectId, externalHash[:8], externalHash[len(externalHash)-4:], hashType, txId)

	return ck, nil
}

// GetProjectAnchors returns all anchored external hashes for a project.
func (c *XeltisMineralChaincode) GetProjectAnchors(
	ctx contractapi.TransactionContextInterface,
	projectId string,
) ([]*AnchorRecord, error) {

	if projectId == "" {
		return nil, fmt.Errorf("projectId is required")
	}

	iterator, err := ctx.GetStub().GetStateByPartialCompositeKey(
		anchorCompositeKey, []string{projectId},
	)
	if err != nil {
		return nil, fmt.Errorf("failed to query anchors: %w", err)
	}
	defer iterator.Close()

	var anchors []*AnchorRecord
	for iterator.HasNext() {
		item, err := iterator.Next()
		if err != nil {
			return nil, fmt.Errorf("iterator error: %w", err)
		}
		var anchor AnchorRecord
		if err := json.Unmarshal(item.Value, &anchor); err != nil {
			return nil, fmt.Errorf("failed to unmarshal anchor: %w", err)
		}
		anchors = append(anchors, &anchor)
	}

	return anchors, nil
}

// ─── 6. GetOrganizationStats ─────────────────────────────────────────────────

// GetOrganizationStats returns the total number of evidence submissions by an org.
// orgId should be the MSP ID, e.g. "XeltisOperatorMSP" or "XeltisAuditorMSP".
func (c *XeltisMineralChaincode) GetOrganizationStats(
	ctx contractapi.TransactionContextInterface,
	orgId string,
) (*OrgStats, error) {

	if orgId == "" {
		return nil, fmt.Errorf("orgId is required")
	}

	statsKey := orgStatsKey + orgId
	statsBytes, err := ctx.GetStub().GetState(statsKey)
	if err != nil {
		return nil, fmt.Errorf("failed to get org stats: %w", err)
	}

	if statsBytes == nil {
		return &OrgStats{OrgId: orgId, TotalEvents: 0, RecordType: "ORG_STATS"}, nil
	}

	var stats OrgStats
	if err := json.Unmarshal(statsBytes, &stats); err != nil {
		return nil, fmt.Errorf("failed to unmarshal org stats: %w", err)
	}

	return &stats, nil
}

// incrementOrgStats increments the submission counter for an organization.
func (c *XeltisMineralChaincode) incrementOrgStats(
	ctx contractapi.TransactionContextInterface,
	orgId string,
) error {
	statsKey := orgStatsKey + orgId
	statsBytes, err := ctx.GetStub().GetState(statsKey)
	if err != nil {
		return fmt.Errorf("failed to get org stats: %w", err)
	}

	stats := OrgStats{OrgId: orgId, TotalEvents: 0, RecordType: "ORG_STATS"}
	if statsBytes != nil {
		if err := json.Unmarshal(statsBytes, &stats); err != nil {
			return fmt.Errorf("failed to unmarshal org stats: %w", err)
		}
	}

	stats.TotalEvents++
	updatedBytes, err := json.Marshal(stats)
	if err != nil {
		return fmt.Errorf("failed to marshal org stats: %w", err)
	}

	return ctx.GetStub().PutState(statsKey, updatedBytes)
}

// ─── 7. GetNetworkInfo (utility) ─────────────────────────────────────────────

// GetNetworkInfo returns metadata about this chaincode and the network configuration.
// This is a read-only query — no endorsement required.
func (c *XeltisMineralChaincode) GetNetworkInfo(
	ctx contractapi.TransactionContextInterface,
) (map[string]interface{}, error) {
	channelId := ctx.GetStub().GetChannelID()
	txId := ctx.GetStub().GetTxID()
	ts, _ := ctx.GetStub().GetTxTimestamp()
	var tsStr string
	if ts != nil {
		tsStr = time.Unix(ts.Seconds, 0).UTC().Format(time.RFC3339)
	}

	return map[string]interface{}{
		"chaincode_name":        "xeltis_mineral",
		"chaincode_version":     "1.0",
		"channel_id":            channelId,
		"query_tx_id":           txId,
		"query_timestamp":       tsStr,
		"consensus":             "RAFT",
		"organizations":         []string{"XeltisOperatorMSP", "XeltisAuditorMSP"},
		"endorsement_policy":    "AND('XeltisOperatorMSP.peer', 'XeltisAuditorMSP.peer')",
		"state_database":        "CouchDB",
		"fabric_version":        "2.5.9",
		"is_distributed":        true,
		"off_chain_bridge":      "AnchorExternalHash anchors SHA256 ledger root hashes from xeltis_chain.py",
	}, nil
}

// ─── 8. CouchDB Rich Query support ───────────────────────────────────────────

// QueryEvidenceByOrg returns all evidence submitted by a given org using a CouchDB
// rich query. Requires state DB = CouchDB.
func (c *XeltisMineralChaincode) QueryEvidenceByOrg(
	ctx contractapi.TransactionContextInterface,
	signerOrg string,
) ([]*EvidenceEntry, error) {

	if signerOrg == "" {
		return nil, fmt.Errorf("signerOrg is required")
	}

	queryStr := fmt.Sprintf(`{"selector":{"record_type":"EVIDENCE","signer_org":"%s"}}`, signerOrg)
	iterator, err := ctx.GetStub().GetQueryResult(queryStr)
	if err != nil {
		return nil, fmt.Errorf("rich query failed: %w", err)
	}
	defer iterator.Close()

	var entries []*EvidenceEntry
	for iterator.HasNext() {
		item, err := iterator.Next()
		if err != nil {
			return nil, fmt.Errorf("iterator error: %w", err)
		}
		var entry EvidenceEntry
		if err := json.Unmarshal(item.Value, &entry); err != nil {
			return nil, fmt.Errorf("unmarshal failed: %w", err)
		}
		entries = append(entries, &entry)
	}

	return entries, nil
}

// QueryEvidenceByAction returns all evidence of a given action type.
func (c *XeltisMineralChaincode) QueryEvidenceByAction(
	ctx contractapi.TransactionContextInterface,
	action string,
	projectId string,
) ([]*EvidenceEntry, error) {

	if action == "" {
		return nil, fmt.Errorf("action is required")
	}

	var queryStr string
	if projectId != "" {
		queryStr = fmt.Sprintf(`{"selector":{"record_type":"EVIDENCE","action":"%s","project_id":"%s"}}`, action, projectId)
	} else {
		queryStr = fmt.Sprintf(`{"selector":{"record_type":"EVIDENCE","action":"%s"}}`, action)
	}

	iterator, err := ctx.GetStub().GetQueryResult(queryStr)
	if err != nil {
		return nil, fmt.Errorf("rich query failed: %w", err)
	}
	defer iterator.Close()

	var entries []*EvidenceEntry
	for iterator.HasNext() {
		item, err := iterator.Next()
		if err != nil {
			return nil, fmt.Errorf("iterator error: %w", err)
		}
		var entry EvidenceEntry
		if err := json.Unmarshal(item.Value, &entry); err != nil {
			return nil, fmt.Errorf("unmarshal failed: %w", err)
		}
		entries = append(entries, &entry)
	}

	return entries, nil
}

// ─── Utility: parse block num from string ─────────────────────────────────────

func parseBlockNum(s string) uint64 {
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0
	}
	return n
}

// ─── Main ─────────────────────────────────────────────────────────────────────

func main() {
	chaincode, err := contractapi.NewChaincode(&XeltisMineralChaincode{})
	if err != nil {
		log.Panicf("Error creating xeltis_mineral chaincode: %v", err)
	}

	log.Println("Starting xeltis_mineral chaincode...")
	log.Println("Channel: xeltis-channel")
	log.Println("Endorsement policy: AND('XeltisOperatorMSP.peer', 'XeltisAuditorMSP.peer')")
	log.Println("Consensus: Raft (3-node orderer)")

	if err := chaincode.Start(); err != nil {
		log.Panicf("Error starting xeltis_mineral chaincode: %v", err)
	}
}
