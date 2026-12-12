#!/bin/bash
# =============================================================================
#   Xeltis Mineral Intelligence Platform — Hyperledger Fabric Bootstrap Script
#   Two-org permissioned blockchain: XeltisOperator + XeltisAuditor
#   Consensus: Raft (etcdraft), 3-node orderer
#   Fabric 2.5.9 | Fabric CA 1.5.9
#
#   Usage:
#     ./setup_fabric.sh           — full bootstrap
#     ./setup_fabric.sh binaries  — download binaries only
#     ./setup_fabric.sh network   — start network only (binaries must exist)
#     ./setup_fabric.sh chaincode — deploy chaincode only (network must be up)
#     ./setup_fabric.sh clean     — tear down and remove volumes
# =============================================================================
set -e

export FABRIC_VERSION=2.5.9
export FABRIC_CA_VERSION=1.5.9
export CHANNEL_NAME=xeltis-channel
export CHAINCODE_NAME=xeltis_mineral
export CHAINCODE_VERSION=1.0
export CHAINCODE_PATH=/opt/gopath/src/github.com/chaincode/xeltis_mineral
export CHAINCODE_LANG=golang
export DELAY=3
export MAX_RETRY=5
export VERBOSE=false

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BINDIR="${SCRIPT_DIR}/bin"
CHANNEL_ARTIFACTS="${SCRIPT_DIR}/channel-artifacts"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

log()   { echo -e "${GREEN}[XELTIS-FABRIC]${NC} $1"; }
warn()  { echo -e "${YELLOW}[WARN]${NC} $1"; }
error() { echo -e "${RED}[ERROR]${NC} $1" >&2; }

# =============================================================================
# 1. Download Fabric binaries if not present
# =============================================================================
download_binaries() {
    log "Checking Fabric binaries (version ${FABRIC_VERSION})..."

    if [ -f "${BINDIR}/peer" ] && [ -f "${BINDIR}/cryptogen" ] && [ -f "${BINDIR}/configtxgen" ]; then
        log "Fabric binaries already present. Skipping download."
        return 0
    fi

    log "Downloading Hyperledger Fabric ${FABRIC_VERSION} binaries..."
    mkdir -p "${BINDIR}"

    # Official Fabric bootstrap script downloads binaries + docker images
    curl -sSL https://raw.githubusercontent.com/hyperledger/fabric/main/scripts/install-fabric.sh \
        | bash -s -- --fabric-version "${FABRIC_VERSION}" \
                     --ca-version "${FABRIC_CA_VERSION}" \
                     binary

    # Move binaries into our bin/ directory
    if [ -d "${SCRIPT_DIR}/../bin" ]; then
        mv "${SCRIPT_DIR}/../bin" "${BINDIR}" 2>/dev/null || true
    fi

    if [ ! -f "${BINDIR}/cryptogen" ]; then
        # Fallback: direct download from GitHub releases
        OS=$(uname -s | tr '[:upper:]' '[:lower:]')
        ARCH=$(uname -m)
        if [ "$ARCH" = "x86_64" ]; then ARCH="amd64"; fi
        if [ "$ARCH" = "aarch64" ]; then ARCH="arm64"; fi

        BINARY_URL="https://github.com/hyperledger/fabric/releases/download/v${FABRIC_VERSION}/hyperledger-fabric-${OS}-${ARCH}-${FABRIC_VERSION}.tar.gz"
        log "Downloading binaries from: ${BINARY_URL}"
        curl -sSL "${BINARY_URL}" | tar -xz -C "${SCRIPT_DIR}"
        mkdir -p "${BINDIR}"
        mv "${SCRIPT_DIR}/bin/"* "${BINDIR}/" 2>/dev/null || true
        rmdir "${SCRIPT_DIR}/bin" 2>/dev/null || true
    fi

    export PATH="${BINDIR}:${PATH}"
    log "Fabric binaries downloaded successfully."
    cryptogen version
    configtxgen version
}

# =============================================================================
# 2. Generate crypto material
# =============================================================================
generate_crypto() {
    log "Generating crypto material with cryptogen..."
    export PATH="${BINDIR}:${PATH}"

    if [ -d "${SCRIPT_DIR}/crypto-config" ]; then
        warn "crypto-config/ already exists. Remove it first if you want to regenerate."
        return 0
    fi

    cd "${SCRIPT_DIR}"
    cryptogen generate --config=crypto-config.yaml --output=crypto-config
    log "Crypto material generated in crypto-config/"
}

# =============================================================================
# 3. Generate channel artifacts
# =============================================================================
generate_channel_artifacts() {
    log "Generating channel artifacts..."
    export PATH="${BINDIR}:${PATH}"
    export FABRIC_CFG_PATH="${SCRIPT_DIR}"

    mkdir -p "${CHANNEL_ARTIFACTS}"

    # Genesis block (system channel — legacy; for Fabric 2.5 use channel participation API)
    log "Generating genesis block..."
    configtxgen \
        -profile XeltisOrdererGenesis \
        -channelID system-channel \
        -outputBlock "${CHANNEL_ARTIFACTS}/genesis.block"

    # Channel creation transaction
    log "Generating channel creation transaction..."
    configtxgen \
        -profile XeltisChannel \
        -outputCreateChannelTx "${CHANNEL_ARTIFACTS}/${CHANNEL_NAME}.tx" \
        -channelID "${CHANNEL_NAME}"

    # Anchor peer updates
    log "Generating anchor peer update for XeltisOperator..."
    configtxgen \
        -profile XeltisChannel \
        -outputAnchorPeersUpdate "${CHANNEL_ARTIFACTS}/XeltisOperatorMSPanchors.tx" \
        -channelID "${CHANNEL_NAME}" \
        -asOrg XeltisOperatorOrg

    log "Generating anchor peer update for XeltisAuditor..."
    configtxgen \
        -profile XeltisChannel \
        -outputAnchorPeersUpdate "${CHANNEL_ARTIFACTS}/XeltisAuditorMSPanchors.tx" \
        -channelID "${CHANNEL_NAME}" \
        -asOrg XeltisAuditorOrg

    log "Channel artifacts generated in channel-artifacts/"
}

# =============================================================================
# 4. Start Docker Compose network
# =============================================================================
start_network() {
    log "Starting Xeltis Fabric network via Docker Compose..."
    cd "${SCRIPT_DIR}"
    docker compose up -d

    log "Waiting for peers and orderers to start..."
    sleep 10

    # Health check
    if docker ps --filter "name=peer0.operator.xeltis.org" --filter "status=running" | grep -q peer0; then
        log "peer0.operator.xeltis.org is running."
    else
        error "peer0.operator.xeltis.org failed to start. Check docker logs."
        docker compose logs peer0.operator.xeltis.org | tail -20
        exit 1
    fi
}

# =============================================================================
# 5. Create channel and join peers
# =============================================================================
create_channel() {
    log "Creating channel '${CHANNEL_NAME}'..."
    export PATH="${BINDIR}:${PATH}"
    ORDERER_CA="${SCRIPT_DIR}/crypto-config/ordererOrganizations/xeltis-orderer.xeltis.org/orderers/orderer0.xeltis-orderer.xeltis.org/msp/tlscacerts/tlsca.xeltis-orderer.xeltis.org-cert.pem"
    OPERATOR_TLS_CA="${SCRIPT_DIR}/crypto-config/peerOrganizations/operator.xeltis.org/peers/peer0.operator.xeltis.org/tls/ca.crt"
    AUDITOR_TLS_CA="${SCRIPT_DIR}/crypto-config/peerOrganizations/auditor.xeltis.org/peers/peer0.auditor.xeltis.org/tls/ca.crt"

    # Create channel (run as Operator admin)
    docker exec xeltis_fabric_cli peer channel create \
        -o orderer0.xeltis-orderer.xeltis.org:7050 \
        -c "${CHANNEL_NAME}" \
        -f "/opt/gopath/src/github.com/hyperledger/fabric/peer/channel-artifacts/${CHANNEL_NAME}.tx" \
        --tls --cafile "${ORDERER_CA}" \
        --outputBlock "/opt/gopath/src/github.com/hyperledger/fabric/peer/channel-artifacts/${CHANNEL_NAME}.block"

    log "Joining peer0.operator to channel..."
    docker exec xeltis_fabric_cli peer channel join \
        -b "/opt/gopath/src/github.com/hyperledger/fabric/peer/channel-artifacts/${CHANNEL_NAME}.block"

    log "Joining peer1.operator to channel..."
    docker exec \
        -e CORE_PEER_ADDRESS=peer1.operator.xeltis.org:8051 \
        -e CORE_PEER_TLS_ROOTCERT_FILE=/opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/operator.xeltis.org/peers/peer1.operator.xeltis.org/tls/ca.crt \
        xeltis_fabric_cli peer channel join \
        -b "/opt/gopath/src/github.com/hyperledger/fabric/peer/channel-artifacts/${CHANNEL_NAME}.block"

    log "Joining peer0.auditor to channel..."
    docker exec \
        -e CORE_PEER_LOCALMSPID=XeltisAuditorMSP \
        -e CORE_PEER_ADDRESS=peer0.auditor.xeltis.org:9051 \
        -e CORE_PEER_TLS_ROOTCERT_FILE=/opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/auditor.xeltis.org/peers/peer0.auditor.xeltis.org/tls/ca.crt \
        -e CORE_PEER_MSPCONFIGPATH=/opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/auditor.xeltis.org/users/Admin@auditor.xeltis.org/msp \
        xeltis_fabric_cli peer channel join \
        -b "/opt/gopath/src/github.com/hyperledger/fabric/peer/channel-artifacts/${CHANNEL_NAME}.block"

    # Anchor peer updates
    log "Updating anchor peers..."
    docker exec xeltis_fabric_cli peer channel update \
        -o orderer0.xeltis-orderer.xeltis.org:7050 \
        -c "${CHANNEL_NAME}" \
        -f "/opt/gopath/src/github.com/hyperledger/fabric/peer/channel-artifacts/XeltisOperatorMSPanchors.tx" \
        --tls --cafile "${ORDERER_CA}"

    docker exec \
        -e CORE_PEER_LOCALMSPID=XeltisAuditorMSP \
        -e CORE_PEER_ADDRESS=peer0.auditor.xeltis.org:9051 \
        -e CORE_PEER_MSPCONFIGPATH=/opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/auditor.xeltis.org/users/Admin@auditor.xeltis.org/msp \
        xeltis_fabric_cli peer channel update \
        -o orderer0.xeltis-orderer.xeltis.org:7050 \
        -c "${CHANNEL_NAME}" \
        -f "/opt/gopath/src/github.com/hyperledger/fabric/peer/channel-artifacts/XeltisAuditorMSPanchors.tx" \
        --tls --cafile "${ORDERER_CA}"

    log "Channel setup complete."
}

# =============================================================================
# 6. Package and deploy chaincode (Fabric 2.x lifecycle)
# =============================================================================
deploy_chaincode() {
    log "Deploying chaincode '${CHAINCODE_NAME}' v${CHAINCODE_VERSION}..."
    ORDERER_CA="${SCRIPT_DIR}/crypto-config/ordererOrganizations/xeltis-orderer.xeltis.org/orderers/orderer0.xeltis-orderer.xeltis.org/msp/tlscacerts/tlsca.xeltis-orderer.xeltis.org-cert.pem"

    # Package chaincode (inside CLI container where Go is available)
    log "Packaging chaincode..."
    docker exec xeltis_fabric_cli peer lifecycle chaincode package \
        "${CHAINCODE_NAME}.tar.gz" \
        --path "${CHAINCODE_PATH}" \
        --lang "${CHAINCODE_LANG}" \
        --label "${CHAINCODE_NAME}_${CHAINCODE_VERSION}"

    # Install on all peers
    log "Installing chaincode on peer0.operator..."
    docker exec xeltis_fabric_cli peer lifecycle chaincode install \
        "${CHAINCODE_NAME}.tar.gz"

    log "Installing chaincode on peer1.operator..."
    docker exec \
        -e CORE_PEER_ADDRESS=peer1.operator.xeltis.org:8051 \
        -e CORE_PEER_TLS_ROOTCERT_FILE=/opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/operator.xeltis.org/peers/peer1.operator.xeltis.org/tls/ca.crt \
        xeltis_fabric_cli peer lifecycle chaincode install \
        "${CHAINCODE_NAME}.tar.gz"

    log "Installing chaincode on peer0.auditor..."
    docker exec \
        -e CORE_PEER_LOCALMSPID=XeltisAuditorMSP \
        -e CORE_PEER_ADDRESS=peer0.auditor.xeltis.org:9051 \
        -e CORE_PEER_TLS_ROOTCERT_FILE=/opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/auditor.xeltis.org/peers/peer0.auditor.xeltis.org/tls/ca.crt \
        -e CORE_PEER_MSPCONFIGPATH=/opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/auditor.xeltis.org/users/Admin@auditor.xeltis.org/msp \
        xeltis_fabric_cli peer lifecycle chaincode install \
        "${CHAINCODE_NAME}.tar.gz"

    # Get package ID
    PACKAGE_ID=$(docker exec xeltis_fabric_cli peer lifecycle chaincode queryinstalled \
        | grep "${CHAINCODE_NAME}_${CHAINCODE_VERSION}" \
        | awk '{print $3}' | tr -d ',')
    log "Package ID: ${PACKAGE_ID}"

    # Approve for XeltisOperator
    log "Approving chaincode for XeltisOperator..."
    docker exec xeltis_fabric_cli peer lifecycle chaincode approveformyorg \
        -o orderer0.xeltis-orderer.xeltis.org:7050 \
        --tls --cafile "${ORDERER_CA}" \
        --channelID "${CHANNEL_NAME}" \
        --name "${CHAINCODE_NAME}" \
        --version "${CHAINCODE_VERSION}" \
        --package-id "${PACKAGE_ID}" \
        --sequence 1 \
        --signature-policy "AND('XeltisOperatorMSP.peer', 'XeltisAuditorMSP.peer')"

    # Approve for XeltisAuditor
    log "Approving chaincode for XeltisAuditor..."
    docker exec \
        -e CORE_PEER_LOCALMSPID=XeltisAuditorMSP \
        -e CORE_PEER_ADDRESS=peer0.auditor.xeltis.org:9051 \
        -e CORE_PEER_TLS_ROOTCERT_FILE=/opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/auditor.xeltis.org/peers/peer0.auditor.xeltis.org/tls/ca.crt \
        -e CORE_PEER_MSPCONFIGPATH=/opt/gopath/src/github.com/hyperledger/fabric/peer/crypto/peerOrganizations/auditor.xeltis.org/users/Admin@auditor.xeltis.org/msp \
        xeltis_fabric_cli peer lifecycle chaincode approveformyorg \
        -o orderer0.xeltis-orderer.xeltis.org:7050 \
        --tls --cafile "${ORDERER_CA}" \
        --channelID "${CHANNEL_NAME}" \
        --name "${CHAINCODE_NAME}" \
        --version "${CHAINCODE_VERSION}" \
        --package-id "${PACKAGE_ID}" \
        --sequence 1 \
        --signature-policy "AND('XeltisOperatorMSP.peer', 'XeltisAuditorMSP.peer')"

    # Check commit readiness
    log "Checking commit readiness..."
    docker exec xeltis_fabric_cli peer lifecycle chaincode checkcommitreadiness \
        --channelID "${CHANNEL_NAME}" \
        --name "${CHAINCODE_NAME}" \
        --version "${CHAINCODE_VERSION}" \
        --sequence 1 \
        --signature-policy "AND('XeltisOperatorMSP.peer', 'XeltisAuditorMSP.peer')" \
        --output json

    # Commit chaincode definition
    log "Committing chaincode definition..."
    docker exec xeltis_fabric_cli peer lifecycle chaincode commit \
        -o orderer0.xeltis-orderer.xeltis.org:7050 \
        --tls --cafile "${ORDERER_CA}" \
        --channelID "${CHANNEL_NAME}" \
        --name "${CHAINCODE_NAME}" \
        --version "${CHAINCODE_VERSION}" \
        --sequence 1 \
        --signature-policy "AND('XeltisOperatorMSP.peer', 'XeltisAuditorMSP.peer')" \
        --peerAddresses peer0.operator.xeltis.org:7051 \
        --tlsRootCertFiles "${SCRIPT_DIR}/crypto-config/peerOrganizations/operator.xeltis.org/peers/peer0.operator.xeltis.org/tls/ca.crt" \
        --peerAddresses peer0.auditor.xeltis.org:9051 \
        --tlsRootCertFiles "${SCRIPT_DIR}/crypto-config/peerOrganizations/auditor.xeltis.org/peers/peer0.auditor.xeltis.org/tls/ca.crt"

    log "Chaincode '${CHAINCODE_NAME}' deployed and committed on channel '${CHANNEL_NAME}'."

    # Verify with a test invoke
    log "Testing chaincode invocation..."
    docker exec xeltis_fabric_cli peer chaincode invoke \
        -o orderer0.xeltis-orderer.xeltis.org:7050 \
        --tls --cafile "${ORDERER_CA}" \
        -C "${CHANNEL_NAME}" \
        -n "${CHAINCODE_NAME}" \
        --peerAddresses peer0.operator.xeltis.org:7051 \
        --tlsRootCertFiles "${SCRIPT_DIR}/crypto-config/peerOrganizations/operator.xeltis.org/peers/peer0.operator.xeltis.org/tls/ca.crt" \
        --peerAddresses peer0.auditor.xeltis.org:9051 \
        --tlsRootCertFiles "${SCRIPT_DIR}/crypto-config/peerOrganizations/auditor.xeltis.org/peers/peer0.auditor.xeltis.org/tls/ca.crt" \
        -c '{"function":"GetOrganizationStats","Args":["XeltisOperator"]}'

    log "Chaincode test invoke succeeded."
}

# =============================================================================
# Clean up
# =============================================================================
clean() {
    warn "Tearing down Xeltis Fabric network and removing volumes..."
    cd "${SCRIPT_DIR}"
    docker compose down -v --remove-orphans
    rm -rf "${SCRIPT_DIR}/crypto-config" "${CHANNEL_ARTIFACTS}"
    log "Network cleaned up."
}

# =============================================================================
# Main entrypoint
# =============================================================================
ACTION="${1:-all}"

case "${ACTION}" in
    binaries)
        download_binaries
        ;;
    crypto)
        download_binaries
        generate_crypto
        generate_channel_artifacts
        ;;
    network)
        start_network
        ;;
    channel)
        create_channel
        ;;
    chaincode)
        deploy_chaincode
        ;;
    clean)
        clean
        ;;
    all)
        log "=== Full Xeltis Fabric Network Bootstrap ==="
        log "Fabric ${FABRIC_VERSION} | CA ${FABRIC_CA_VERSION} | Channel: ${CHANNEL_NAME}"
        download_binaries
        generate_crypto
        generate_channel_artifacts
        start_network
        sleep "${DELAY}"
        create_channel
        deploy_chaincode
        log "=== Xeltis Fabric Network Bootstrap Complete ==="
        log "Network status: docker compose -f ${SCRIPT_DIR}/docker-compose.yml ps"
        log "Peer gateway endpoint: localhost:7051 (peer0.operator.xeltis.org)"
        ;;
    *)
        echo "Usage: $0 [all|binaries|crypto|network|channel|chaincode|clean]"
        exit 1
        ;;
esac
