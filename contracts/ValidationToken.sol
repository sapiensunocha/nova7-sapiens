// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC721/extensions/ERC721URIStorage.sol";
import "@openzeppelin/contracts/access/Ownable.sol";

/**
 * @title Xeltis Validation Token (XVT)
 * @dev Institutional-Grade Smart Contract for Decentralized Geological Consensus.
 * Converts verified mineral discoveries into bankable, immutable on-chain assets.
 */
contract XeltisValidationToken is ERC721URIStorage, Ownable {
    uint256 private _nextTokenId;
    
    // The number of independent expert signatures required to certify an asset
    uint8 public constant REQUIRED_VALIDATIONS = 3;

    struct Discovery {
        uint256 id;
        address discoverer;
        string latLng;           // e.g., "3.1005, 29.6005"
        string mineral;          // e.g., "Gold"
        string reportIpfsHash;   // IPFS hash containing the AI Consensus Report & Radar Data
        uint8 validationCount;
        bool isCertified;
    }

    // Storage
    mapping(uint256 => Discovery) public proposedDiscoveries;
    mapping(address => bool) public approvedExperts;
    
    // Mapping to track which expert validated which discovery to prevent double-voting
    mapping(uint256 => mapping(address => bool)) public hasValidated;

    // Events for the Frontend to listen to
    event DiscoveryProposed(uint256 indexed id, address indexed discoverer, string latLng, string mineral);
    event ExpertValidated(uint256 indexed id, address indexed expert, uint8 currentValidations);
    event DiscoveryCertified(uint256 indexed id, address indexed owner, string tokenURI);

    constructor() ERC721("Xeltis Certified Asset", "XCA") Ownable(msg.sender) {}

    /**
     * @dev Admin adds a certified University Professor or Senior Geologist to the consensus board.
     */
    function addExpert(address expertAddress) external onlyOwner {
        approvedExperts[expertAddress] = true;
    }

    /**
     * @dev Admin removes an expert if their license is revoked or they act maliciously.
     */
    function removeExpert(address expertAddress) external onlyOwner {
        approvedExperts[expertAddress] = false;
    }

    /**
     * @dev Step 1: User submits their field data (from the Live Tracker) to the blockchain.
     * The report details are stored off-chain on IPFS to save gas, and the hash is stored here.
     */
    function proposeDiscovery(string memory _latLng, string memory _mineral, string memory _reportIpfsHash) external returns (uint256) {
        uint256 discoveryId = _nextTokenId++;
        
        proposedDiscoveries[discoveryId] = Discovery({
            id: discoveryId,
            discoverer: msg.sender,
            latLng: _latLng,
            mineral: _mineral,
            reportIpfsHash: _reportIpfsHash,
            validationCount: 0,
            isCertified: false
        });

        emit DiscoveryProposed(discoveryId, msg.sender, _latLng, _mineral);
        return discoveryId;
    }

    /**
     * @dev Step 2: Experts review the AI/Radar data off-chain. If it's valid, they call this function.
     * When validations hit the REQUIRED_VALIDATIONS threshold, the asset is minted.
     */
    function validateDiscovery(uint256 discoveryId) external {
        require(approvedExperts[msg.sender], "Unauthorized: Only Xeltis-approved experts can validate.");
        require(!hasValidated[discoveryId][msg.sender], "Expert has already validated this discovery.");
        
        Discovery storage target = proposedDiscoveries[discoveryId];
        require(!target.isCertified, "Discovery is already fully certified and minted.");

        // Record the expert's validation
        hasValidated[discoveryId][msg.sender] = true;
        target.validationCount += 1;

        emit ExpertValidated(discoveryId, msg.sender, target.validationCount);

        // Check for Consensus
        if (target.validationCount >= REQUIRED_VALIDATIONS) {
            _certifyAndMint(discoveryId);
        }
    }

    /**
     * @dev Internal function to mint the NFT to the user once consensus is reached.
     */
    function _certifyAndMint(uint256 discoveryId) internal {
        Discovery storage target = proposedDiscoveries[discoveryId];
        target.isCertified = true;

        // Mint the ERC-721 token to the discoverer
        _safeMint(target.discoverer, discoveryId);
        
        // Use the IPFS hash as the immutable Token URI (Metadata)
        string memory tokenURI = string(abi.encodePacked("ipfs://", target.reportIpfsHash));
        _setTokenURI(discoveryId, tokenURI);

        emit DiscoveryCertified(discoveryId, target.discoverer, tokenURI);
    }
}