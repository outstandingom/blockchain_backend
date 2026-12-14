// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title GrowhazTrustRegistry
 * @notice Gasless-relayer registry for multi-organization trust, document verification,
 *         ArDrive/IPFS anchoring, and end-to-end process lifecycle tracking on Arbitrum One.
 *
 * Key properties:
 * - Organizations are keyed by `orgId` (UUID string) rather than `msg.sender`, so a single
 *   backend platform relayer wallet can register and manage unlimited organizations.
 * - Documents are keyed by `docId` (tracking ID / UUID) with reverse lookups by
 *   `merkleRoot`, `fileHash`, and `contentHash`.
 * - Each document supports an immutable on-chain process lifecycle trail (`recordProcessStep`)
 *   recording issued, approved, completed, bought, delivered, and verified actors + timestamps.
 * - Relayer addresses are managed by `owner` via `setRelayer` for safe key rotation.
 */
contract GrowhazTrustRegistry {
    address public owner;
    mapping(address => bool) public relayers;

    struct Organization {
        string orgId;
        string orgName;
        string orgType;
        string metadataHash;
        bool active;
        uint256 registeredAt;
        address registeredBy;
        bool exists;
    }

    struct DocumentRecord {
        string docId;
        string orgId;
        string merkleRoot;
        string fileHash;
        string contentHash;
        string ipfsCid;
        uint256 totalChunks;
        uint256 totalTokens;
        string docType;
        uint256 anchoredAt;
        address relayer;
        bool revoked;
        string revokeReason;
        bool exists;
    }

    struct ProcessStep {
        uint256 stepIndex;
        string stage;
        string actorName;
        string actorRole;
        string evidenceHash;
        string notes;
        uint256 timestamp;
        address relayer;
    }

    mapping(string => Organization) private organizations;
    string[] public allOrgIds;

    mapping(string => DocumentRecord) private documents;
    mapping(string => ProcessStep[]) private documentSteps;
    mapping(string => string) private docIdByMerkleRoot;
    mapping(string => string) private docIdByFileHash;
    mapping(string => string) private docIdByContentHash;
    string[] public allDocIds;

    event RelayerUpdated(address indexed relayer, bool allowed);
    event OrganizationRegistered(
        string indexed orgKey,
        string orgId,
        string orgName,
        string orgType,
        string metadataHash,
        address indexed relayer,
        uint256 timestamp
    );
    event OrganizationStatusChanged(
        string indexed orgKey,
        string orgId,
        bool active,
        address indexed relayer,
        uint256 timestamp
    );
    event DocumentAnchored(
        string indexed docKey,
        string docId,
        string orgId,
        string merkleRoot,
        string fileHash,
        string contentHash,
        string ipfsCid,
        uint256 totalChunks,
        uint256 totalTokens,
        string docType,
        address indexed relayer,
        uint256 timestamp
    );
    event DocumentRevoked(
        string indexed docKey,
        string docId,
        string reason,
        address indexed relayer,
        uint256 timestamp
    );
    event ProcessStepRecorded(
        string indexed docKey,
        string docId,
        uint256 indexed stepIndex,
        string stage,
        string actorName,
        string actorRole,
        string evidenceHash,
        address indexed relayer,
        uint256 timestamp
    );

    modifier onlyOwner() {
        require(msg.sender == owner, "Only owner");
        _;
    }

    modifier onlyRelayer() {
        require(relayers[msg.sender], "Only authorized relayer");
        _;
    }

    constructor() {
        owner = msg.sender;
        relayers[msg.sender] = true;
        emit RelayerUpdated(msg.sender, true);
    }

    function setRelayer(address _relayer, bool _allowed) external onlyOwner {
        require(_relayer != address(0), "Zero address");
        relayers[_relayer] = _allowed;
        emit RelayerUpdated(_relayer, _allowed);
    }

    function transferOwnership(address _newOwner) external onlyOwner {
        require(_newOwner != address(0), "Zero address");
        owner = _newOwner;
        relayers[_newOwner] = true;
        emit RelayerUpdated(_newOwner, true);
    }

    function registerOrganization(
        string calldata _orgId,
        string calldata _orgName,
        string calldata _orgType,
        string calldata _metadataHash
    ) external onlyRelayer {
        require(bytes(_orgId).length > 0, "orgId required");
        require(bytes(_orgName).length > 0, "orgName required");
        require(!organizations[_orgId].exists, "Organization already registered");

        organizations[_orgId] = Organization({
            orgId: _orgId,
            orgName: _orgName,
            orgType: _orgType,
            metadataHash: _metadataHash,
            active: true,
            registeredAt: block.timestamp,
            registeredBy: msg.sender,
            exists: true
        });
        allOrgIds.push(_orgId);

        emit OrganizationRegistered(
            _orgId,
            _orgId,
            _orgName,
            _orgType,
            _metadataHash,
            msg.sender,
            block.timestamp
        );
    }

    function setOrganizationStatus(string calldata _orgId, bool _active) external onlyRelayer {
        require(organizations[_orgId].exists, "Organization not found");
        organizations[_orgId].active = _active;
        emit OrganizationStatusChanged(_orgId, _orgId, _active, msg.sender, block.timestamp);
    }

    function getOrganization(string calldata _orgId)
        external
        view
        returns (
            string memory orgName,
            string memory orgType,
            string memory metadataHash,
            bool active,
            uint256 registeredAt,
            address registeredBy,
            bool exists
        )
    {
        Organization storage org = organizations[_orgId];
        return (
            org.orgName,
            org.orgType,
            org.metadataHash,
            org.active,
            org.registeredAt,
            org.registeredBy,
            org.exists
        );
    }

    function anchorDocument(
        string calldata _docId,
        string calldata _orgId,
        string calldata _merkleRoot,
        string calldata _fileHash,
        string calldata _contentHash,
        string calldata _ipfsCid,
        uint256 _totalChunks,
        uint256 _totalTokens,
        string calldata _docType
    ) external onlyRelayer {
        require(bytes(_docId).length > 0, "docId required");
        require(!documents[_docId].exists, "Document already anchored");

        if (
            bytes(_orgId).length > 0 &&
            keccak256(bytes(_orgId)) != keccak256(bytes("platform"))
        ) {
            require(organizations[_orgId].exists, "Organization not registered");
            require(organizations[_orgId].active, "Organization inactive");
        }

        documents[_docId] = DocumentRecord({
            docId: _docId,
            orgId: _orgId,
            merkleRoot: _merkleRoot,
            fileHash: _fileHash,
            contentHash: _contentHash,
            ipfsCid: _ipfsCid,
            totalChunks: _totalChunks,
            totalTokens: _totalTokens,
            docType: _docType,
            anchoredAt: block.timestamp,
            relayer: msg.sender,
            revoked: false,
            revokeReason: "",
            exists: true
        });

        if (bytes(_merkleRoot).length > 0 && bytes(docIdByMerkleRoot[_merkleRoot]).length == 0) {
            docIdByMerkleRoot[_merkleRoot] = _docId;
        }
        if (bytes(_fileHash).length > 0 && bytes(docIdByFileHash[_fileHash]).length == 0) {
            docIdByFileHash[_fileHash] = _docId;
        }
        if (bytes(_contentHash).length > 0 && bytes(docIdByContentHash[_contentHash]).length == 0) {
            docIdByContentHash[_contentHash] = _docId;
        }

        allDocIds.push(_docId);

        emit DocumentAnchored(
            _docId,
            _docId,
            _orgId,
            _merkleRoot,
            _fileHash,
            _contentHash,
            _ipfsCid,
            _totalChunks,
            _totalTokens,
            _docType,
            msg.sender,
            block.timestamp
        );
    }

    function recordProcessStep(
        string calldata _docId,
        string calldata _stage,
        string calldata _actorName,
        string calldata _actorRole,
        string calldata _evidenceHash,
        string calldata _notes
    ) external onlyRelayer returns (uint256 stepIndex) {
        require(documents[_docId].exists, "Document not found");
        require(!documents[_docId].revoked, "Document is revoked");
        require(bytes(_stage).length > 0, "stage required");

        stepIndex = documentSteps[_docId].length + 1;
        documentSteps[_docId].push(
            ProcessStep({
                stepIndex: stepIndex,
                stage: _stage,
                actorName: _actorName,
                actorRole: _actorRole,
                evidenceHash: _evidenceHash,
                notes: _notes,
                timestamp: block.timestamp,
                relayer: msg.sender
            })
        );

        emit ProcessStepRecorded(
            _docId,
            _docId,
            stepIndex,
            _stage,
            _actorName,
            _actorRole,
            _evidenceHash,
            msg.sender,
            block.timestamp
        );
    }

    function getProcessSteps(string calldata _docId) external view returns (ProcessStep[] memory) {
        return documentSteps[_docId];
    }

    function revokeDocument(string calldata _docId, string calldata _reason) external onlyRelayer {
        require(documents[_docId].exists, "Document not found");
        require(!documents[_docId].revoked, "Document already revoked");

        documents[_docId].revoked = true;
        documents[_docId].revokeReason = _reason;

        emit DocumentRevoked(_docId, _docId, _reason, msg.sender, block.timestamp);
    }

    function getDocument(string calldata _docId)
        external
        view
        returns (
            string memory orgId,
            string memory merkleRoot,
            string memory fileHash,
            string memory contentHash,
            string memory ipfsCid,
            uint256 totalChunks,
            uint256 totalTokens,
            string memory docType,
            uint256 anchoredAt,
            address relayer,
            bool revoked,
            string memory revokeReason,
            bool exists
        )
    {
        DocumentRecord storage d = documents[_docId];
        return (
            d.orgId,
            d.merkleRoot,
            d.fileHash,
            d.contentHash,
            d.ipfsCid,
            d.totalChunks,
            d.totalTokens,
            d.docType,
            d.anchoredAt,
            d.relayer,
            d.revoked,
            d.revokeReason,
            d.exists
        );
    }

    function lookupByMerkleRoot(string calldata _merkleRoot) external view returns (string memory) {
        return docIdByMerkleRoot[_merkleRoot];
    }

    function lookupByFileHash(string calldata _fileHash) external view returns (string memory) {
        return docIdByFileHash[_fileHash];
    }

    function lookupByContentHash(string calldata _contentHash) external view returns (string memory) {
        return docIdByContentHash[_contentHash];
    }

    function totalOrganizations() external view returns (uint256) {
        return allOrgIds.length;
    }

    function totalDocuments() external view returns (uint256) {
        return allDocIds.length;
    }
}
