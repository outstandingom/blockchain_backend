// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/**
 * @title GrowhazTrustRegistry (V2 - Zero-Trust Relayer, Scoped RBAC, EIP-712, Hybrid PQC & Merkle Verification)
 * @notice Enterprise Arbitrum One trust registry fixing all relayer trust, authorization,
 *         document integrity, lifecycle state-machine, privacy, and scalability gaps.
 *
 * Security & Architecture Guarantees:
 * 1. Zero-Trust Relayers: Relayers only pay gas. Every document anchor, approval, revocation,
 *    and process step requires a valid EIP-712 signature (with nonce + deadline + low-s check)
 *    from an active, non-expired IssuerKey scoped strictly to that organization.
 * 2. Scoped Org RBAC: Separate role bits (ORG_ADMIN, ISSUER, REVOKER, OPERATOR, APPROVER) per orgId.
 *    No cross-organization issuance, revocation, status change, or lifecycle tampering is possible.
 * 3. Explicit Platform Org: Rejects bytes32(0) and defines explicit PLATFORM_ORG_ID governed by
 *    platformAdmins; no string-matching bypasses.
 * 4. Multisig-Ready Ownership & Pause: Two-step ownership transfer (transferOwnership -> acceptOwnership)
 *    that explicitly revokes the outgoing owner's platformAdmin & relayer roles, plus pause()/unpause().
 * 5. Cryptographic Integrity & Merkle Proofs: All hashes are fixed bytes32. Duplicate file hashes
 *    support paginated multi-document lookup. Includes on-chain domain-separated SHA-256 Merkle verification.
 * 6. Lifecycle State Machine & Versioning: Enforces valid stage transitions up to terminal CLOSED,
 *    plus append-only document versioning (PENDING_APPROVAL -> ACTIVE -> SUPERSEDED | REVOKED).
 * 7. Privacy-First: Zero plaintext PII (names, roles, notes, raw CIDs) stored on-chain or emitted.
 *    Only bytes32 commitments are written to Arbitrum One; readable records stay access-controlled off-chain.
 * 8. Hybrid PQC Ready: Stores pqcPublicKeyHash on IssuerKey and pqcSignatureHash commitments per
 *    signed action for ML-DSA-65 verification.
 */
contract GrowhazTrustRegistry {
    // -------------------------------------------------------------------------
    // Constants & EIP-712 Domain
    // -------------------------------------------------------------------------

    bytes32 public constant PLATFORM_ORG_ID = keccak256("GROWHAZ_PLATFORM");

    uint8 public constant ROLE_ORG_ADMIN = 1;
    uint8 public constant ROLE_ISSUER    = 2;
    uint8 public constant ROLE_REVOKER   = 4;
    uint8 public constant ROLE_OPERATOR  = 8;
    uint8 public constant ROLE_APPROVER  = 16;
    uint8 public constant ROLE_ALL_OPS   = 30; // ISSUER | REVOKER | OPERATOR | APPROVER

    uint256 private constant SECP256K1_N_DIV_2 =
        0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    bytes32 private constant EIP712_DOMAIN_TYPEHASH = keccak256(
        "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
    );
    bytes32 private constant DOMAIN_NAME_HASH = keccak256("GrowhazTrustRegistry");
    bytes32 private constant DOMAIN_VERSION_HASH = keccak256("2");

    bytes32 public constant REGISTER_KEY_TYPEHASH = keccak256(
        "RegisterIssuerKey(bytes32 keyId,bytes32 orgId,address ecdsaSigner,bytes32 actorIdentityHash,bytes32 pqcPublicKeyHash,uint32 keyVersion,uint8 roleMask,uint64 expiresAt,uint256 nonce,uint256 deadline)"
    );
    bytes32 public constant REVOKE_KEY_TYPEHASH = keccak256(
        "RevokeIssuerKey(bytes32 keyId,bytes32 orgId,uint256 nonce,uint256 deadline)"
    );
    bytes32 public constant ANCHOR_TYPEHASH = keccak256(
        "AnchorDocument(bytes32 docId,bytes32 orgId,bytes32 merkleRoot,bytes32 fileHash,bytes32 contentHash,bytes32 storageCommitment,uint32 totalChunks,uint32 totalTokens,bytes32 docTypeHash,bytes32 previousDocId,bytes32 keyId,bytes32 pqcSignatureHash,uint256 nonce,uint256 deadline)"
    );
    bytes32 public constant APPROVE_TYPEHASH = keccak256(
        "ApproveDocument(bytes32 docId,bytes32 keyId,bytes32 pqcSignatureHash,uint256 nonce,uint256 deadline)"
    );
    bytes32 public constant REVOKE_TYPEHASH = keccak256(
        "RevokeDocument(bytes32 docId,bytes32 revokeReasonHash,bytes32 keyId,bytes32 pqcSignatureHash,uint256 nonce,uint256 deadline)"
    );
    bytes32 public constant STEP_TYPEHASH = keccak256(
        "RecordProcessStep(bytes32 docId,uint8 stage,bytes32 actorIdHash,bytes32 evidenceHash,bytes32 notesHash,bytes32 keyId,bytes32 pqcSignatureHash,uint256 nonce,uint256 deadline)"
    );

    uint256 private immutable CACHED_CHAIN_ID;
    bytes32 private immutable CACHED_DOMAIN_SEPARATOR;

    // -------------------------------------------------------------------------
    // Enums & Structs
    // -------------------------------------------------------------------------

    enum DocStatus {
        NONE,
        PENDING_APPROVAL,
        ACTIVE,
        SUPERSEDED,
        REVOKED
    }

    enum LifecycleStage {
        NONE,
        ISSUED,
        UPDATED,
        REVIEWED,
        APPROVED,
        COMPLETED,
        BOUGHT,
        DELIVERED,
        VERIFIED,
        DISPUTED,
        CLOSED
    }

    struct Organization {
        bytes32 orgId;
        bytes32 metadataCommitment;
        address orgAdmin;
        bool active;
        bool requireApproval;
        uint64 registeredAt;
        uint64 updatedAt;
        bool exists;
    }

    struct IssuerKey {
        bytes32 keyId;
        bytes32 orgId;
        address ecdsaSigner;
        bytes32 actorIdentityHash;
        bytes32 pqcPublicKeyHash;
        uint32 keyVersion;
        uint8 roleMask;
        bool active;
        uint64 registeredAt;
        uint64 expiresAt;
        uint64 revokedAt;
        bool exists;
    }

    struct DocumentRecord {
        bytes32 docId;
        bytes32 orgId;
        bytes32 merkleRoot;
        bytes32 fileHash;
        bytes32 contentHash;
        bytes32 storageCommitment;
        bytes32 docTypeHash;
        bytes32 issuerKeyId;
        bytes32 approverKeyId;
        bytes32 previousDocId;
        bytes32 supersededByDocId;
        bytes32 pqcSignatureHash;
        bytes32 revokeReasonHash;
        uint32 version;
        uint32 totalChunks;
        uint32 totalTokens;
        uint64 anchoredAt;
        uint64 updatedAt;
        DocStatus status;
        LifecycleStage currentStage;
        bool exists;
    }

    struct ProcessStep {
        uint32 stepIndex;
        LifecycleStage stage;
        bytes32 actorIdHash;
        bytes32 evidenceHash;
        bytes32 notesHash;
        bytes32 keyId;
        bytes32 pqcSignatureHash;
        uint64 timestamp;
    }

    struct AnchorParams {
        bytes32 docId;
        bytes32 orgId;
        bytes32 merkleRoot;
        bytes32 fileHash;
        bytes32 contentHash;
        bytes32 storageCommitment;
        uint32 totalChunks;
        uint32 totalTokens;
        bytes32 docTypeHash;
        bytes32 previousDocId;
        bytes32 keyId;
        bytes32 pqcSignatureHash;
        uint256 deadline;
    }

    struct StepParams {
        bytes32 docId;
        LifecycleStage stage;
        bytes32 actorIdHash;
        bytes32 evidenceHash;
        bytes32 notesHash;
        bytes32 keyId;
        bytes32 pqcSignatureHash;
        uint256 deadline;
    }

    // -------------------------------------------------------------------------
    // Storage
    // -------------------------------------------------------------------------

    address public owner;
    address public pendingOwner;
    bool public paused;

    mapping(address => bool) public platformAdmins;
    mapping(address => bool) public relayers;
    mapping(address => uint256) public nonces;

    mapping(bytes32 => Organization) private organizations;
    mapping(bytes32 => IssuerKey) private issuerKeys;
    mapping(bytes32 => DocumentRecord) private documents;
    mapping(bytes32 => ProcessStep[]) private documentSteps;

    // Multi-document paginated indices (eliminates hash collisions)
    mapping(bytes32 => bytes32[]) private docsByFileHash;
    mapping(bytes32 => bytes32[]) private docsByMerkleRoot;
    mapping(bytes32 => bytes32[]) private docsByContentHash;

    uint256 public organizationCount;
    uint256 public documentCount;

    // -------------------------------------------------------------------------
    // Events (Privacy-preserving: commitments & hashes only, no PII)
    // -------------------------------------------------------------------------

    event OwnershipTransferStarted(address indexed previousOwner, address indexed newOwner);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    event Paused(address indexed account);
    event Unpaused(address indexed account);
    event PlatformAdminUpdated(address indexed admin, bool allowed);
    event RelayerUpdated(address indexed relayer, bool allowed);

    event OrganizationRegistered(
        bytes32 indexed orgId,
        bytes32 metadataCommitment,
        address indexed orgAdmin,
        bool requireApproval,
        uint256 timestamp
    );
    event OrganizationStatusChanged(
        bytes32 indexed orgId,
        bool active,
        address indexed actor,
        uint256 timestamp
    );
    event OrganizationApprovalPolicyChanged(
        bytes32 indexed orgId,
        bool requireApproval,
        address indexed actor
    );
    event OrganizationAdminTransferred(
        bytes32 indexed orgId,
        address indexed previousAdmin,
        address indexed newAdmin
    );

    event IssuerKeyRegistered(
        bytes32 indexed orgId,
        bytes32 indexed keyId,
        address indexed ecdsaSigner,
        bytes32 actorIdentityHash,
        bytes32 pqcPublicKeyHash,
        uint32 keyVersion,
        uint8 roleMask,
        uint64 expiresAt
    );
    event IssuerKeyRevoked(
        bytes32 indexed orgId,
        bytes32 indexed keyId,
        uint256 timestamp
    );

    event DocumentAnchored(
        bytes32 indexed docId,
        bytes32 indexed orgId,
        bytes32 merkleRoot,
        bytes32 fileHash,
        bytes32 contentHash,
        bytes32 storageCommitment,
        bytes32 indexed keyId,
        bytes32 pqcSignatureHash,
        uint32 version,
        DocStatus status,
        uint256 timestamp
    );
    event DocumentApproved(
        bytes32 indexed docId,
        bytes32 indexed orgId,
        bytes32 indexed approverKeyId,
        bytes32 pqcSignatureHash,
        uint256 timestamp
    );
    event DocumentSuperseded(
        bytes32 indexed previousDocId,
        bytes32 indexed newDocId,
        bytes32 indexed orgId,
        uint256 timestamp
    );
    event DocumentRevoked(
        bytes32 indexed docId,
        bytes32 indexed orgId,
        bytes32 revokeReasonHash,
        bytes32 indexed revokerKeyId,
        bytes32 pqcSignatureHash,
        uint256 timestamp
    );
    event ProcessStepRecorded(
        bytes32 indexed docId,
        bytes32 indexed orgId,
        uint32 indexed stepIndex,
        LifecycleStage stage,
        bytes32 actorIdHash,
        bytes32 evidenceHash,
        bytes32 keyId,
        bytes32 pqcSignatureHash,
        uint256 timestamp
    );

    // -------------------------------------------------------------------------
    // Modifiers
    // -------------------------------------------------------------------------

    modifier onlyOwner() {
        require(msg.sender == owner, "Only owner");
        _;
    }

    modifier onlyPlatformAdmin() {
        require(platformAdmins[msg.sender], "Only platform admin");
        _;
    }

    modifier onlyRelayer() {
        require(relayers[msg.sender], "Only authorized relayer");
        _;
    }

    modifier whenNotPaused() {
        require(!paused, "Contract is paused");
        _;
    }

    // -------------------------------------------------------------------------
    // Constructor
    // -------------------------------------------------------------------------

    constructor(address initialOwner) {
        address resolvedOwner = initialOwner == address(0) ? msg.sender : initialOwner;
        owner = resolvedOwner;
        platformAdmins[resolvedOwner] = true;
        relayers[resolvedOwner] = true;

        emit OwnershipTransferred(address(0), resolvedOwner);
        emit PlatformAdminUpdated(resolvedOwner, true);
        emit RelayerUpdated(resolvedOwner, true);

        CACHED_CHAIN_ID = block.chainid;
        CACHED_DOMAIN_SEPARATOR = _buildDomainSeparator(block.chainid);

        // Register explicit platform organization
        organizations[PLATFORM_ORG_ID] = Organization({
            orgId: PLATFORM_ORG_ID,
            metadataCommitment: PLATFORM_ORG_ID,
            orgAdmin: resolvedOwner,
            active: true,
            requireApproval: false,
            registeredAt: uint64(block.timestamp),
            updatedAt: uint64(block.timestamp),
            exists: true
        });
        organizationCount = 1;

        emit OrganizationRegistered(
            PLATFORM_ORG_ID,
            PLATFORM_ORG_ID,
            resolvedOwner,
            false,
            block.timestamp
        );
    }

    // -------------------------------------------------------------------------
    // Ownership, Admin, Relayer & Pause Controls
    // -------------------------------------------------------------------------

    function transferOwnership(address _newOwner) external onlyOwner {
        require(_newOwner != address(0), "Zero address");
        require(_newOwner != owner, "Already owner");
        pendingOwner = _newOwner;
        emit OwnershipTransferStarted(owner, _newOwner);
    }

    function acceptOwnership() external {
        require(msg.sender == pendingOwner, "Only pending owner");
        address prev = owner;
        owner = msg.sender;
        pendingOwner = address(0);

        // Explicitly revoke previous owner privileges to close Bug #7
        platformAdmins[prev] = false;
        relayers[prev] = false;
        emit PlatformAdminUpdated(prev, false);
        emit RelayerUpdated(prev, false);

        platformAdmins[msg.sender] = true;
        relayers[msg.sender] = true;
        emit PlatformAdminUpdated(msg.sender, true);
        emit RelayerUpdated(msg.sender, true);
        emit OwnershipTransferred(prev, msg.sender);
    }

    function setPlatformAdmin(address _admin, bool _allowed) external onlyOwner {
        require(_admin != address(0), "Zero address");
        platformAdmins[_admin] = _allowed;
        emit PlatformAdminUpdated(_admin, _allowed);
    }

    function setRelayer(address _relayer, bool _allowed) external onlyOwner {
        require(_relayer != address(0), "Zero address");
        relayers[_relayer] = _allowed;
        emit RelayerUpdated(_relayer, _allowed);
    }

    function pause() external onlyOwner {
        require(!paused, "Already paused");
        paused = true;
        emit Paused(msg.sender);
    }

    function unpause() external onlyOwner {
        require(paused, "Not paused");
        paused = false;
        emit Unpaused(msg.sender);
    }

    // -------------------------------------------------------------------------
    // Organization Management (Scoped Admin Only — Relayers Cannot Deactivate)
    // -------------------------------------------------------------------------

    function registerOrganization(
        bytes32 _orgId,
        bytes32 _metadataCommitment,
        address _orgAdmin,
        bool _requireApproval
    ) external onlyPlatformAdmin whenNotPaused {
        require(_orgId != bytes32(0), "orgId required");
        require(_orgId != PLATFORM_ORG_ID, "Reserved platform orgId");
        require(_orgAdmin != address(0), "orgAdmin required");
        require(!organizations[_orgId].exists, "Organization already registered");

        organizations[_orgId] = Organization({
            orgId: _orgId,
            metadataCommitment: _metadataCommitment,
            orgAdmin: _orgAdmin,
            active: true,
            requireApproval: _requireApproval,
            registeredAt: uint64(block.timestamp),
            updatedAt: uint64(block.timestamp),
            exists: true
        });
        organizationCount += 1;

        emit OrganizationRegistered(
            _orgId,
            _metadataCommitment,
            _orgAdmin,
            _requireApproval,
            block.timestamp
        );
    }

    function setOrganizationStatus(bytes32 _orgId, bool _active) external whenNotPaused {
        Organization storage org = organizations[_orgId];
        require(org.exists, "Organization not found");
        require(
            platformAdmins[msg.sender] || msg.sender == org.orgAdmin,
            "Only platform or org admin"
        );
        org.active = _active;
        org.updatedAt = uint64(block.timestamp);
        emit OrganizationStatusChanged(_orgId, _active, msg.sender, block.timestamp);
    }

    function setOrganizationApprovalPolicy(
        bytes32 _orgId,
        bool _requireApproval
    ) external whenNotPaused {
        Organization storage org = organizations[_orgId];
        require(org.exists, "Organization not found");
        require(
            msg.sender == org.orgAdmin || platformAdmins[msg.sender],
            "Only org or platform admin"
        );
        org.requireApproval = _requireApproval;
        org.updatedAt = uint64(block.timestamp);
        emit OrganizationApprovalPolicyChanged(_orgId, _requireApproval, msg.sender);
    }

    function transferOrganizationAdmin(
        bytes32 _orgId,
        address _newAdmin
    ) external whenNotPaused {
        require(_newAdmin != address(0), "Zero address");
        Organization storage org = organizations[_orgId];
        require(org.exists, "Organization not found");
        require(
            msg.sender == org.orgAdmin || platformAdmins[msg.sender],
            "Only org or platform admin"
        );
        address prev = org.orgAdmin;
        org.orgAdmin = _newAdmin;
        org.updatedAt = uint64(block.timestamp);
        emit OrganizationAdminTransferred(_orgId, prev, _newAdmin);
    }

    // -------------------------------------------------------------------------
    // Issuer Key Lifecycle & Rotation (Direct or OrgAdmin EIP-712 Signature)
    // -------------------------------------------------------------------------

    function registerIssuerKey(
        bytes32 _keyId,
        bytes32 _orgId,
        address _ecdsaSigner,
        bytes32 _actorIdentityHash,
        bytes32 _pqcPublicKeyHash,
        uint32 _keyVersion,
        uint8 _roleMask,
        uint64 _expiresAt
    ) external whenNotPaused {
        Organization storage org = organizations[_orgId];
        require(org.exists && org.active, "Organization inactive or missing");
        require(
            msg.sender == org.orgAdmin ||
                (_orgId == PLATFORM_ORG_ID && platformAdmins[msg.sender]),
            "Only org admin"
        );
        _createIssuerKey(
            _keyId,
            _orgId,
            _ecdsaSigner,
            _actorIdentityHash,
            _pqcPublicKeyHash,
            _keyVersion,
            _roleMask,
            _expiresAt
        );
    }

    function registerIssuerKeyBySig(
        bytes32 _keyId,
        bytes32 _orgId,
        address _ecdsaSigner,
        bytes32 _actorIdentityHash,
        bytes32 _pqcPublicKeyHash,
        uint32 _keyVersion,
        uint8 _roleMask,
        uint64 _expiresAt,
        uint256 _deadline,
        bytes calldata _orgAdminSig
    ) external onlyRelayer whenNotPaused {
        require(block.timestamp <= _deadline, "Signature expired");
        Organization storage org = organizations[_orgId];
        require(org.exists && org.active, "Organization inactive or missing");

        uint256 currentNonce = nonces[org.orgAdmin];
        bytes32 structHash = keccak256(
            abi.encode(
                REGISTER_KEY_TYPEHASH,
                _keyId,
                _orgId,
                _ecdsaSigner,
                _actorIdentityHash,
                _pqcPublicKeyHash,
                _keyVersion,
                _roleMask,
                _expiresAt,
                currentNonce,
                _deadline
            )
        );
        _verifyTypedSignature(org.orgAdmin, structHash, _orgAdminSig);
        nonces[org.orgAdmin] = currentNonce + 1;

        _createIssuerKey(
            _keyId,
            _orgId,
            _ecdsaSigner,
            _actorIdentityHash,
            _pqcPublicKeyHash,
            _keyVersion,
            _roleMask,
            _expiresAt
        );
    }

    function revokeIssuerKey(bytes32 _keyId) external whenNotPaused {
        IssuerKey storage key = issuerKeys[_keyId];
        require(key.exists && key.active, "Key inactive or missing");
        Organization storage org = organizations[key.orgId];
        require(
            msg.sender == org.orgAdmin || platformAdmins[msg.sender],
            "Only org or platform admin"
        );
        key.active = false;
        key.revokedAt = uint64(block.timestamp);
        emit IssuerKeyRevoked(key.orgId, _keyId, block.timestamp);
    }

    function revokeIssuerKeyBySig(
        bytes32 _keyId,
        uint256 _deadline,
        bytes calldata _orgAdminSig
    ) external onlyRelayer whenNotPaused {
        require(block.timestamp <= _deadline, "Signature expired");
        IssuerKey storage key = issuerKeys[_keyId];
        require(key.exists && key.active, "Key inactive or missing");
        Organization storage org = organizations[key.orgId];

        uint256 currentNonce = nonces[org.orgAdmin];
        bytes32 structHash = keccak256(
            abi.encode(
                REVOKE_KEY_TYPEHASH,
                _keyId,
                key.orgId,
                currentNonce,
                _deadline
            )
        );
        _verifyTypedSignature(org.orgAdmin, structHash, _orgAdminSig);
        nonces[org.orgAdmin] = currentNonce + 1;

        key.active = false;
        key.revokedAt = uint64(block.timestamp);
        emit IssuerKeyRevoked(key.orgId, _keyId, block.timestamp);
    }

    // -------------------------------------------------------------------------
    // Document Anchoring, 2-Party Approval, Versioning & Revocation
    // -------------------------------------------------------------------------

    function anchorDocument(
        AnchorParams calldata p,
        bytes calldata _issuerSig
    ) external onlyRelayer whenNotPaused {
        require(p.docId != bytes32(0), "docId required");
        require(p.orgId != bytes32(0), "orgId required");
        require(p.fileHash != bytes32(0), "fileHash required");
        require(p.contentHash != bytes32(0), "contentHash required");
        require(block.timestamp <= p.deadline, "Signature expired");
        require(!documents[p.docId].exists, "Document already anchored");

        Organization storage org = organizations[p.orgId];
        require(org.exists, "Organization not registered");
        require(org.active, "Organization inactive");

        IssuerKey storage key = _requireValidKey(p.keyId, p.orgId, ROLE_ISSUER);
        uint256 currentNonce = nonces[key.ecdsaSigner];

        bytes32 structHash = keccak256(
            abi.encode(
                ANCHOR_TYPEHASH,
                p.docId,
                p.orgId,
                p.merkleRoot,
                p.fileHash,
                p.contentHash,
                p.storageCommitment,
                p.totalChunks,
                p.totalTokens,
                p.docTypeHash,
                p.previousDocId,
                p.keyId,
                p.pqcSignatureHash,
                currentNonce,
                p.deadline
            )
        );
        _verifyTypedSignature(key.ecdsaSigner, structHash, _issuerSig);
        nonces[key.ecdsaSigner] = currentNonce + 1;

        uint32 version = 1;
        if (p.previousDocId != bytes32(0)) {
            DocumentRecord storage prev = documents[p.previousDocId];
            require(prev.exists, "Previous doc not found");
            require(prev.orgId == p.orgId, "Cross-org versioning forbidden");
            require(prev.status == DocStatus.ACTIVE, "Previous doc not active");
            require(prev.supersededByDocId == bytes32(0), "Previous doc already superseded");
            version = prev.version + 1;
        }

        DocStatus initialStatus = org.requireApproval
            ? DocStatus.PENDING_APPROVAL
            : DocStatus.ACTIVE;
        LifecycleStage initialStage = org.requireApproval
            ? LifecycleStage.NONE
            : LifecycleStage.ISSUED;

        documents[p.docId] = DocumentRecord({
            docId: p.docId,
            orgId: p.orgId,
            merkleRoot: p.merkleRoot,
            fileHash: p.fileHash,
            contentHash: p.contentHash,
            storageCommitment: p.storageCommitment,
            docTypeHash: p.docTypeHash,
            issuerKeyId: p.keyId,
            approverKeyId: bytes32(0),
            previousDocId: p.previousDocId,
            supersededByDocId: bytes32(0),
            pqcSignatureHash: p.pqcSignatureHash,
            revokeReasonHash: bytes32(0),
            version: version,
            totalChunks: p.totalChunks,
            totalTokens: p.totalTokens,
            anchoredAt: uint64(block.timestamp),
            updatedAt: uint64(block.timestamp),
            status: initialStatus,
            currentStage: initialStage,
            exists: true
        });

        docsByFileHash[p.fileHash].push(p.docId);
        if (p.merkleRoot != bytes32(0)) {
            docsByMerkleRoot[p.merkleRoot].push(p.docId);
        }
        docsByContentHash[p.contentHash].push(p.docId);
        documentCount += 1;

        if (initialStatus == DocStatus.ACTIVE) {
            if (p.previousDocId != bytes32(0)) {
                _supersedePrevious(p.previousDocId, p.docId, p.orgId);
            }
            _appendStep(
                p.docId,
                p.orgId,
                LifecycleStage.ISSUED,
                p.keyId,
                p.contentHash,
                bytes32(0),
                p.keyId,
                p.pqcSignatureHash
            );
        }

        emit DocumentAnchored(
            p.docId,
            p.orgId,
            p.merkleRoot,
            p.fileHash,
            p.contentHash,
            p.storageCommitment,
            p.keyId,
            p.pqcSignatureHash,
            version,
            initialStatus,
            block.timestamp
        );
    }

    function approveDocument(
        bytes32 _docId,
        bytes32 _approverKeyId,
        bytes32 _pqcSignatureHash,
        uint256 _deadline,
        bytes calldata _approverSig
    ) external onlyRelayer whenNotPaused {
        require(block.timestamp <= _deadline, "Signature expired");
        DocumentRecord storage doc = documents[_docId];
        require(doc.exists, "Document not found");
        require(doc.status == DocStatus.PENDING_APPROVAL, "Not pending approval");
        require(organizations[doc.orgId].active, "Organization inactive");
        require(_approverKeyId != doc.issuerKeyId, "Issuer cannot self-approve");

        IssuerKey storage key = _requireValidKey(_approverKeyId, doc.orgId, ROLE_APPROVER);
        IssuerKey storage issuerKey = issuerKeys[doc.issuerKeyId];
        require(key.ecdsaSigner != issuerKey.ecdsaSigner, "Same signer cannot self-approve");
        require(
            key.actorIdentityHash == bytes32(0) ||
                issuerKey.actorIdentityHash == bytes32(0) ||
                key.actorIdentityHash != issuerKey.actorIdentityHash,
            "Same actor cannot self-approve"
        );
        uint256 currentNonce = nonces[key.ecdsaSigner];

        bytes32 structHash = keccak256(
            abi.encode(
                APPROVE_TYPEHASH,
                _docId,
                _approverKeyId,
                _pqcSignatureHash,
                currentNonce,
                _deadline
            )
        );
        _verifyTypedSignature(key.ecdsaSigner, structHash, _approverSig);
        nonces[key.ecdsaSigner] = currentNonce + 1;

        doc.status = DocStatus.ACTIVE;
        doc.approverKeyId = _approverKeyId;
        doc.currentStage = LifecycleStage.ISSUED;
        doc.updatedAt = uint64(block.timestamp);

        if (doc.previousDocId != bytes32(0)) {
            _supersedePrevious(doc.previousDocId, _docId, doc.orgId);
        }

        _appendStep(
            _docId,
            doc.orgId,
            LifecycleStage.ISSUED,
            _approverKeyId,
            doc.contentHash,
            bytes32(0),
            _approverKeyId,
            _pqcSignatureHash
        );

        emit DocumentApproved(
            _docId,
            doc.orgId,
            _approverKeyId,
            _pqcSignatureHash,
            block.timestamp
        );
    }

    function revokeDocument(
        bytes32 _docId,
        bytes32 _revokeReasonHash,
        bytes32 _revokerKeyId,
        bytes32 _pqcSignatureHash,
        uint256 _deadline,
        bytes calldata _revokerSig
    ) external onlyRelayer whenNotPaused {
        require(block.timestamp <= _deadline, "Signature expired");
        DocumentRecord storage doc = documents[_docId];
        require(doc.exists, "Document not found");
        require(
            doc.status == DocStatus.ACTIVE || doc.status == DocStatus.PENDING_APPROVAL,
            "Document in terminal state"
        );

        IssuerKey storage key = _requireValidKey(_revokerKeyId, doc.orgId, ROLE_REVOKER);
        uint256 currentNonce = nonces[key.ecdsaSigner];

        bytes32 structHash = keccak256(
            abi.encode(
                REVOKE_TYPEHASH,
                _docId,
                _revokeReasonHash,
                _revokerKeyId,
                _pqcSignatureHash,
                currentNonce,
                _deadline
            )
        );
        _verifyTypedSignature(key.ecdsaSigner, structHash, _revokerSig);
        nonces[key.ecdsaSigner] = currentNonce + 1;

        doc.status = DocStatus.REVOKED;
        doc.revokeReasonHash = _revokeReasonHash;
        doc.updatedAt = uint64(block.timestamp);

        emit DocumentRevoked(
            _docId,
            doc.orgId,
            _revokeReasonHash,
            _revokerKeyId,
            _pqcSignatureHash,
            block.timestamp
        );
    }

    // -------------------------------------------------------------------------
    // Lifecycle State Machine (Enforced Transitions + Signature Verification)
    // -------------------------------------------------------------------------

    function recordProcessStep(
        StepParams calldata p,
        bytes calldata _operatorSig
    ) external onlyRelayer whenNotPaused returns (uint32 stepIndex) {
        require(block.timestamp <= p.deadline, "Signature expired");
        DocumentRecord storage doc = documents[p.docId];
        require(doc.exists, "Document not found");
        require(doc.status == DocStatus.ACTIVE, "Document not active");
        require(organizations[doc.orgId].active, "Organization inactive");
        require(
            _isValidTransition(doc.currentStage, p.stage),
            "Invalid lifecycle transition"
        );

        IssuerKey storage key = _requireValidKey(p.keyId, doc.orgId, ROLE_OPERATOR);
        uint256 currentNonce = nonces[key.ecdsaSigner];

        bytes32 structHash = keccak256(
            abi.encode(
                STEP_TYPEHASH,
                p.docId,
                uint8(p.stage),
                p.actorIdHash,
                p.evidenceHash,
                p.notesHash,
                p.keyId,
                p.pqcSignatureHash,
                currentNonce,
                p.deadline
            )
        );
        _verifyTypedSignature(key.ecdsaSigner, structHash, _operatorSig);
        nonces[key.ecdsaSigner] = currentNonce + 1;

        doc.currentStage = p.stage;
        doc.updatedAt = uint64(block.timestamp);

        stepIndex = _appendStep(
            p.docId,
            doc.orgId,
            p.stage,
            p.actorIdHash,
            p.evidenceHash,
            p.notesHash,
            p.keyId,
            p.pqcSignatureHash
        );
    }

    // -------------------------------------------------------------------------
    // Merkle Proof Verification & Read Queries (Paginated)
    // -------------------------------------------------------------------------

    /**
     * @notice Computes domain-separated SHA-256 Merkle root from a leaf hash (sha256(0x00 || chunk)),
     *         sibling proof array, and 0-based leaf index using sha256(0x01 || left || right).
     */
    function computeMerkleRoot(
        bytes32 _leafHash,
        bytes32[] calldata _proof,
        uint256 _leafIndex
    ) public pure returns (bytes32 computed) {
        computed = _leafHash;
        uint256 idx = _leafIndex;
        for (uint256 i = 0; i < _proof.length; i++) {
            bytes32 sibling = _proof[i];
            if ((idx & 1) == 0) {
                computed = sha256(abi.encodePacked(uint8(0x01), computed, sibling));
            } else {
                computed = sha256(abi.encodePacked(uint8(0x01), sibling, computed));
            }
            idx >>= 1;
        }
    }

    function verifyMerkleProof(
        bytes32 _docId,
        bytes32 _leafHash,
        bytes32[] calldata _proof,
        uint256 _leafIndex
    ) external view returns (bool) {
        DocumentRecord storage doc = documents[_docId];
        if (
            !doc.exists ||
            doc.status != DocStatus.ACTIVE ||
            doc.merkleRoot == bytes32(0) ||
            _leafHash == bytes32(0) ||
            doc.totalChunks == 0 ||
            _leafIndex >= doc.totalChunks ||
            _proof.length > 32 ||
            _proof.length != _expectedTreeDepth(doc.totalChunks)
        ) {
            return false;
        }
        return computeMerkleRoot(_leafHash, _proof, _leafIndex) == doc.merkleRoot;
    }

    function verifyHistoricalMerkleProof(
        bytes32 _docId,
        bytes32 _leafHash,
        bytes32[] calldata _proof,
        uint256 _leafIndex
    ) external view returns (bool rootMatched, DocStatus status, bytes32 supersededBy) {
        DocumentRecord storage doc = documents[_docId];
        if (
            !doc.exists ||
            doc.merkleRoot == bytes32(0) ||
            _leafHash == bytes32(0) ||
            doc.totalChunks == 0 ||
            _leafIndex >= doc.totalChunks ||
            _proof.length > 32 ||
            _proof.length != _expectedTreeDepth(doc.totalChunks)
        ) {
            return (false, doc.status, doc.supersededByDocId);
        }
        return (
            computeMerkleRoot(_leafHash, _proof, _leafIndex) == doc.merkleRoot,
            doc.status,
            doc.supersededByDocId
        );
    }

    function getOrganization(bytes32 _orgId)
        external
        view
        returns (Organization memory)
    {
        return organizations[_orgId];
    }

    function getIssuerKey(bytes32 _keyId)
        external
        view
        returns (IssuerKey memory)
    {
        return issuerKeys[_keyId];
    }

    function getDocument(bytes32 _docId)
        external
        view
        returns (DocumentRecord memory)
    {
        return documents[_docId];
    }

    function getProcessSteps(
        bytes32 _docId,
        uint256 _offset,
        uint256 _limit
    ) external view returns (ProcessStep[] memory steps, uint256 total) {
        ProcessStep[] storage all = documentSteps[_docId];
        total = all.length;
        if (_offset >= total || _limit == 0) {
            return (new ProcessStep[](0), total);
        }
        uint256 end = _offset + _limit;
        if (end > total) end = total;
        uint256 count = end - _offset;
        steps = new ProcessStep[](count);
        for (uint256 i = 0; i < count; i++) {
            steps[i] = all[_offset + i];
        }
    }

    function getDocsByFileHash(
        bytes32 _fileHash,
        uint256 _offset,
        uint256 _limit
    ) external view returns (bytes32[] memory docIds, uint256 total) {
        return _paginateIds(docsByFileHash[_fileHash], _offset, _limit);
    }

    function getDocsByMerkleRoot(
        bytes32 _merkleRoot,
        uint256 _offset,
        uint256 _limit
    ) external view returns (bytes32[] memory docIds, uint256 total) {
        return _paginateIds(docsByMerkleRoot[_merkleRoot], _offset, _limit);
    }

    function getDocsByContentHash(
        bytes32 _contentHash,
        uint256 _offset,
        uint256 _limit
    ) external view returns (bytes32[] memory docIds, uint256 total) {
        return _paginateIds(docsByContentHash[_contentHash], _offset, _limit);
    }

    function domainSeparator() public view returns (bytes32) {
        if (block.chainid == CACHED_CHAIN_ID) {
            return CACHED_DOMAIN_SEPARATOR;
        }
        return _buildDomainSeparator(block.chainid);
    }

    // -------------------------------------------------------------------------
    // Internal Helpers
    // -------------------------------------------------------------------------

    function _buildDomainSeparator(uint256 chainId) private view returns (bytes32) {
        return keccak256(
            abi.encode(
                EIP712_DOMAIN_TYPEHASH,
                DOMAIN_NAME_HASH,
                DOMAIN_VERSION_HASH,
                chainId,
                address(this)
            )
        );
    }

    function _createIssuerKey(
        bytes32 _keyId,
        bytes32 _orgId,
        address _ecdsaSigner,
        bytes32 _actorIdentityHash,
        bytes32 _pqcPublicKeyHash,
        uint32 _keyVersion,
        uint8 _roleMask,
        uint64 _expiresAt
    ) private {
        require(_keyId != bytes32(0), "keyId required");
        require(_ecdsaSigner != address(0), "ecdsaSigner required");
        require(_actorIdentityHash != bytes32(0), "actorIdentityHash required");
        require(_roleMask != 0, "roleMask required");
        require(!issuerKeys[_keyId].exists, "keyId already exists");
        if (_expiresAt != 0) {
            require(_expiresAt > block.timestamp, "expiresAt in past");
        }

        issuerKeys[_keyId] = IssuerKey({
            keyId: _keyId,
            orgId: _orgId,
            ecdsaSigner: _ecdsaSigner,
            actorIdentityHash: _actorIdentityHash,
            pqcPublicKeyHash: _pqcPublicKeyHash,
            keyVersion: _keyVersion == 0 ? 1 : _keyVersion,
            roleMask: _roleMask,
            active: true,
            registeredAt: uint64(block.timestamp),
            expiresAt: _expiresAt,
            revokedAt: 0,
            exists: true
        });

        emit IssuerKeyRegistered(
            _orgId,
            _keyId,
            _ecdsaSigner,
            _actorIdentityHash,
            _pqcPublicKeyHash,
            issuerKeys[_keyId].keyVersion,
            _roleMask,
            _expiresAt
        );
    }

    function _expectedTreeDepth(uint256 totalChunks) private pure returns (uint256 depth) {
        if (totalChunks <= 1) return 0;
        uint256 n = totalChunks - 1;
        while (n > 0) {
            depth++;
            n >>= 1;
        }
    }

    function _requireValidKey(
        bytes32 _keyId,
        bytes32 _orgId,
        uint8 _requiredRole
    ) private view returns (IssuerKey storage key) {
        key = issuerKeys[_keyId];
        require(key.exists, "Issuer key not found");
        require(key.orgId == _orgId, "Key belongs to another organization");
        require(key.active, "Issuer key revoked");
        require(key.expiresAt == 0 || block.timestamp <= key.expiresAt, "Issuer key expired");
        require(
            (key.roleMask & _requiredRole) == _requiredRole,
            "Key lacks required role"
        );
    }

    function _verifyTypedSignature(
        address _expectedSigner,
        bytes32 _structHash,
        bytes calldata _sig
    ) private view {
        require(_sig.length == 65, "Invalid signature length");
        bytes32 digest = keccak256(
            abi.encodePacked("\x19\x01", domainSeparator(), _structHash)
        );

        bytes32 r;
        bytes32 s;
        uint8 v;
        assembly {
            r := calldataload(_sig.offset)
            s := calldataload(add(_sig.offset, 32))
            v := byte(0, calldataload(add(_sig.offset, 64)))
        }
        if (v < 27) v += 27;
        require(v == 27 || v == 28, "Invalid signature v");
        require(uint256(s) <= SECP256K1_N_DIV_2, "Invalid signature s");

        address recovered = ecrecover(digest, v, r, s);
        require(recovered != address(0) && recovered == _expectedSigner, "Invalid signature");
    }

    function _supersedePrevious(
        bytes32 _previousDocId,
        bytes32 _newDocId,
        bytes32 _orgId
    ) private {
        DocumentRecord storage prev = documents[_previousDocId];
        require(prev.status == DocStatus.ACTIVE, "Previous doc not active");
        require(prev.supersededByDocId == bytes32(0), "Previous doc already superseded");
        prev.status = DocStatus.SUPERSEDED;
        prev.supersededByDocId = _newDocId;
        prev.updatedAt = uint64(block.timestamp);
        emit DocumentSuperseded(_previousDocId, _newDocId, _orgId, block.timestamp);
    }

    function _appendStep(
        bytes32 _docId,
        bytes32 _orgId,
        LifecycleStage _stage,
        bytes32 _actorIdHash,
        bytes32 _evidenceHash,
        bytes32 _notesHash,
        bytes32 _keyId,
        bytes32 _pqcSignatureHash
    ) private returns (uint32 stepIndex) {
        stepIndex = uint32(documentSteps[_docId].length + 1);
        documentSteps[_docId].push(
            ProcessStep({
                stepIndex: stepIndex,
                stage: _stage,
                actorIdHash: _actorIdHash,
                evidenceHash: _evidenceHash,
                notesHash: _notesHash,
                keyId: _keyId,
                pqcSignatureHash: _pqcSignatureHash,
                timestamp: uint64(block.timestamp)
            })
        );
        emit ProcessStepRecorded(
            _docId,
            _orgId,
            stepIndex,
            _stage,
            _actorIdHash,
            _evidenceHash,
            _keyId,
            _pqcSignatureHash,
            block.timestamp
        );
    }

    function _isValidTransition(
        LifecycleStage _from,
        LifecycleStage _to
    ) private pure returns (bool) {
        if (_from == LifecycleStage.CLOSED) return false;
        if (_to == LifecycleStage.NONE || _to == LifecycleStage.ISSUED) return false;

        if (_from == LifecycleStage.ISSUED) {
            return _to != LifecycleStage.CLOSED;
        }
        if (_from == LifecycleStage.REVIEWED) {
            return
                _to == LifecycleStage.APPROVED ||
                _to == LifecycleStage.UPDATED ||
                _to == LifecycleStage.COMPLETED ||
                _to == LifecycleStage.VERIFIED ||
                _to == LifecycleStage.DISPUTED ||
                _to == LifecycleStage.CLOSED;
        }
        if (_from == LifecycleStage.VERIFIED) {
            return
                _to == LifecycleStage.UPDATED ||
                _to == LifecycleStage.DISPUTED ||
                _to == LifecycleStage.CLOSED;
        }
        if (_from == LifecycleStage.DISPUTED) {
            return
                _to == LifecycleStage.REVIEWED ||
                _to == LifecycleStage.UPDATED ||
                _to == LifecycleStage.APPROVED ||
                _to == LifecycleStage.VERIFIED ||
                _to == LifecycleStage.CLOSED;
        }
        // UPDATED, APPROVED, COMPLETED, BOUGHT, DELIVERED
        return true;
    }

    function _paginateIds(
        bytes32[] storage list,
        uint256 _offset,
        uint256 _limit
    ) private view returns (bytes32[] memory page, uint256 total) {
        total = list.length;
        if (_offset >= total || _limit == 0) {
            return (new bytes32[](0), total);
        }
        uint256 end = _offset + _limit;
        if (end > total) end = total;
        uint256 count = end - _offset;
        page = new bytes32[](count);
        for (uint256 i = 0; i < count; i++) {
            page[i] = list[_offset + i];
        }
    }
}
