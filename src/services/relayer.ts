import { ethers } from "ethers";
import { config } from "../config";
import {
  canonicalDocId,
  canonicalKeyId,
  canonicalOrgId,
  LifecycleStage,
  mapStageToEnum,
  STAGE_NAMES,
  toBytes32Hash,
} from "./merkle";
import {
  buildActorIdentityHash,
  EIP712_TYPES,
  getEip712Domain,
  getOrCreateActiveIssuerKey,
  IndependentIssuerKeyMaterial,
  markIssuerKeyRevokedInDb,
  ROLE_APPROVER,
  ROLE_ISSUER,
  ROLE_OPS_WITHOUT_APPROVER,
  ROLE_ORG_ADMIN,
  ROLE_REVOKER,
  signPayloadMlDsa65,
} from "./signer";

const TRUST_REGISTRY_V2_ABI = [
  "function PLATFORM_ORG_ID() external view returns (bytes32)",
  "function nonces(address) external view returns (uint256)",
  "function organizationCount() external view returns (uint256)",
  "function documentCount() external view returns (uint256)",
  "function registerOrganization(bytes32 _orgId, bytes32 _metadataCommitment, address _orgAdmin, bool _requireApproval) external",
  "function setOrganizationStatus(bytes32 _orgId, bool _active) external",
  "function setOrganizationApprovalPolicy(bytes32 _orgId, bool _requireApproval) external",
  "function getOrganization(bytes32 _orgId) external view returns (tuple(bytes32 orgId, bytes32 metadataCommitment, address orgAdmin, bool active, bool requireApproval, uint64 registeredAt, uint64 updatedAt, bool exists))",
  "function registerIssuerKeyBySig(bytes32 _keyId, bytes32 _orgId, address _ecdsaSigner, bytes32 _actorIdentityHash, bytes32 _pqcPublicKeyHash, uint32 _keyVersion, uint8 _roleMask, uint64 _expiresAt, uint256 _deadline, bytes _orgAdminSig) external",
  "function revokeIssuerKeyBySig(bytes32 _keyId, uint256 _deadline, bytes _orgAdminSig) external",
  "function getIssuerKey(bytes32 _keyId) external view returns (tuple(bytes32 keyId, bytes32 orgId, address ecdsaSigner, bytes32 actorIdentityHash, bytes32 pqcPublicKeyHash, uint32 keyVersion, uint8 roleMask, bool active, uint64 registeredAt, uint64 expiresAt, uint64 revokedAt, bool exists))",
  "function anchorDocument(tuple(bytes32 docId, bytes32 orgId, bytes32 merkleRoot, bytes32 fileHash, bytes32 contentHash, bytes32 storageCommitment, uint32 totalChunks, uint32 totalTokens, bytes32 docTypeHash, bytes32 previousDocId, bytes32 keyId, bytes32 pqcSignatureHash, uint256 deadline) p, bytes _issuerSig) external",
  "function approveDocument(bytes32 _docId, bytes32 _approverKeyId, bytes32 _pqcSignatureHash, uint256 _deadline, bytes _approverSig) external",
  "function revokeDocument(bytes32 _docId, bytes32 _revokeReasonHash, bytes32 _revokerKeyId, bytes32 _pqcSignatureHash, uint256 _deadline, bytes _revokerSig) external",
  "function recordProcessStep(tuple(bytes32 docId, uint8 stage, bytes32 actorIdHash, bytes32 evidenceHash, bytes32 notesHash, bytes32 keyId, bytes32 pqcSignatureHash, uint256 deadline) p, bytes _operatorSig) external returns (uint32 stepIndex)",
  "function verifyMerkleProof(bytes32 _docId, bytes32 _leafHash, bytes32[] _proof, uint256 _leafIndex) external view returns (bool)",
  "function verifyHistoricalMerkleProof(bytes32 _docId, bytes32 _leafHash, bytes32[] _proof, uint256 _leafIndex) external view returns (bool rootMatched, uint8 status, bytes32 supersededBy)",
  "function getDocument(bytes32 _docId) external view returns (tuple(bytes32 docId, bytes32 orgId, bytes32 merkleRoot, bytes32 fileHash, bytes32 contentHash, bytes32 storageCommitment, bytes32 docTypeHash, bytes32 issuerKeyId, bytes32 approverKeyId, bytes32 previousDocId, bytes32 supersededByDocId, bytes32 pqcSignatureHash, bytes32 revokeReasonHash, uint32 version, uint32 totalChunks, uint32 totalTokens, uint64 anchoredAt, uint64 updatedAt, uint8 status, uint8 currentStage, bool exists))",
  "function getProcessSteps(bytes32 _docId, uint256 _offset, uint256 _limit) external view returns (tuple(uint32 stepIndex, uint8 stage, bytes32 actorIdHash, bytes32 evidenceHash, bytes32 notesHash, bytes32 keyId, bytes32 pqcSignatureHash, uint64 timestamp)[] steps, uint256 total)",
  "function getDocsByFileHash(bytes32 _fileHash, uint256 _offset, uint256 _limit) external view returns (bytes32[] docIds, uint256 total)",
  "function getDocsByMerkleRoot(bytes32 _merkleRoot, uint256 _offset, uint256 _limit) external view returns (bytes32[] docIds, uint256 total)",
];

const DOC_STATUS_LABELS: Record<number, string> = {
  0: "NONE",
  1: "PENDING_APPROVAL",
  2: "ACTIVE",
  3: "SUPERSEDED",
  4: "REVOKED",
};

export interface OnChainTxResult {
  anchored: boolean;
  txHash: string | null;
  blockNumber: number | null;
  blockHash: string | null;
  contractAddress: string | null;
  relayerAddress: string | null;
  explorerUrl: string | null;
  network: string;
  keyIdLabel?: string;
  keyId?: string;
  signerAddress?: string;
  ecdsaSignature?: string;
  pqcAlgorithm?: string;
  pqcSignatureB64?: string;
  pqcSignatureHash?: string;
  error?: string;
}

class ArbitrumRelayerService {
  private provider: ethers.JsonRpcProvider | null = null;
  private txQueue: Promise<unknown> = Promise.resolve();

  private getChainId(): number {
    return config.chainNetwork === "arbitrumSepolia" ? 421614 : 42161;
  }

  private getProvider(): ethers.JsonRpcProvider {
    if (!this.provider) {
      this.provider = new ethers.JsonRpcProvider(config.rpcUrl, this.getChainId(), {
        staticNetwork: true,
      });
    }
    return this.provider;
  }

  public isWriteConfigured(): boolean {
    return Boolean(
      config.rpcUrl && config.privateKey && config.trustRegistryAddress
    );
  }

  private getWriteContract(): {
    contract: ethers.Contract;
    wallet: ethers.Wallet;
  } {
    if (!config.privateKey) {
      throw new Error("RELAYER_PRIVATE_KEY is not configured");
    }
    if (!config.trustRegistryAddress) {
      throw new Error("TRUST_REGISTRY_ADDRESS is not configured");
    }
    const wallet = new ethers.Wallet(config.privateKey, this.getProvider());
    const contract = new ethers.Contract(
      config.trustRegistryAddress,
      TRUST_REGISTRY_V2_ABI,
      wallet
    );
    return { contract, wallet };
  }

  private getReadContract(): ethers.Contract | null {
    if (!config.trustRegistryAddress) return null;
    return new ethers.Contract(
      config.trustRegistryAddress,
      TRUST_REGISTRY_V2_ABI,
      this.getProvider()
    );
  }

  private enqueueTx<T>(work: () => Promise<T>): Promise<T> {
    const run = this.txQueue.then(work, work);
    this.txQueue = run.catch(() => undefined);
    return run;
  }

  private async sendContractTx(
    label: string,
    callFn: (
      contract: ethers.Contract,
      relayerWallet: ethers.Wallet
    ) => Promise<{
      tx: ethers.TransactionResponse;
      keyIdLabel?: string;
      keyId?: string;
      signerAddress?: string;
      ecdsaSignature?: string;
      pqcAlgorithm?: string;
      pqcSignatureB64?: string;
      pqcSignatureHash?: string;
    }>
  ): Promise<OnChainTxResult> {
    if (!this.isWriteConfigured()) {
      return {
        anchored: false,
        txHash: null,
        blockNumber: null,
        blockHash: null,
        contractAddress: config.trustRegistryAddress || null,
        relayerAddress: null,
        explorerUrl: null,
        network: config.chainNetwork,
        error: `${label}: relayer secrets (RELAYER_PRIVATE_KEY / TRUST_REGISTRY_ADDRESS) not configured`,
      };
    }

    return this.enqueueTx(async () => {
      const { contract, wallet } = this.getWriteContract();
      const res = await callFn(contract, wallet);
      const receipt = await res.tx.wait();
      if (!receipt || receipt.status !== 1) {
        throw new Error(`${label} transaction reverted on-chain`);
      }
      const txHash = receipt.hash || res.tx.hash;
      return {
        anchored: true,
        txHash,
        blockNumber: receipt.blockNumber ?? null,
        blockHash: receipt.blockHash ?? null,
        contractAddress: config.trustRegistryAddress,
        relayerAddress: wallet.address,
        explorerUrl: `${config.chainExplorerUrl}/tx/${txHash}`,
        network: config.chainNetwork,
        keyIdLabel: res.keyIdLabel,
        keyId: res.keyId,
        signerAddress: res.signerAddress,
        ecdsaSignature: res.ecdsaSignature,
        pqcAlgorithm: res.pqcAlgorithm,
        pqcSignatureB64: res.pqcSignatureB64,
        pqcSignatureHash: res.pqcSignatureHash,
      };
    });
  }

  private async ensureOrgAndKey(params: {
    contract: ethers.Contract;
    orgIdRaw: string;
    actorUserId: string;
    requiredRoleBit: number;
    metadataHash?: string;
    requireApproval?: boolean;
  }): Promise<{
    orgIdHash: string;
    domain: ReturnType<typeof getEip712Domain>;
    issuerKey: IndependentIssuerKeyMaterial;
  }> {
    const orgIdHash = canonicalOrgId(params.orgIdRaw);
    const domain = getEip712Domain(this.getChainId(), config.trustRegistryAddress);

    // Each org has an independent CSPRNG admin key + each approved user has independent ECDSA + ML-DSA-65 keys
    const adminKey = await getOrCreateActiveIssuerKey({
      orgId: params.orgIdRaw,
      userId: params.actorUserId,
      requiredRoleBit: ROLE_ORG_ADMIN,
    });

    const existingOrg = await params.contract.getOrganization(orgIdHash);
    if (!existingOrg.exists) {
      const metaCommitment = params.metadataHash
        ? toBytes32Hash(params.metadataHash, "growhaz:org-meta:")
        : toBytes32Hash(params.orgIdRaw, "growhaz:org-meta:");
      const regTx = await params.contract.registerOrganization(
        orgIdHash,
        metaCommitment,
        adminKey.wallet.address,
        Boolean(params.requireApproval)
      );
      await regTx.wait();
    }

    const issuerKey = await getOrCreateActiveIssuerKey({
      orgId: params.orgIdRaw,
      userId: params.actorUserId,
      requiredRoleBit: params.requiredRoleBit,
    });

    const existingKey = await params.contract.getIssuerKey(issuerKey.keyIdHash);
    if (!existingKey.exists) {
      const orgNow = await params.contract.getOrganization(orgIdHash);
      if (orgNow.orgAdmin.toLowerCase() === adminKey.wallet.address.toLowerCase()) {
        const deadline = Math.floor(Date.now() / 1000) + 600;
        const nonce = await params.contract.nonces(adminKey.wallet.address);
        const payload = {
          keyId: issuerKey.keyIdHash,
          orgId: orgIdHash,
          ecdsaSigner: issuerKey.wallet.address,
          actorIdentityHash: issuerKey.actorIdentityHash,
          pqcPublicKeyHash: issuerKey.pqcPublicKeyHash,
          keyVersion: issuerKey.keyVersion,
          roleMask: issuerKey.roleMask,
          expiresAt: 0,
          nonce,
          deadline,
        };
        const sig = await adminKey.wallet.signTypedData(
          domain,
          { RegisterIssuerKey: EIP712_TYPES.RegisterIssuerKey },
          payload
        );
        const keyTx = await params.contract.registerIssuerKeyBySig(
          payload.keyId,
          payload.orgId,
          payload.ecdsaSigner,
          payload.actorIdentityHash,
          payload.pqcPublicKeyHash,
          payload.keyVersion,
          payload.roleMask,
          payload.expiresAt,
          payload.deadline,
          sig
        );
        await keyTx.wait();
      }
    }

    return { orgIdHash, domain, issuerKey };
  }

  public async registerOrganizationOnChain(params: {
    orgId: string;
    orgAdminUserId: string;
    orgName: string;
    orgType: string;
    metadataHash: string;
    orgAdminAddress?: string;
    requireApproval?: boolean;
  }): Promise<OnChainTxResult> {
    return this.sendContractTx("registerOrganization", async (c) => {
      const orgIdHash = canonicalOrgId(params.orgId);
      const adminKey = await getOrCreateActiveIssuerKey({
        orgId: params.orgId,
        userId: params.orgAdminUserId,
        requiredRoleBit: ROLE_ORG_ADMIN,
      });
      const resolvedAdmin =
        params.orgAdminAddress && ethers.isAddress(params.orgAdminAddress)
          ? params.orgAdminAddress
          : adminKey.wallet.address;
      const metaCommitment = toBytes32Hash(
        params.metadataHash || `${params.orgName}:${params.orgType}`,
        "growhaz:org-meta:"
      );

      const tx = await c.registerOrganization(
        orgIdHash,
        metaCommitment,
        resolvedAdmin,
        Boolean(params.requireApproval)
      );
      return { tx, signerAddress: resolvedAdmin };
    });
  }

  public async registerIssuerKeyOnChain(params: {
    orgId: string;
    adminUserId: string;
    targetUserId: string;
    keyLabel: string;
    ecdsaSigner: string;
    pqcPublicKeyHash?: string;
    keyVersion?: number;
    roleMask?: number;
    expiresAt?: number;
    deadline?: number;
    orgAdminSignature?: string;
  }): Promise<OnChainTxResult> {
    return this.sendContractTx("registerIssuerKey", async (c) => {
      const orgIdHash = canonicalOrgId(params.orgId);
      const keyIdHash = canonicalKeyId(params.keyLabel);
      const domain = getEip712Domain(this.getChainId(), config.trustRegistryAddress);
      const adminKey = await getOrCreateActiveIssuerKey({
        orgId: params.orgId,
        userId: params.adminUserId,
        requiredRoleBit: ROLE_ORG_ADMIN,
      });

      const actorIdentityHash = buildActorIdentityHash(params.targetUserId, params.orgId);
      const pqcHash = params.pqcPublicKeyHash
        ? toBytes32Hash(params.pqcPublicKeyHash)
        : toBytes32Hash(params.ecdsaSigner, "growhaz:pqc-pub:");
      const keyVersion = params.keyVersion ?? 1;
      const roleMask = params.roleMask ?? ROLE_OPS_WITHOUT_APPROVER;
      const expiresAt = params.expiresAt ?? 0;
      const deadline = params.deadline ?? Math.floor(Date.now() / 1000) + 600;

      let sig = params.orgAdminSignature;
      if (!sig) {
        const nonce = await c.nonces(adminKey.wallet.address);
        sig = await adminKey.wallet.signTypedData(
          domain,
          { RegisterIssuerKey: EIP712_TYPES.RegisterIssuerKey },
          {
            keyId: keyIdHash,
            orgId: orgIdHash,
            ecdsaSigner: params.ecdsaSigner,
            actorIdentityHash,
            pqcPublicKeyHash: pqcHash,
            keyVersion,
            roleMask,
            expiresAt,
            nonce,
            deadline,
          }
        );
      }

      const tx = await c.registerIssuerKeyBySig(
        keyIdHash,
        orgIdHash,
        params.ecdsaSigner,
        actorIdentityHash,
        pqcHash,
        keyVersion,
        roleMask,
        expiresAt,
        deadline,
        sig
      );
      return {
        tx,
        keyIdLabel: params.keyLabel,
        keyId: keyIdHash,
        signerAddress: params.ecdsaSigner,
      };
    });
  }

  public async revokeIssuerKeyOnChain(params: {
    orgId: string;
    adminUserId: string;
    keyLabel: string;
    deadline?: number;
    orgAdminSignature?: string;
  }): Promise<OnChainTxResult> {
    const result = await this.sendContractTx("revokeIssuerKey", async (c) => {
      const orgIdHash = canonicalOrgId(params.orgId);
      const keyIdHash = canonicalKeyId(params.keyLabel);
      const domain = getEip712Domain(this.getChainId(), config.trustRegistryAddress);
      const adminKey = await getOrCreateActiveIssuerKey({
        orgId: params.orgId,
        userId: params.adminUserId,
        requiredRoleBit: ROLE_ORG_ADMIN,
      });
      const deadline = params.deadline ?? Math.floor(Date.now() / 1000) + 600;

      let sig = params.orgAdminSignature;
      if (!sig) {
        const nonce = await c.nonces(adminKey.wallet.address);
        sig = await adminKey.wallet.signTypedData(
          domain,
          { RevokeIssuerKey: EIP712_TYPES.RevokeIssuerKey },
          { keyId: keyIdHash, orgId: orgIdHash, nonce, deadline }
        );
      }

      const tx = await c.revokeIssuerKeyBySig(keyIdHash, deadline, sig);
      return { tx, keyIdLabel: params.keyLabel, keyId: keyIdHash };
    });

    await markIssuerKeyRevokedInDb(params.keyLabel, params.adminUserId);
    return result;
  }

  public async anchorDocumentOnChain(params: {
    docId: string;
    orgId: string;
    actorUserId: string;
    merkleRoot: string;
    fileHash: string;
    contentHash: string;
    storageRef: string;
    totalChunks?: number;
    totalTokens?: number;
    docType: string;
    previousDocId?: string;
    requireApproval?: boolean;
    externalSignature?: string;
    externalKeyLabel?: string;
    externalDeadline?: number;
    externalPqcSigB64?: string;
  }): Promise<OnChainTxResult> {
    return this.sendContractTx("anchorDocument", async (c) => {
      const orgKey = params.orgId?.trim();
      if (!orgKey) throw new Error("orgId is required");

      const ctx = await this.ensureOrgAndKey({
        contract: c,
        orgIdRaw: orgKey,
        actorUserId: params.actorUserId,
        requiredRoleBit: ROLE_ISSUER,
        metadataHash: params.fileHash,
        requireApproval: params.requireApproval,
      });

      const docIdHash = canonicalDocId(params.docId);
      const merkleRootHash = toBytes32Hash(params.merkleRoot);
      const fileHashBytes = toBytes32Hash(params.fileHash);
      const contentHashBytes = toBytes32Hash(params.contentHash);
      const storageCommitment = params.storageRef
        ? toBytes32Hash(params.storageRef, "growhaz:ardrive:")
        : ethers.ZeroHash;
      const docTypeHash = toBytes32Hash(params.docType || "certificate", "growhaz:doctype:");
      const previousDocIdHash = params.previousDocId
        ? canonicalDocId(params.previousDocId)
        : ethers.ZeroHash;

      const keyIdHash = params.externalKeyLabel
        ? canonicalKeyId(params.externalKeyLabel)
        : ctx.issuerKey.keyIdHash;
      const keyRecord = await c.getIssuerKey(keyIdHash);
      const signerAddr = keyRecord.exists ? keyRecord.ecdsaSigner : ctx.issuerKey.wallet.address;

      // Real FIPS 204 ML-DSA-65 signature over canonical document digest
      const canonicalPqcMessage = `growhaz:v2:anchor:${docIdHash}:${ctx.orgIdHash}:${merkleRootHash}:${fileHashBytes}:${contentHashBytes}`;
      const pqcSig = params.externalPqcSigB64
        ? {
            algorithm: "ML-DSA-65" as const,
            signatureB64: params.externalPqcSigB64,
            signatureHash: toBytes32Hash(params.externalPqcSigB64, "growhaz:pqc-sig:"),
          }
        : await signPayloadMlDsa65(canonicalPqcMessage, ctx.issuerKey);

      const deadline = params.externalDeadline ?? Math.floor(Date.now() / 1000) + 600;
      const nonce = await c.nonces(signerAddr);

      const anchorParams = {
        docId: docIdHash,
        orgId: ctx.orgIdHash,
        merkleRoot: merkleRootHash,
        fileHash: fileHashBytes,
        contentHash: contentHashBytes,
        storageCommitment,
        totalChunks: params.totalChunks ?? 1,
        totalTokens: params.totalTokens ?? 0,
        docTypeHash,
        previousDocId: previousDocIdHash,
        keyId: keyIdHash,
        pqcSignatureHash: pqcSig.signatureHash,
        deadline,
      };

      const sig =
        params.externalSignature ||
        (await ctx.issuerKey.wallet.signTypedData(
          ctx.domain,
          { AnchorDocument: EIP712_TYPES.AnchorDocument },
          { ...anchorParams, nonce }
        ));

      const tx = await c.anchorDocument(anchorParams, sig);
      return {
        tx,
        keyIdLabel: params.externalKeyLabel || ctx.issuerKey.keyIdLabel,
        keyId: keyIdHash,
        signerAddress: signerAddr,
        ecdsaSignature: sig,
        pqcAlgorithm: pqcSig.algorithm,
        pqcSignatureB64: pqcSig.signatureB64,
        pqcSignatureHash: pqcSig.signatureHash,
      };
    });
  }

  public async approveDocumentOnChain(params: {
    docId: string;
    orgId: string;
    approverUserId: string;
    externalSignature?: string;
    externalKeyLabel?: string;
    externalDeadline?: number;
    externalPqcSigB64?: string;
  }): Promise<OnChainTxResult> {
    return this.sendContractTx("approveDocument", async (c) => {
      const ctx = await this.ensureOrgAndKey({
        contract: c,
        orgIdRaw: params.orgId,
        actorUserId: params.approverUserId,
        requiredRoleBit: ROLE_APPROVER,
      });

      const docIdHash = canonicalDocId(params.docId);
      const keyIdHash = params.externalKeyLabel
        ? canonicalKeyId(params.externalKeyLabel)
        : ctx.issuerKey.keyIdHash;
      const keyRecord = await c.getIssuerKey(keyIdHash);
      const signerAddr = keyRecord.exists ? keyRecord.ecdsaSigner : ctx.issuerKey.wallet.address;
      const deadline = params.externalDeadline ?? Math.floor(Date.now() / 1000) + 600;

      const pqcSig = params.externalPqcSigB64
        ? {
            algorithm: "ML-DSA-65" as const,
            signatureB64: params.externalPqcSigB64,
            signatureHash: toBytes32Hash(params.externalPqcSigB64, "growhaz:pqc-sig:"),
          }
        : await signPayloadMlDsa65(`growhaz:v2:approve:${docIdHash}`, ctx.issuerKey);

      const nonce = await c.nonces(signerAddr);
      const sig =
        params.externalSignature ||
        (await ctx.issuerKey.wallet.signTypedData(
          ctx.domain,
          { ApproveDocument: EIP712_TYPES.ApproveDocument },
          { docId: docIdHash, keyId: keyIdHash, pqcSignatureHash: pqcSig.signatureHash, nonce, deadline }
        ));

      const tx = await c.approveDocument(docIdHash, keyIdHash, pqcSig.signatureHash, deadline, sig);
      return {
        tx,
        keyIdLabel: params.externalKeyLabel || ctx.issuerKey.keyIdLabel,
        keyId: keyIdHash,
        signerAddress: signerAddr,
        ecdsaSignature: sig,
        pqcAlgorithm: pqcSig.algorithm,
        pqcSignatureB64: pqcSig.signatureB64,
        pqcSignatureHash: pqcSig.signatureHash,
      };
    });
  }

  public async recordProcessStepOnChain(params: {
    docId: string;
    orgId: string;
    actorUserId: string;
    stage: string | number;
    actorName: string;
    actorRole: string;
    evidenceHash: string;
    notes: string;
    externalSignature?: string;
    externalKeyLabel?: string;
    externalDeadline?: number;
    externalPqcSigB64?: string;
  }): Promise<OnChainTxResult> {
    return this.sendContractTx("recordProcessStep", async (c) => {
      const docIdHash = canonicalDocId(params.docId);
      const docRec = await c.getDocument(docIdHash);
      if (!docRec.exists) throw new Error("Document not anchored on-chain");

      const ctx = await this.ensureOrgAndKey({
        contract: c,
        orgIdRaw: params.orgId,
        actorUserId: params.actorUserId,
        requiredRoleBit: ROLE_OPS_WITHOUT_APPROVER,
      });

      const stageEnum = mapStageToEnum(params.stage);
      if (stageEnum === LifecycleStage.NONE || stageEnum === LifecycleStage.ISSUED) {
        throw new Error(`Invalid transition target stage: ${params.stage}`);
      }

      const actorIdHash = buildActorIdentityHash(params.actorUserId, params.orgId);
      const evidenceBytes = params.evidenceHash
        ? toBytes32Hash(params.evidenceHash, "growhaz:evidence:")
        : ethers.ZeroHash;
      const notesBytes = params.notes
        ? toBytes32Hash(params.notes, "growhaz:notes:")
        : ethers.ZeroHash;

      const keyIdHash = params.externalKeyLabel
        ? canonicalKeyId(params.externalKeyLabel)
        : ctx.issuerKey.keyIdHash;
      const keyRecord = await c.getIssuerKey(keyIdHash);
      const signerAddr = keyRecord.exists ? keyRecord.ecdsaSigner : ctx.issuerKey.wallet.address;

      const pqcSig = params.externalPqcSigB64
        ? {
            algorithm: "ML-DSA-65" as const,
            signatureB64: params.externalPqcSigB64,
            signatureHash: toBytes32Hash(params.externalPqcSigB64, "growhaz:pqc-sig:"),
          }
        : await signPayloadMlDsa65(
            `growhaz:v2:step:${docIdHash}:${stageEnum}:${evidenceBytes}`,
            ctx.issuerKey
          );

      const deadline = params.externalDeadline ?? Math.floor(Date.now() / 1000) + 600;
      const nonce = await c.nonces(signerAddr);

      const stepParams = {
        docId: docIdHash,
        stage: stageEnum,
        actorIdHash,
        evidenceHash: evidenceBytes,
        notesHash: notesBytes,
        keyId: keyIdHash,
        pqcSignatureHash: pqcSig.signatureHash,
        deadline,
      };

      const sig =
        params.externalSignature ||
        (await ctx.issuerKey.wallet.signTypedData(
          ctx.domain,
          { RecordProcessStep: EIP712_TYPES.RecordProcessStep },
          { ...stepParams, nonce }
        ));

      const tx = await c.recordProcessStep(stepParams, sig);
      return {
        tx,
        keyIdLabel: params.externalKeyLabel || ctx.issuerKey.keyIdLabel,
        keyId: keyIdHash,
        signerAddress: signerAddr,
        ecdsaSignature: sig,
        pqcAlgorithm: pqcSig.algorithm,
        pqcSignatureB64: pqcSig.signatureB64,
        pqcSignatureHash: pqcSig.signatureHash,
      };
    });
  }

  public async revokeDocumentOnChain(params: {
    docId: string;
    orgId: string;
    actorUserId: string;
    reason: string;
    externalSignature?: string;
    externalKeyLabel?: string;
    externalDeadline?: number;
    externalPqcSigB64?: string;
  }): Promise<OnChainTxResult> {
    return this.sendContractTx("revokeDocument", async (c) => {
      const docIdHash = canonicalDocId(params.docId);
      const docRec = await c.getDocument(docIdHash);
      if (!docRec.exists) throw new Error("Document not anchored on-chain");

      const ctx = await this.ensureOrgAndKey({
        contract: c,
        orgIdRaw: params.orgId,
        actorUserId: params.actorUserId,
        requiredRoleBit: ROLE_REVOKER,
      });

      const reasonHash = toBytes32Hash(params.reason || "Revoked by issuer", "growhaz:revoke:");
      const keyIdHash = params.externalKeyLabel
        ? canonicalKeyId(params.externalKeyLabel)
        : ctx.issuerKey.keyIdHash;
      const keyRecord = await c.getIssuerKey(keyIdHash);
      const signerAddr = keyRecord.exists ? keyRecord.ecdsaSigner : ctx.issuerKey.wallet.address;

      const pqcSig = params.externalPqcSigB64
        ? {
            algorithm: "ML-DSA-65" as const,
            signatureB64: params.externalPqcSigB64,
            signatureHash: toBytes32Hash(params.externalPqcSigB64, "growhaz:pqc-sig:"),
          }
        : await signPayloadMlDsa65(
            `growhaz:v2:revoke:${docIdHash}:${reasonHash}`,
            ctx.issuerKey
          );

      const deadline = params.externalDeadline ?? Math.floor(Date.now() / 1000) + 600;
      const nonce = await c.nonces(signerAddr);

      const sig =
        params.externalSignature ||
        (await ctx.issuerKey.wallet.signTypedData(
          ctx.domain,
          { RevokeDocument: EIP712_TYPES.RevokeDocument },
          {
            docId: docIdHash,
            revokeReasonHash: reasonHash,
            keyId: keyIdHash,
            pqcSignatureHash: pqcSig.signatureHash,
            nonce,
            deadline,
          }
        ));

      const tx = await c.revokeDocument(
        docIdHash,
        reasonHash,
        keyIdHash,
        pqcSig.signatureHash,
        deadline,
        sig
      );
      return {
        tx,
        keyIdLabel: params.externalKeyLabel || ctx.issuerKey.keyIdLabel,
        keyId: keyIdHash,
        signerAddress: signerAddr,
        ecdsaSignature: sig,
        pqcAlgorithm: pqcSig.algorithm,
        pqcSignatureB64: pqcSig.signatureB64,
        pqcSignatureHash: pqcSig.signatureHash,
      };
    });
  }

  public async verifyMerkleProofOnChain(params: {
    docId: string;
    leafHash: string;
    proof: string[];
    leafIndex: number;
  }): Promise<{ configured: boolean; valid: boolean }> {
    const contract = this.getReadContract();
    if (!contract) return { configured: false, valid: false };
    const docIdHash = canonicalDocId(params.docId);
    const leaf = toBytes32Hash(params.leafHash);
    const proofBytes = params.proof.map((p) => toBytes32Hash(p));
    const valid = await contract.verifyMerkleProof(docIdHash, leaf, proofBytes, params.leafIndex);
    return { configured: true, valid: Boolean(valid) };
  }

  public async verifyOnChain(identifier: string): Promise<{
    configured: boolean;
    reachable: boolean;
    exists: boolean;
    docIdHash?: string;
    orgIdHash?: string;
    orgActive?: boolean;
    merkleRoot?: string;
    fileHash?: string;
    contentHash?: string;
    storageCommitment?: string;
    issuerKeyId?: string;
    issuerKeyActive?: boolean;
    approverKeyId?: string;
    supersededByDocId?: string;
    version?: number;
    totalChunks?: number;
    totalTokens?: number;
    status?: string;
    currentStage?: string;
    anchoredAt?: number;
    revoked?: boolean;
    superseded?: boolean;
    revokeReasonHash?: string;
    steps?: Array<{
      stepIndex: number;
      stage: string;
      timestamp: number;
    }>;
  }> {
    const contract = this.getReadContract();
    if (!contract) return { configured: false, reachable: false, exists: false };

    try {
      let resolvedHash = canonicalDocId(identifier);
      let doc = await contract.getDocument(resolvedHash);

      if (!doc.exists) {
        const asBytes32 = toBytes32Hash(identifier);
        const [fileMatches] = await contract.getDocsByFileHash(asBytes32, 0, 1);
        if (fileMatches && fileMatches.length > 0) {
          resolvedHash = fileMatches[0];
          doc = await contract.getDocument(resolvedHash);
        } else {
          const [merkleMatches] = await contract.getDocsByMerkleRoot(asBytes32, 0, 1);
          if (merkleMatches && merkleMatches.length > 0) {
            resolvedHash = merkleMatches[0];
            doc = await contract.getDocument(resolvedHash);
          }
        }
      }

      if (!doc.exists) return { configured: true, reachable: true, exists: false };

      const [orgRec, keyRec, rawStepsTuple] = await Promise.all([
        contract.getOrganization(doc.orgId),
        contract.getIssuerKey(doc.issuerKeyId),
        contract.getProcessSteps(resolvedHash, 0, 100).catch(() => [[], 0]),
      ]);

      const rawSteps = Array.isArray(rawStepsTuple?.[0]) ? rawStepsTuple[0] : [];
      const steps = rawSteps.map((s: any) => ({
        stepIndex: Number(s.stepIndex ?? s[0]),
        stage: STAGE_NAMES[Number(s.stage ?? s[1])] || String(s.stage ?? s[1]),
        timestamp: Number(s.timestamp ?? s[7]),
      }));

      const statusNum = Number(doc.status);
      const stageNum = Number(doc.currentStage);

      return {
        configured: true,
        reachable: true,
        exists: true,
        docIdHash: String(doc.docId),
        orgIdHash: String(doc.orgId),
        orgActive: Boolean(orgRec?.exists && orgRec?.active),
        merkleRoot: String(doc.merkleRoot),
        fileHash: String(doc.fileHash),
        contentHash: String(doc.contentHash),
        storageCommitment: String(doc.storageCommitment),
        issuerKeyId: String(doc.issuerKeyId),
        issuerKeyActive: Boolean(keyRec?.exists && keyRec?.active),
        approverKeyId: String(doc.approverKeyId),
        supersededByDocId: String(doc.supersededByDocId),
        version: Number(doc.version),
        totalChunks: Number(doc.totalChunks),
        totalTokens: Number(doc.totalTokens),
        status: DOC_STATUS_LABELS[statusNum] || String(statusNum),
        currentStage: STAGE_NAMES[stageNum] || String(stageNum),
        anchoredAt: Number(doc.anchoredAt),
        revoked: statusNum === 4,
        superseded: statusNum === 3,
        revokeReasonHash: String(doc.revokeReasonHash),
        steps,
      };
    } catch {
      return { configured: true, reachable: false, exists: false };
    }
  }

  public async getRelayerStatus() {
    const configured = this.isWriteConfigured();
    let relayerAddress: string | null = null;
    let balanceEth: string | null = null;
    let blockNumber: number | null = null;

    try {
      const provider = this.getProvider();
      blockNumber = await provider.getBlockNumber();
      if (config.privateKey) {
        const wallet = new ethers.Wallet(config.privateKey, provider);
        relayerAddress = wallet.address;
        const bal = await provider.getBalance(wallet.address);
        balanceEth = ethers.formatEther(bal);
      }
    } catch {
      // resilient health output
    }

    return {
      configured,
      contractVersion: "v2",
      network: config.chainNetwork,
      explorer: config.chainExplorerUrl,
      contractAddress: config.trustRegistryAddress || null,
      relayerAddress,
      balanceEth,
      blockNumber,
    };
  }
}

export const relayerService = new ArbitrumRelayerService();
