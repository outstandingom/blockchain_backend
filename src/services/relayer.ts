import { ethers } from "ethers";
import { config } from "../config";

const TRUST_REGISTRY_ABI = [
  "function registerOrganization(string _orgId, string _orgName, string _orgType, string _metadataHash) external",
  "function setOrganizationStatus(string _orgId, bool _active) external",
  "function getOrganization(string _orgId) external view returns (string orgName, string orgType, string metadataHash, bool active, uint256 registeredAt, address registeredBy, bool exists)",
  "function anchorDocument(string _docId, string _orgId, string _merkleRoot, string _fileHash, string _contentHash, string _ipfsCid, uint256 _totalChunks, uint256 _totalTokens, string _docType) external",
  "function recordProcessStep(string _docId, string _stage, string _actorName, string _actorRole, string _evidenceHash, string _notes) external returns (uint256 stepIndex)",
  "function getProcessSteps(string _docId) external view returns (tuple(uint256 stepIndex, string stage, string actorName, string actorRole, string evidenceHash, string notes, uint256 timestamp, address relayer)[])",
  "function revokeDocument(string _docId, string _reason) external",
  "function getDocument(string _docId) external view returns (string orgId, string merkleRoot, string fileHash, string contentHash, string ipfsCid, uint256 totalChunks, uint256 totalTokens, string docType, uint256 anchoredAt, address relayer, bool revoked, string revokeReason, bool exists)",
  "function lookupByMerkleRoot(string _merkleRoot) external view returns (string)",
  "function lookupByFileHash(string _fileHash) external view returns (string)",
  "function lookupByContentHash(string _contentHash) external view returns (string)",
  "function totalOrganizations() external view returns (uint256)",
  "function totalDocuments() external view returns (uint256)",
];

export interface OnChainTxResult {
  anchored: boolean;
  txHash: string | null;
  blockNumber: number | null;
  blockHash: string | null;
  contractAddress: string | null;
  relayerAddress: string | null;
  explorerUrl: string | null;
  network: string;
  error?: string;
}

class ArbitrumRelayerService {
  private provider: ethers.JsonRpcProvider | null = null;
  private txQueue: Promise<unknown> = Promise.resolve();

  private getProvider(): ethers.JsonRpcProvider {
    if (!this.provider) {
      const chainId = config.chainNetwork === "arbitrumSepolia" ? 421614 : 42161;
      this.provider = new ethers.JsonRpcProvider(config.rpcUrl, chainId, {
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
      TRUST_REGISTRY_ABI,
      wallet
    );
    return { contract, wallet };
  }

  private getReadContract(): ethers.Contract | null {
    if (!config.trustRegistryAddress) return null;
    return new ethers.Contract(
      config.trustRegistryAddress,
      TRUST_REGISTRY_ABI,
      this.getProvider()
    );
  }

  /**
   * Serializes relayer writes through a promise chain so high-volume bulk issuance
   * never collides on EOA transaction nonces.
   */
  private enqueueTx<T>(work: () => Promise<T>): Promise<T> {
    const run = this.txQueue.then(work, work);
    this.txQueue = run.catch(() => undefined);
    return run;
  }

  private async sendContractTx(
    label: string,
    callFn: (contract: ethers.Contract) => Promise<ethers.TransactionResponse>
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
      const tx = await callFn(contract);
      const receipt = await tx.wait();
      const txHash = receipt?.hash || tx.hash;
      return {
        anchored: true,
        txHash,
        blockNumber: receipt?.blockNumber ?? null,
        blockHash: receipt?.blockHash ?? null,
        contractAddress: config.trustRegistryAddress,
        relayerAddress: wallet.address,
        explorerUrl: `${config.chainExplorerUrl}/tx/${txHash}`,
        network: config.chainNetwork,
      };
    });
  }

  public async registerOrganizationOnChain(params: {
    orgId: string;
    orgName: string;
    orgType: string;
    metadataHash: string;
  }): Promise<OnChainTxResult> {
    return this.sendContractTx("registerOrganization", (c) =>
      c.registerOrganization(
        params.orgId,
        params.orgName,
        params.orgType,
        params.metadataHash
      )
    );
  }

  public async anchorDocumentOnChain(params: {
    docId: string;
    orgId: string;
    merkleRoot: string;
    fileHash: string;
    contentHash: string;
    storageRef: string;
    totalChunks?: number;
    totalTokens?: number;
    docType: string;
  }): Promise<OnChainTxResult> {
    return this.sendContractTx("anchorDocument", async (c) => {
      // Ensure organization exists on-chain before anchoring org documents
      if (params.orgId && params.orgId !== "platform") {
        const orgData = await c.getOrganization(params.orgId);
        if (!orgData.exists) {
          const regTx = await c.registerOrganization(
            params.orgId,
            params.orgId,
            "partner",
            params.fileHash
          );
          await regTx.wait();
        }
      }
      return c.anchorDocument(
        params.docId,
        params.orgId || "platform",
        params.merkleRoot,
        params.fileHash,
        params.contentHash,
        params.storageRef || "",
        params.totalChunks ?? 1,
        params.totalTokens ?? 0,
        params.docType || "certificate"
      );
    });
  }

  public async recordProcessStepOnChain(params: {
    docId: string;
    stage: string;
    actorName: string;
    actorRole: string;
    evidenceHash: string;
    notes: string;
  }): Promise<OnChainTxResult> {
    return this.sendContractTx("recordProcessStep", (c) =>
      c.recordProcessStep(
        params.docId,
        params.stage,
        params.actorName,
        params.actorRole,
        params.evidenceHash,
        params.notes
      )
    );
  }

  public async revokeDocumentOnChain(
    docId: string,
    reason: string
  ): Promise<OnChainTxResult> {
    return this.sendContractTx("revokeDocument", (c) =>
      c.revokeDocument(docId, reason)
    );
  }

  public async verifyOnChain(identifier: string): Promise<{
    configured: boolean;
    exists: boolean;
    docId?: string;
    orgId?: string;
    merkleRoot?: string;
    fileHash?: string;
    contentHash?: string;
    storageRef?: string;
    docType?: string;
    anchoredAt?: number;
    relayer?: string;
    revoked?: boolean;
    revokeReason?: string;
    steps?: Array<{
      stepIndex: number;
      stage: string;
      actorName: string;
      actorRole: string;
      evidenceHash: string;
      notes: string;
      timestamp: number;
      relayer: string;
    }>;
  }> {
    const contract = this.getReadContract();
    if (!contract) return { configured: false, exists: false };

    let resolvedId = identifier;
    let doc = await contract.getDocument(resolvedId);
    if (!doc.exists) {
      const byFile = await contract.lookupByFileHash(identifier);
      if (byFile) {
        resolvedId = byFile;
        doc = await contract.getDocument(resolvedId);
      } else {
        const byMerkle = await contract.lookupByMerkleRoot(identifier);
        if (byMerkle) {
          resolvedId = byMerkle;
          doc = await contract.getDocument(resolvedId);
        }
      }
    }

    if (!doc.exists) return { configured: true, exists: false };

    let steps: Array<{
      stepIndex: number;
      stage: string;
      actorName: string;
      actorRole: string;
      evidenceHash: string;
      notes: string;
      timestamp: number;
      relayer: string;
    }> = [];

    try {
      const rawSteps = await contract.getProcessSteps(resolvedId);
      steps = rawSteps.map((s: any) => ({
        stepIndex: Number(s.stepIndex ?? s[0]),
        stage: String(s.stage ?? s[1]),
        actorName: String(s.actorName ?? s[2]),
        actorRole: String(s.actorRole ?? s[3]),
        evidenceHash: String(s.evidenceHash ?? s[4]),
        notes: String(s.notes ?? s[5]),
        timestamp: Number(s.timestamp ?? s[6]),
        relayer: String(s.relayer ?? s[7]),
      }));
    } catch {
      // Backwards-compatible if querying an older deployed GrowhazTrustRegistry without getProcessSteps
    }

    return {
      configured: true,
      exists: true,
      docId: resolvedId,
      orgId: String(doc.orgId ?? doc[0]),
      merkleRoot: String(doc.merkleRoot ?? doc[1]),
      fileHash: String(doc.fileHash ?? doc[2]),
      contentHash: String(doc.contentHash ?? doc[3]),
      storageRef: String(doc.ipfsCid ?? doc[4]),
      docType: String(doc.docType ?? doc[7]),
      anchoredAt: Number(doc.anchoredAt ?? doc[8]),
      relayer: String(doc.relayer ?? doc[9]),
      revoked: Boolean(doc.revoked ?? doc[10]),
      revokeReason: String(doc.revokeReason ?? doc[11]),
      steps,
    };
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
      // Keep health endpoint resilient if RPC rate-limits temporarily
    }

    return {
      configured,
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
