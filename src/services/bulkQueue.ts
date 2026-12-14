import crypto from "crypto";
import { StorageTier, tierPriceCoins } from "../config";
import { uploadToArDrive } from "./ardrive";
import { buildChunkedMerkleTree, getMerkleProof } from "./merkle";
import { buildVerifyUrl, generateQrDataUrl, generateTrackingId, sha256Text } from "./qr";
import { relayerService } from "./relayer";
import { getSupabaseAdmin, OrganizationRow, refundCoins, spendCoins } from "./supabase";

export interface BulkCertificateInput {
  documentName: string;
  documentType?: string;
  recipientName?: string;
  certificateCode?: string;
  issuedBy?: string;
  completedBy?: string;
  fileHash?: string;
  metadata?: Record<string, unknown>;
}

export interface BulkBatchItemResult {
  index: number;
  status: "issued" | "failed";
  documentId?: string;
  trackingId?: string;
  verifyUrl?: string;
  qrDataUrl?: string;
  txHash?: string | null;
  blockNumber?: number | null;
  explorerUrl?: string | null;
  arweaveUrl?: string | null;
  error?: string;
}

export interface BulkBatchStatus {
  batchId: string;
  orgId: string;
  storageTier: StorageTier;
  total: number;
  processed: number;
  succeeded: number;
  failed: number;
  status: "queued" | "processing" | "completed" | "failed";
  createdAt: string;
  completedAt?: string;
  results: BulkBatchItemResult[];
}

const batches = new Map<string, BulkBatchStatus>();

export function getBulkBatch(batchId: string): BulkBatchStatus | undefined {
  return batches.get(batchId);
}

export function startBulkBatch(params: {
  org: OrganizationRow;
  items: BulkCertificateInput[];
  storageTier: StorageTier;
  skipBilling?: boolean;
  callbackUrl?: string;
}): BulkBatchStatus {
  const batchId = `batch_${crypto.randomBytes(8).toString("hex")}`;
  const state: BulkBatchStatus = {
    batchId,
    orgId: params.org.id,
    storageTier: params.storageTier,
    total: params.items.length,
    processed: 0,
    succeeded: 0,
    failed: 0,
    status: "queued",
    createdAt: new Date().toISOString(),
    results: [],
  };
  batches.set(batchId, state);

  // Run asynchronously so caller receives batchId immediately (supports up to 2,000 items)
  setImmediate(() => {
    void processBulkBatch(state, params.org, params.items, params.skipBilling ?? false, params.callbackUrl);
  });

  return state;
}

async function processBulkBatch(
  state: BulkBatchStatus,
  org: OrganizationRow,
  items: BulkCertificateInput[],
  skipBilling: boolean,
  callbackUrl?: string
) {
  state.status = "processing";
  const admin = getSupabaseAdmin();
  const unitCost = tierPriceCoins(state.storageTier);

  for (let i = 0; i < items.length; i++) {
    const item = items[i];
    const trackingId = item.certificateCode?.trim() || generateTrackingId();
    let billed = false;

    try {
      if (!item.documentName?.trim()) {
        throw new Error("documentName is required");
      }

      if (!skipBilling) {
        const debit = await spendCoins(
          org.user_id,
          unitCost,
          `Bulk ${state.storageTier} certificate (${trackingId})`
        );
        if (!debit.ok) {
          throw new Error(debit.error || "Coin debit failed");
        }
        billed = true;
      }

      const issuedAt = new Date().toISOString();
      const canonicalPayload = JSON.stringify({
        trackingId,
        orgId: org.id,
        orgName: org.org_name,
        documentName: item.documentName.trim(),
        documentType: item.documentType || "Certificate",
        recipientName: item.recipientName || "",
        issuedBy: item.issuedBy || org.org_name,
        completedBy: item.completedBy || item.issuedBy || org.org_name,
        issuedAt,
        metadata: item.metadata || {},
      });

      const fileHash = item.fileHash?.trim() || sha256Text(canonicalPayload);
      const contentHash = sha256Text(canonicalPayload);
      const tree = buildChunkedMerkleTree(canonicalPayload, 512);
      const merkleRoot = tree.merkleRoot.replace(/^0x/i, "");
      const sampleProof = tree.leaves.length > 0 ? getMerkleProof(tree, 0) : [];

      let arweaveUrl: string | null = null;
      let arweaveId: string | null = null;
      if (state.storageTier === "onchain_storage") {
        const upload = await uploadToArDrive(
          Buffer.from(canonicalPayload, "utf8"),
          `${trackingId}.json`,
          "application/json",
          { "Tracking-Id": trackingId, "Org-Id": org.id }
        );
        arweaveUrl = upload.arweaveUrl;
        arweaveId = upload.arweaveId;
      }

      const chainRes = await relayerService.anchorDocumentOnChain({
        docId: trackingId,
        orgId: org.id,
        actorUserId: org.user_id,
        merkleRoot: tree.merkleRoot,
        fileHash,
        contentHash,
        storageRef: arweaveId || "",
        totalChunks: tree.totalChunks,
        totalTokens: tree.totalTokens,
        docType: item.documentType || "Certificate",
      });

      const verifyUrl = buildVerifyUrl(trackingId);
      const qrDataUrl = await generateQrDataUrl(trackingId);

      const { data: insertedDoc, error: insertErr } = await admin
        .from("verified_documents")
        .insert({
          user_id: org.user_id,
          org_id: org.id,
          document_name: item.documentName.trim(),
          document_type: item.documentType || "Certificate",
          file_hash: fileHash,
          content_hash: contentHash,
          merkle_root: merkleRoot,
          storage_path: arweaveId || `certificate/${trackingId}`,
          ipfs_cid: arweaveId,
          ipfs_url: arweaveUrl,
          extracted_data: {
            certificate_code: trackingId,
            storage_tier: state.storageTier,
            verify_url: verifyUrl,
            totalChunks: tree.totalChunks,
            totalTokens: tree.totalTokens,
            sampleLeaf0: tree.leaves[0] || null,
            sampleProof0: sampleProof,
            keyId: chainRes.keyIdLabel || null,
            pqcSignatureHash: chainRes.pqcSignatureHash || null,
          },
          status: chainRes.anchored ? "anchored" : "pending",
          document_state: chainRes.anchored ? "blockchain_anchored" : "submitted",
          issuer_user_id: org.user_id,
          issuer_key_id: chainRes.keyIdLabel || "",
          issuer_ecdsa_address: chainRes.signerAddress || "",
          issuer_signature: chainRes.ecdsaSignature || "",
          pqc_algorithm: chainRes.pqcAlgorithm || "",
          pqc_signature_b64: chainRes.pqcSignatureB64 || "",
          pqc_signature_hash: chainRes.pqcSignatureHash || "",
          issuer_name: org.org_name,
          verified_by: item.issuedBy || org.org_name,
          tracking_id: trackingId,
          chain_tx_hash: chainRes.txHash,
          chain_block_number: chainRes.blockNumber,
          chain_block_hash: chainRes.blockHash,
          chain_contract_address: chainRes.contractAddress,
          chain_issuer_address: chainRes.relayerAddress,
          chain_network: chainRes.network,
          chain_explorer_url: chainRes.explorerUrl,
          anchor_status: chainRes.anchored ? "anchored" : "pending",
          anchor_cost_coins: skipBilling ? 0 : unitCost,
          anchored_at: chainRes.anchored ? issuedAt : null,
          is_public: true,
          last_updated: issuedAt,
        })
        .select("id")
        .single();

      if (insertErr) throw new Error(insertErr.message);

      await admin.from("trust_verification_steps").insert([
        {
          document_id: insertedDoc.id,
          org_id: org.id,
          step_order: 1,
          step_name: `Issued by ${item.issuedBy || org.org_name}`,
          status: "completed",
          verified_by: item.issuedBy || org.org_name,
          notes: `Bulk batch ${state.batchId} • Recipient: ${item.recipientName || "N/A"}`,
        },
        {
          document_id: insertedDoc.id,
          org_id: org.id,
          step_order: 2,
          step_name: `Completed & Anchored (${state.storageTier === "onchain_storage" ? "ArDrive + Arbitrum" : "Hash + Arbitrum"})`,
          status: "completed",
          verified_by: item.completedBy || org.org_name,
          notes: chainRes.txHash ? `Tx: ${chainRes.txHash}` : "Recorded in trust ledger",
        },
      ]);

      state.succeeded++;
      state.results.push({
        index: i,
        status: "issued",
        documentId: insertedDoc.id,
        trackingId,
        verifyUrl,
        qrDataUrl,
        txHash: chainRes.txHash,
        blockNumber: chainRes.blockNumber,
        explorerUrl: chainRes.explorerUrl,
        arweaveUrl,
      });
    } catch (err) {
      if (billed) {
        await refundCoins(org.user_id, unitCost, `Bulk item ${trackingId} failed`);
      }
      state.failed++;
      state.results.push({
        index: i,
        status: "failed",
        trackingId,
        error: err instanceof Error ? err.message : "Unknown error",
      });
    }
    state.processed++;
  }

  state.status = state.failed === state.total && state.total > 0 ? "failed" : "completed";
  state.completedAt = new Date().toISOString();

  if (callbackUrl) {
    try {
      await fetch(callbackUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(state),
      });
    } catch {
      // Non-fatal webhook delivery failure
    }
  }
}
