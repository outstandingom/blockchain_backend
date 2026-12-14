import express, { Request, Response } from "express";
import multer from "multer";
import { config, PRICING_INR, StorageTier, tierPriceCoins, withGst } from "../config";
import { uploadToArDrive } from "../services/ardrive";
import { BulkCertificateInput, getBulkBatch, startBulkBatch } from "../services/bulkQueue";
import {
  buildChunkedMerkleTree,
  getMerkleProof,
  verifyMerkleProofLocal,
} from "../services/merkle";
import {
  buildVerifyUrl,
  generateQrDataUrl,
  generateQrPngBuffer,
  generateQrSvg,
  generateTrackingId,
  sha256Buffer,
  sha256Text,
} from "../services/qr";
import { relayerService } from "../services/relayer";
import { verifyIssuerMlDsa65Signature } from "../services/signer";
import { checkArweaveAvailability } from "../services/storageMonitor";
import {
  AuthenticatedRequest,
  generateApiKey,
  getSupabaseAdmin,
  hasScope,
  refundCoins,
  requireOrgOrBridgeAuth,
  spendCoins,
} from "../services/supabase";

const router = express.Router();
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 25 * 1024 * 1024 },
});

const UUID_REGEX =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function normalizeStorageTier(raw?: unknown): StorageTier {
  const val = String(raw || "").trim().toLowerCase();
  if (val === "onchain_storage" || val === "onchain" || val === "ardrive" || val === "299") {
    return "onchain_storage";
  }
  return "hash_only";
}

function parseCsvRows(csvText: string): BulkCertificateInput[] {
  const lines = csvText
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length < 2) return [];
  const headers = lines[0].split(",").map((h) => h.trim().toLowerCase());
  const col = (row: string[], ...names: string[]) => {
    for (const n of names) {
      const idx = headers.indexOf(n);
      if (idx >= 0 && row[idx]) return row[idx].trim();
    }
    return "";
  };
  return lines.slice(1).map((line) => {
    const cells = line.split(",").map((c) => c.trim().replace(/^"|"$/g, ""));
    return {
      documentName: col(cells, "document_name", "documentname", "title", "name"),
      documentType: col(cells, "document_type", "documenttype", "type") || "Certificate",
      recipientName: col(cells, "recipient_name", "recipientname", "recipient", "student"),
      certificateCode: col(cells, "certificate_code", "certificatecode", "tracking_id", "code"),
      issuedBy: col(cells, "issued_by", "issuedby", "issuer"),
      completedBy: col(cells, "completed_by", "completedby"),
    };
  });
}

async function findDocumentByIdentifier(identifier: string) {
  const admin = getSupabaseAdmin();
  const clean = identifier.trim();
  if (!clean) return null;

  if (UUID_REGEX.test(clean)) {
    const { data } = await admin
      .from("verified_documents")
      .select("*")
      .eq("id", clean)
      .maybeSingle();
    if (data) return data;
  }

  const cleanBare = clean.replace(/^0x/i, "");
  for (const candidate of Array.from(new Set([clean, cleanBare, `0x${cleanBare}`]))) {
    for (const column of ["tracking_id", "file_hash", "merkle_root"] as const) {
      const { data } = await admin
        .from("verified_documents")
        .select("*")
        .eq(column, candidate)
        .order("created_at", { ascending: false })
        .limit(1)
        .maybeSingle();
      if (data) return data;
    }
  }

  return null;
}

// 1. Health & Keep-Alive Endpoints (Render + 5-min pinger)
async function handleHealth(_req: Request, res: Response) {
  const relayer = await relayerService.getRelayerStatus();
  res.json({
    ok: true,
    service: "growhaz-blockchain-backend",
    timestamp: new Date().toISOString(),
    ardriveConfigured: Boolean(config.ardriveApiKey),
    supabaseConfigured: Boolean(config.supabaseUrl && config.supabaseServiceRoleKey),
    relayer,
  });
}

router.get("/health", handleHealth);
router.get("/api/health", handleHealth);

// 2. Public Pricing Schedule
router.get("/api/v1/pricing", (_req: Request, res: Response) => {
  res.json({
    currency: "INR",
    coinRate: "1 Coin = ₹1",
    plans: {
      organizationRegistration: {
        id: "org_registration",
        name: "Company & Legal Registration on Arbitrum One",
        ...withGst(PRICING_INR.ORG_REGISTRATION),
        billing: "one-time",
        includes: [
          "Company identity & legal details anchored on Arbitrum One",
          "Dedicated Organization Dashboard & Production API Key",
          "Bulk issuance up to 2,000 certificates per batch with QR & unique IDs",
        ],
      },
      hashVerification: {
        id: "hash_only",
        name: "Hash Verification + Basic Process",
        ...withGst(PRICING_INR.HASH_ONLY),
        billing: "per document",
        includes: [
          "SHA-256 + Merkle root anchored on Arbitrum One via QuickNode",
          "Unique tracking ID & QR code redirecting to GrowHaz verification page",
          "Basic process metadata (issued by, completed by, timestamps)",
          "Original file remains on partner system; hash cross-checked on GrowHaz",
        ],
      },
      onchainStorageProcess: {
        id: "onchain_storage",
        name: "On-Chain Document Storage (ArDrive) + Full Process",
        ...withGst(PRICING_INR.ONCHAIN_STORAGE_PROCESS),
        billing: "per document or process",
        includes: [
          "Permanent document storage on ArDrive / Arweave",
          "Arbitrum One block number, block hash & immutable proof",
          "Full process lifecycle tracking (issued, approved, completed, bought, delivered)",
        ],
      },
    },
  });
});

// 3. Organization Registration on Arbitrum One (₹999 + GST)
router.post(
  "/api/v1/organizations/register",
  requireOrgOrBridgeAuth,
  async (req: AuthenticatedRequest, res: Response) => {
    const admin = getSupabaseAdmin();
    const userId = String(req.body?.userId || req.callerUserId || "").trim();
    const orgName = String(req.body?.orgName || "").trim();
    const orgType = String(req.body?.orgType || "company").trim();
    const domain = String(req.body?.domain || "").trim() || null;
    const registrationNumber =
      String(req.body?.registrationNumber || "").trim() || null;
    const legalSummary = String(req.body?.legalSummary || "").trim();
    const skipBilling = Boolean(req.isTrustedBridge && req.body?.skipBilling);

    if (!userId || !orgName) {
      res.status(400).json({ error: "userId and orgName are required" });
      return;
    }

    let billed = false;
    const regFee = PRICING_INR.ORG_REGISTRATION;

    try {
      if (!skipBilling) {
        const debit = await spendCoins(
          userId,
          regFee,
          `Organization registration on Arbitrum One (${orgName})`
        );
        if (!debit.ok) {
          res.status(402).json({ error: debit.error });
          return;
        }
        billed = true;
      }

      const apiKey = generateApiKey();
      let orgId = String(req.body?.orgId || "").trim();

      if (!orgId) {
        const { data: existing } = await admin
          .from("trust_organizations")
          .select("id")
          .eq("user_id", userId)
          .maybeSingle();

        if (existing?.id) {
          orgId = existing.id;
        } else {
          const { data: created, error: createErr } = await admin
            .from("trust_organizations")
            .insert({
              user_id: userId,
              org_name: orgName,
              org_type: orgType,
              domain,
              registration_number: registrationNumber,
              api_key_hash: apiKey.keyHash,
              api_key_prefix: apiKey.keyPrefix,
              status: "verified",
              pricing_tier: "partner_company",
              price_per_document: PRICING_INR.HASH_ONLY,
            })
            .select("id")
            .single();
          if (createErr || !created) {
            throw new Error(createErr?.message || "Failed to create organization");
          }
          orgId = created.id;
        }
      }

      const metadataHash = sha256Text(
        JSON.stringify({
          orgId,
          orgName,
          orgType,
          domain,
          registrationNumber,
          legalSummary,
        })
      );

      let arweaveUrl: string | null = null;
      if (legalSummary) {
        const arRes = await uploadToArDrive(
          Buffer.from(
            JSON.stringify({
              orgId,
              orgName,
              orgType,
              domain,
              registrationNumber,
              legalSummary,
              registeredAt: new Date().toISOString(),
            }),
            "utf8"
          ),
          `org-${orgId}.json`,
          "application/json",
          { "Org-Id": orgId, "Org-Name": orgName }
        );
        arweaveUrl = arRes.arweaveUrl;
      }

      const chainRes = await relayerService.registerOrganizationOnChain({
        orgId,
        orgAdminUserId: userId,
        orgName,
        orgType,
        metadataHash,
      });

      await admin
        .from("trust_organizations")
        .update({
          org_name: orgName,
          org_type: orgType,
          domain,
          registration_number: registrationNumber,
          status: "verified",
          onchain_profile_tx: chainRes.txHash,
          onchain_profile_block: chainRes.blockNumber,
          onchain_explorer_url: chainRes.explorerUrl,
          relayer_address: chainRes.relayerAddress,
          updated_at: new Date().toISOString(),
        })
        .eq("id", orgId);

      res.status(201).json({
        success: true,
        orgId,
        apiKey: apiKey.plainKey,
        apiKeyPrefix: apiKey.keyPrefix,
        metadataHash,
        arweaveUrl,
        blockchain: chainRes,
        pricing: withGst(regFee),
      });
    } catch (err) {
      if (billed) {
        await refundCoins(userId, regFee, `Failed org registration (${orgName})`);
      }
      res.status(500).json({
        error: err instanceof Error ? err.message : "Organization registration failed",
      });
    }
  }
);

// 4. Single Certificate / Document Issuance (₹99 Hash or ₹299 ArDrive + Process)
router.post(
  "/api/v1/certificates/issue",
  requireOrgOrBridgeAuth,
  upload.single("file"),
  async (req: AuthenticatedRequest, res: Response) => {
    const org = req.callerOrg;
    if (!org) {
      res.status(403).json({
        error: "Verified organization required to issue certificates",
      });
      return;
    }
    if (!hasScope(req, "issue")) {
      res.status(403).json({ error: "API key lacks 'issue' permission" });
      return;
    }

    const admin = getSupabaseAdmin();
    const documentName = String(req.body?.documentName || "").trim();
    const documentType = String(req.body?.documentType || "Certificate").trim();
    const recipientName = String(req.body?.recipientName || "").trim();
    const issuedBy = String(req.body?.issuedBy || org.org_name).trim();
    const completedBy = String(req.body?.completedBy || issuedBy).trim();
    const trackingId =
      String(req.body?.certificateCode || req.body?.trackingId || "").trim() ||
      generateTrackingId();
    if (!hasScope(req, "issue")) {
      res.status(403).json({ error: "API key lacks 'issue' permission" });
      return;
    }
    const skipBilling = Boolean(req.isTrustedBridge && req.body?.skipBilling);
    const storageTier = normalizeStorageTier(req.body?.storageTier);
    const unitCost = tierPriceCoins(storageTier);

    if (!documentName) {
      res.status(400).json({ error: "documentName is required" });
      return;
    }

    let billed = false;
    try {
      if (!skipBilling) {
        const debit = await spendCoins(
          org.user_id,
          unitCost,
          `Issue ${storageTier} document (${trackingId})`
        );
        if (!debit.ok) {
          res.status(402).json({ error: debit.error });
          return;
        }
        billed = true;
      }

      const issuedAt = new Date().toISOString();
      const canonicalMeta = JSON.stringify({
        trackingId,
        orgId: org.id,
        orgName: org.org_name,
        documentName,
        documentType,
        recipientName,
        issuedBy,
        completedBy,
        storageTier,
        issuedAt,
      });

      const fileBuf = req.file?.buffer;
      const providedFileHash = String(req.body?.fileHash || "").trim();
      const fileHash = fileBuf
        ? sha256Buffer(fileBuf)
        : providedFileHash || sha256Text(canonicalMeta);
      const contentHash = sha256Text(canonicalMeta);
      const tree = buildChunkedMerkleTree(fileBuf || canonicalMeta, 1024);
      const explicitRoot = String(req.body?.merkleRoot || "").trim();
      const merkleRootHex = explicitRoot || tree.merkleRoot;
      const merkleRootDb = merkleRootHex.replace(/^0x/i, "");
      const sampleProof = tree.leaves.length > 0 ? getMerkleProof(tree, 0) : [];
      const previousDocId = String(req.body?.previousDocId || "").trim() || undefined;
      const externalSignature = String(req.body?.signature || "").trim() || undefined;
      const externalKeyLabel = String(req.body?.keyId || "").trim() || undefined;
      const externalPqcSigB64 =
        String(req.body?.pqcSignatureB64 || req.body?.pqcSignatureHex || "").trim() ||
        undefined;

      let arweaveId: string | null = null;
      let arweaveUrl: string | null = null;
      let ardriveError: string | undefined;

      if (storageTier === "onchain_storage") {
        const uploadPayload = fileBuf || Buffer.from(canonicalMeta, "utf8");
        const uploadName = req.file?.originalname || `${trackingId}.json`;
        const uploadMime = req.file?.mimetype || "application/json";
        const arRes = await uploadToArDrive(uploadPayload, uploadName, uploadMime, {
          "Tracking-Id": trackingId,
          "Org-Id": org.id,
          "File-Hash": fileHash,
        });
        arweaveId = arRes.arweaveId;
        arweaveUrl = arRes.arweaveUrl;
        ardriveError = arRes.error;
      }

      const chainRes = await relayerService.anchorDocumentOnChain({
        docId: trackingId,
        orgId: org.id,
        actorUserId: req.callerUserId || org.user_id,
        merkleRoot: merkleRootHex,
        fileHash,
        contentHash,
        storageRef: arweaveId || "",
        totalChunks: tree.totalChunks,
        totalTokens: tree.totalTokens,
        docType: documentType,
        previousDocId,
        externalSignature,
        externalKeyLabel,
        externalPqcSigB64,
      });

      const verifyUrl = buildVerifyUrl(trackingId);
      const qrDataUrl = await generateQrDataUrl(trackingId);

      const { data: docRow, error: insertErr } = await admin
        .from("verified_documents")
        .insert({
          user_id: org.user_id,
          org_id: org.id,
          document_name: documentName,
          document_type: documentType,
          file_hash: fileHash,
          content_hash: contentHash,
          merkle_root: merkleRootDb,
          storage_path: arweaveId || `certificate/${trackingId}`,
          ipfs_cid: arweaveId,
          ipfs_url: arweaveUrl,
          extracted_data: {
            certificate_code: trackingId,
            storage_tier: storageTier,
            verify_url: verifyUrl,
            totalChunks: tree.totalChunks,
            totalTokens: tree.totalTokens,
            sampleLeaf0: tree.leaves[0] || null,
            sampleProof0: sampleProof,
            keyId: chainRes.keyIdLabel || null,
            signerAddress: chainRes.signerAddress || null,
            pqcSignatureHash: chainRes.pqcSignatureHash || null,
            previousDocId: previousDocId || null,
            ardrive_error: ardriveError || null,
          },
          status: chainRes.anchored ? "anchored" : "pending",
          document_state: chainRes.anchored ? "blockchain_anchored" : "submitted",
          issuer_user_id: req.callerUserId || org.user_id,
          issuer_key_id: chainRes.keyIdLabel || "",
          issuer_ecdsa_address: chainRes.signerAddress || "",
          issuer_signature: chainRes.ecdsaSignature || "",
          pqc_algorithm: chainRes.pqcAlgorithm || "",
          pqc_signature_b64: chainRes.pqcSignatureB64 || "",
          pqc_signature_hash: chainRes.pqcSignatureHash || "",
          issuer_name: org.org_name,
          verified_by: issuedBy,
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
        .select("*")
        .single();

      if (insertErr) throw new Error(insertErr.message);

      await admin.from("trust_verification_steps").insert([
        {
          document_id: docRow.id,
          org_id: org.id,
          step_order: 1,
          step_name: `Issued by ${issuedBy}`,
          status: "completed",
          verified_by: issuedBy,
          notes: `Unique ID ${trackingId} • Recipient: ${recipientName || "N/A"}`,
        },
        {
          document_id: docRow.id,
          org_id: org.id,
          step_order: 2,
          step_name: `Completed & Anchored (${storageTier === "onchain_storage" ? "ArDrive + Arbitrum" : "Hash + Arbitrum"})`,
          status: "completed",
          verified_by: completedBy,
          notes: chainRes.txHash
            ? `Block #${chainRes.blockNumber ?? "pending"} • Tx ${chainRes.txHash}`
            : "Recorded on GrowHaz trust ledger",
        },
      ]);

      res.status(201).json({
        success: true,
        documentId: docRow.id,
        trackingId,
        storageTier,
        pricing: withGst(unitCost),
        verifyUrl,
        qrDataUrl,
        qrPngEndpoint: `/api/v1/certificates/${encodeURIComponent(trackingId)}/qr`,
        fileHash,
        contentHash,
        merkleRoot: merkleRootDb,
        totalChunks: tree.totalChunks,
        totalTokens: tree.totalTokens,
        sampleLeaf0: tree.leaves[0] || null,
        sampleProof0: sampleProof,
        arweaveId,
        arweaveUrl,
        ardriveError,
        blockchain: chainRes,
      });
    } catch (err) {
      if (billed) {
        await refundCoins(org.user_id, unitCost, `Failed issuance (${trackingId})`);
      }
      res.status(500).json({
        error: err instanceof Error ? err.message : "Certificate issuance failed",
      });
    }
  }
);

// 5. Bulk Issuance (100 - 2,000 Certificates via JSON or CSV)
router.post(
  "/api/v1/certificates/bulk-issue",
  requireOrgOrBridgeAuth,
  (req: AuthenticatedRequest, res: Response) => {
    const org = req.callerOrg;
    if (!org) {
      res.status(403).json({ error: "Verified organization required" });
      return;
    }

    if (!hasScope(req, "issue")) {
      res.status(403).json({ error: "API key lacks 'issue' permission" });
      return;
    }
    const callbackUrl = String(req.body?.callbackUrl || "").trim() || undefined;
    const storageTier = normalizeStorageTier(req.body?.storageTier);
    const skipBilling = Boolean(req.isTrustedBridge && req.body?.skipBilling);

    let items: BulkCertificateInput[] = [];
    if (Array.isArray(req.body?.items)) {
      items = req.body.items;
    } else if (typeof req.body?.csv === "string") {
      items = parseCsvRows(req.body.csv);
    }

    if (items.length === 0) {
      res.status(400).json({ error: "Provide non-empty items array or csv string" });
      return;
    }
    if (items.length > 2000) {
      res.status(400).json({
        error: "Maximum 2,000 certificates allowed per batch",
      });
      return;
    }

    const batch = startBulkBatch({
      org,
      items,
      storageTier,
      skipBilling,
      callbackUrl,
    });

    res.status(202).json({
      success: true,
      batchId: batch.batchId,
      total: batch.total,
      storageTier: batch.storageTier,
      statusEndpoint: `/api/v1/certificates/bulk-status/${batch.batchId}`,
    });
  }
);

router.get(
  "/api/v1/certificates/bulk-status/:batchId",
  requireOrgOrBridgeAuth,
  (req: AuthenticatedRequest, res: Response) => {
    const batch = getBulkBatch(String(req.params.batchId || ""));
    if (!batch) {
      res.status(404).json({ error: "Batch not found" });
      return;
    }
    if (req.callerOrg && batch.orgId !== req.callerOrg.id && !req.isTrustedBridge) {
      res.status(403).json({ error: "Batch belongs to another organization" });
      return;
    }
    res.json({ success: true, batch });
  }
);

// 6. Direct QR Code Image Endpoint (PNG / SVG) for Partner Portals
router.get(
  "/api/v1/certificates/:trackingId/qr",
  async (req: Request, res: Response) => {
    try {
      const trackingId = String(req.params.trackingId || "").trim();
      if (!trackingId) {
        res.status(400).json({ error: "trackingId is required" });
        return;
      }
      const format = String(req.query.format || "png").toLowerCase();
      if (format === "svg") {
        const svg = await generateQrSvg(trackingId);
        res.setHeader("Content-Type", "image/svg+xml");
        res.send(svg);
        return;
      }
      const png = await generateQrPngBuffer(trackingId);
      res.setHeader("Content-Type", "image/png");
      res.send(png);
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : "Failed to generate QR",
      });
    }
  }
);

// 7. Full Process Lifecycle Step Recording (issued / approved / completed / bought / delivered / verified)
router.post(
  "/api/v1/processes/:trackingId/steps",
  requireOrgOrBridgeAuth,
  async (req: AuthenticatedRequest, res: Response) => {
    const org = req.callerOrg;
    if (!org) {
      res.status(403).json({ error: "Verified organization required" });
      return;
    }

    const identifier = String(req.params.trackingId || "").trim();
    const stage = String(req.body?.stage || req.body?.stepName || "").trim();
    const actorName = String(req.body?.actorName || req.body?.verifiedBy || org.org_name).trim();
    const actorRole = String(req.body?.actorRole || "operator").trim();
    const status = String(req.body?.status || "completed").trim();
    const notes = String(req.body?.notes || "").trim();

    if (!identifier || !stage) {
      res.status(400).json({ error: "trackingId and stage are required" });
      return;
    }

    try {
      const admin = getSupabaseAdmin();
      const doc = await findDocumentByIdentifier(identifier);
      if (!doc) {
        res.status(404).json({ error: "Document / process not found" });
        return;
      }
      if (doc.org_id && doc.org_id !== org.id && !req.isTrustedBridge) {
        res.status(403).json({ error: "Document belongs to another organization" });
        return;
      }

      const { count } = await admin
        .from("trust_verification_steps")
        .select("id", { count: "exact", head: true })
        .eq("document_id", doc.id);

      const stepOrder = (count || 0) + 1;
      const evidenceHash = sha256Text(
        JSON.stringify({
          docId: doc.tracking_id || doc.id,
          stage,
          actorName,
          actorRole,
          notes,
          ts: new Date().toISOString(),
        })
      );

      const chainRes = await relayerService.recordProcessStepOnChain({
        docId: doc.tracking_id || doc.id,
        orgId: doc.org_id || org.id,
        actorUserId: req.callerUserId || org.user_id,
        stage,
        actorName,
        actorRole,
        evidenceHash,
        notes,
        externalSignature: String(req.body?.signature || "").trim() || undefined,
        externalKeyLabel: String(req.body?.keyId || "").trim() || undefined,
        externalPqcSigB64: String(req.body?.pqcSignatureB64 || "").trim() || undefined,
      });

      const stepNote = [
        actorRole ? `Role: ${actorRole}` : "",
        notes,
        chainRes.txHash ? `Tx: ${chainRes.txHash}` : "",
      ]
        .filter(Boolean)
        .join(" • ");

      const { data: stepRow, error: stepErr } = await admin
        .from("trust_verification_steps")
        .insert({
          document_id: doc.id,
          org_id: org.id,
          step_order: stepOrder,
          step_name: stage,
          status,
          verified_by: actorName,
          notes: stepNote || null,
        })
        .select("*")
        .single();

      if (stepErr) throw new Error(stepErr.message);

      await admin
        .from("verified_documents")
        .update({
          verified_by: actorName,
          last_updated: new Date().toISOString(),
        })
        .eq("id", doc.id);

      res.status(201).json({
        success: true,
        step: stepRow,
        evidenceHash,
        blockchain: chainRes,
      });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : "Failed to record process step",
      });
    }
  }
);

// 8. Revoke Certificate / Document
router.post(
  "/api/v1/certificates/:trackingId/revoke",
  requireOrgOrBridgeAuth,
  async (req: AuthenticatedRequest, res: Response) => {
    const org = req.callerOrg;
    if (!org) {
      res.status(403).json({ error: "Verified organization required" });
      return;
    }
    if (!hasScope(req, "revoke")) {
      res.status(403).json({ error: "API key lacks 'revoke' permission" });
      return;
    }

    const identifier = String(req.params.trackingId || "").trim();
    const reason = String(req.body?.reason || "Revoked by issuer").trim();

    try {
      const admin = getSupabaseAdmin();
      const doc = await findDocumentByIdentifier(identifier);
      if (!doc) {
        res.status(404).json({ error: "Document not found" });
        return;
      }
      if (doc.org_id && doc.org_id !== org.id && !req.isTrustedBridge) {
        res.status(403).json({ error: "Document belongs to another organization" });
        return;
      }

      const chainRes = await relayerService.revokeDocumentOnChain({
        docId: doc.tracking_id || doc.id,
        orgId: doc.org_id || org.id,
        actorUserId: req.callerUserId || org.user_id,
        reason,
        externalSignature: String(req.body?.signature || "").trim() || undefined,
        externalKeyLabel: String(req.body?.keyId || "").trim() || undefined,
        externalPqcSigB64: String(req.body?.pqcSignatureB64 || "").trim() || undefined,
      });

      await admin
        .from("verified_documents")
        .update({
          status: "revoked",
          revoked_at: new Date().toISOString(),
          revoke_reason: reason,
          last_updated: new Date().toISOString(),
        })
        .eq("id", doc.id);

      const { count } = await admin
        .from("trust_verification_steps")
        .select("id", { count: "exact", head: true })
        .eq("document_id", doc.id);

      await admin.from("trust_verification_steps").insert({
        document_id: doc.id,
        org_id: org.id,
        step_order: (count || 0) + 1,
        step_name: "Revoked",
        status: "revoked",
        verified_by: org.org_name,
        notes: chainRes.txHash ? `${reason} • Tx: ${chainRes.txHash}` : reason,
      });

      res.json({ success: true, documentId: doc.id, reason, blockchain: chainRes });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : "Failed to revoke document",
      });
    }
  }
);

// 8b. Approve Pending Document (2-Party Approval Workflow)
router.post(
  "/api/v1/certificates/:trackingId/approve",
  requireOrgOrBridgeAuth,
  async (req: AuthenticatedRequest, res: Response) => {
    const org = req.callerOrg;
    if (!org) {
      res.status(403).json({ error: "Verified organization required" });
      return;
    }
    if (!hasScope(req, "approve")) {
      res.status(403).json({ error: "API key lacks 'approve' permission" });
      return;
    }
    const identifier = String(req.params.trackingId || "").trim();
    try {
      const admin = getSupabaseAdmin();
      const doc = await findDocumentByIdentifier(identifier);
      if (!doc) {
        res.status(404).json({ error: "Document not found" });
        return;
      }
      if (doc.org_id && doc.org_id !== org.id && !req.isTrustedBridge) {
        res.status(403).json({ error: "Document belongs to another organization" });
        return;
      }
      const approverUserId = String(req.body?.approverUserId || req.callerUserId || "").trim();
      if (!approverUserId || approverUserId === doc.issuer_user_id) {
        res.status(403).json({ error: "Issuer cannot approve their own document; distinct approver required" });
        return;
      }

      const chainRes = await relayerService.approveDocumentOnChain({
        docId: doc.tracking_id || doc.id,
        orgId: doc.org_id || org.id,
        approverUserId,
        externalSignature: String(req.body?.signature || "").trim() || undefined,
        externalKeyLabel: String(req.body?.keyId || "").trim() || undefined,
        externalPqcSigB64: String(req.body?.pqcSignatureB64 || "").trim() || undefined,
      });

      await admin
        .from("verified_documents")
        .update({
          status: "anchored",
          document_state: "approved",
          approver_user_id: approverUserId,
          approver_key_id: chainRes.keyIdLabel || "",
          anchor_status: "anchored",
          last_updated: new Date().toISOString(),
        })
        .eq("id", doc.id);

      res.json({ success: true, documentId: doc.id, blockchain: chainRes });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : "Failed to approve document",
      });
    }
  }
);

// 8c. Organization Issuer Key Lifecycle (Register / Rotate / Revoke Scoped Keys)
router.post(
  "/api/v1/org/issuer-keys",
  requireOrgOrBridgeAuth,
  async (req: AuthenticatedRequest, res: Response) => {
    const org = req.callerOrg;
    if (!org) {
      res.status(403).json({ error: "Verified organization required" });
      return;
    }
    if (!hasScope(req, "keys")) {
      res.status(403).json({ error: "API key lacks 'keys' management permission" });
      return;
    }
    const keyLabel = String(req.body?.keyLabel || "").trim();
    const ecdsaSigner = String(req.body?.ecdsaSigner || "").trim();
    const targetUserId = String(req.body?.targetUserId || req.callerUserId || org.user_id).trim();
    if (!keyLabel || !ecdsaSigner) {
      res.status(400).json({ error: "keyLabel and ecdsaSigner are required" });
      return;
    }
    try {
      const chainRes = await relayerService.registerIssuerKeyOnChain({
        orgId: org.id,
        adminUserId: req.callerUserId || org.user_id,
        targetUserId,
        keyLabel,
        ecdsaSigner,
        pqcPublicKeyHash: String(req.body?.pqcPublicKeyHash || "").trim() || undefined,
        keyVersion: Number(req.body?.keyVersion || 1),
        roleMask: Number(req.body?.roleMask || 14),
        expiresAt: Number(req.body?.expiresAt || 0),
        orgAdminSignature: String(req.body?.orgAdminSignature || "").trim() || undefined,
      });
      res.status(201).json({ success: true, keyLabel, ecdsaSigner, blockchain: chainRes });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : "Failed to register issuer key",
      });
    }
  }
);

router.post(
  "/api/v1/org/issuer-keys/:keyLabel/revoke",
  requireOrgOrBridgeAuth,
  async (req: AuthenticatedRequest, res: Response) => {
    const org = req.callerOrg;
    if (!org) {
      res.status(403).json({ error: "Verified organization required" });
      return;
    }
    if (!hasScope(req, "keys")) {
      res.status(403).json({ error: "API key lacks 'keys' management permission" });
      return;
    }
    const keyLabel = String(req.params.keyLabel || "").trim();
    try {
      const chainRes = await relayerService.revokeIssuerKeyOnChain({
        orgId: org.id,
        adminUserId: req.callerUserId || org.user_id,
        keyLabel,
        orgAdminSignature: String(req.body?.orgAdminSignature || "").trim() || undefined,
      });
      res.json({ success: true, keyLabel, revoked: true, blockchain: chainRes });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : "Failed to revoke issuer key",
      });
    }
  }
);

// 8d. Merkle Chunk Proof Verification & Arweave Storage Availability Monitor
router.post("/api/v1/verify/merkle-proof", async (req: Request, res: Response) => {
  try {
    const trackingId = String(req.body?.trackingId || "").trim();
    const leafHash = String(req.body?.leafHash || "").trim();
    const proof = Array.isArray(req.body?.proof) ? req.body.proof.map(String) : [];
    const leafIndex = Number(req.body?.leafIndex ?? 0);
    if (!trackingId || !leafHash) {
      res.status(400).json({ error: "trackingId and leafHash are required" });
      return;
    }

    const doc = await findDocumentByIdentifier(trackingId);
    const localValid = doc?.merkle_root
      ? verifyMerkleProofLocal(leafHash, proof, leafIndex, doc.merkle_root)
      : false;
    const onchain = await relayerService.verifyMerkleProofOnChain({
      docId: doc?.tracking_id || trackingId,
      leafHash,
      proof,
      leafIndex,
    });

    res.json({
      success: true,
      trackingId,
      localValid,
      onchainConfigured: onchain.configured,
      onchainValid: onchain.valid,
    });
  } catch (err) {
    res.status(500).json({
      error: err instanceof Error ? err.message : "Merkle proof verification failed",
    });
  }
});

router.get("/api/v1/storage/check/:arweaveId", async (req: Request, res: Response) => {
  const result = await checkArweaveAvailability(String(req.params.arweaveId || ""));
  res.status(result.available ? 200 : 404).json({ success: result.available, ...result });
});

// 9. Privacy-Safe Multi-Signal Public Verification (NEVER trusts DB status alone)
async function buildPublicVerificationResult(doc: any, providedHash?: string) {
  const admin = getSupabaseAdmin();
  const identifier = doc?.tracking_id || doc?.id || "";
  const onchain = await relayerService.verifyOnChain(identifier);

  let org: any = null;
  if (doc?.org_id) {
    const { data: orgRow } = await admin
      .from("trust_organizations")
      .select("id, org_name, org_type, domain, registration_number, status, onchain_profile_tx, onchain_explorer_url")
      .eq("id", doc.org_id)
      .maybeSingle();
    org = orgRow;
  }

  const { data: stepRows } = doc?.id
    ? await admin
        .from("trust_verification_steps")
        .select("step_order, step_name, status, tx_hash, updated_at")
        .eq("document_id", doc.id)
        .order("step_order", { ascending: true })
    : { data: [] };

  // Independent Signal 1: File Hash Integrity (true only if caller provided a file/hash that matches BOTH DB and on-chain)
  let integrityVerified: boolean | null = null;
  if (providedHash) {
    const cleanProvided = providedHash.replace(/^0x/i, "").toLowerCase();
    const dbHashMatches = Boolean(doc?.file_hash && doc.file_hash.replace(/^0x/i, "").toLowerCase() === cleanProvided);
    const chainHashMatches = onchain.exists && onchain.fileHash
      ? onchain.fileHash.replace(/^0x/i, "").toLowerCase() === cleanProvided
      : false;
    integrityVerified = onchain.exists ? dbHashMatches && chainHashMatches : false;
  }

  // Independent Signal 2: Real ML-DSA-65 PQC + on-chain key authorization
  let issuerVerified = false;
  if (doc?.pqc_signature_b64 && doc?.issuer_key_id && onchain.exists) {
    const canonicalMsg = `growhaz:v2:anchor:${onchain.docIdHash}:${onchain.orgIdHash}:${onchain.merkleRoot}:${onchain.fileHash}:${onchain.contentHash}`;
    const pqcOk = await verifyIssuerMlDsa65Signature({
      canonicalMessage: canonicalMsg,
      signatureB64: doc.pqc_signature_b64,
      keyIdLabel: doc.issuer_key_id,
    });
    issuerVerified = Boolean(pqcOk && onchain.issuerKeyActive);
  }

  // Independent Signal 3: Organization verified both in DB & on Arbitrum One
  const organizationVerified = Boolean(org?.status === "verified" && onchain.exists && onchain.orgActive);

  // Independent Signal 4: Live Arbitrum One state (revoked & superseded override any matching hash)
  const isRevoked = Boolean(onchain.revoked || doc?.status === "revoked");
  const isSuperseded = Boolean(onchain.superseded || doc?.document_state === "superseded");
  const isPendingApproval = Boolean(onchain.status === "PENDING_APPROVAL" || doc?.document_state === "pending_approval");
  const documentActive = Boolean(onchain.exists && onchain.status === "ACTIVE" && !isRevoked && !isSuperseded);

  let verdict: "verified" | "revoked" | "superseded" | "pending_approval" | "tampered" | "inconclusive" | "verification_failed" =
    "inconclusive";

  if (isRevoked) {
    verdict = "revoked";
  } else if (isSuperseded) {
    verdict = "superseded";
  } else if (isPendingApproval) {
    verdict = "pending_approval";
  } else if (integrityVerified === false) {
    verdict = "tampered";
  } else if (!onchain.configured || !onchain.reachable || !onchain.exists) {
    verdict = "inconclusive";
  } else if (documentActive && issuerVerified && organizationVerified) {
    verdict = "verified";
  } else {
    verdict = "verification_failed";
  }

  return {
    success: true,
    verdict,
    checks: {
      integrityVerified,
      issuerVerified,
      organizationVerified,
      documentActive,
      revoked: isRevoked,
      superseded: isSuperseded,
    },
    // Minimal privacy-safe DTO: zero PII, zero extracted_data text, zero storage_path, zero internal notes
    document: doc
      ? {
          id: doc.id,
          trackingId: doc.tracking_id,
          documentName: doc.document_name,
          documentType: doc.document_type,
          version: doc.version || 1,
          merkleRoot: doc.merkle_root,
          fileHash: doc.file_hash,
          contentHash: doc.content_hash,
          arweaveUrl: doc.ipfs_url && String(doc.ipfs_url).includes("arweave") ? doc.ipfs_url : null,
          chainTxHash: doc.chain_tx_hash,
          chainBlockNumber: doc.chain_block_number,
          chainNetwork: doc.chain_network,
          chainExplorerUrl: doc.chain_explorer_url,
          anchoredAt: doc.anchored_at,
          revokedAt: doc.revoked_at || null,
          pqcAlgorithm: doc.pqc_algorithm || null,
          issuerKeyId: doc.issuer_key_id || null,
        }
      : null,
    organization: org
      ? {
          id: org.id,
          orgName: org.org_name,
          orgType: org.org_type,
          domain: org.domain,
          registrationNumber: org.registration_number,
          status: org.status,
          onchainProfileTx: org.onchain_profile_tx,
          onchainExplorerUrl: org.onchain_explorer_url,
        }
      : null,
    steps: stepRows || [],
    onchain: {
      configured: onchain.configured,
      reachable: onchain.reachable,
      exists: onchain.exists,
      status: onchain.status,
      currentStage: onchain.currentStage,
      version: onchain.version,
      supersededByDocId: onchain.supersededByDocId,
      anchoredAt: onchain.anchoredAt,
    },
  };
}

router.get("/api/v1/verify/:identifier", async (req: Request, res: Response) => {
  try {
    const identifier = String(req.params.identifier || "").trim();
    if (!identifier) {
      res.status(400).json({ error: "identifier is required" });
      return;
    }

    const doc = await findDocumentByIdentifier(identifier);
    if (!doc) {
      res.status(404).json({ error: "No matching document found in verification ledger" });
      return;
    }

    const result = await buildPublicVerificationResult(doc);
    const admin = getSupabaseAdmin();
    await admin.from("verification_logs").insert({
      user_id: doc.user_id,
      document_name: doc.document_name,
      file_hash: doc.file_hash,
      content_hash: doc.content_hash,
      file_hash_match: false,
      content_hash_match: true,
      status: result.verdict,
      matched_document_id: doc.id,
    });

    res.json(result);
  } catch (err) {
    res.status(500).json({
      error: err instanceof Error ? err.message : "Verification lookup failed",
    });
  }
});

router.post(
  "/api/v1/verify/crosscheck",
  upload.single("file"),
  async (req: Request, res: Response) => {
    try {
      const providedHash = String(req.body?.fileHash || "").trim().toLowerCase();
      const trackingId = String(req.body?.trackingId || "").trim();
      const computedHash = req.file?.buffer
        ? sha256Buffer(req.file.buffer)
        : providedHash;

      if (!computedHash && !trackingId) {
        res.status(400).json({ error: "Provide file, fileHash, or trackingId" });
        return;
      }

      const doc = trackingId
        ? await findDocumentByIdentifier(trackingId)
        : await findDocumentByIdentifier(computedHash);

      if (!doc) {
        res.status(404).json({
          success: false,
          verdict: "verification_failed",
          computedHash: computedHash || null,
          error: "Document not found",
        });
        return;
      }

      const result = await buildPublicVerificationResult(doc, computedHash || undefined);
      res.json({
        ...result,
        computedHash: computedHash || null,
      });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : "Cross-check failed",
      });
    }
  }
);

// 10. Organization Dashboard Stats & API Key Rotation
router.get(
  "/api/v1/org/stats",
  requireOrgOrBridgeAuth,
  async (req: AuthenticatedRequest, res: Response) => {
    const org = req.callerOrg;
    if (!org) {
      res.status(403).json({ error: "Verified organization required" });
      return;
    }

    try {
      const admin = getSupabaseAdmin();
      const [{ data: docs }, { data: coinRow }, { data: logs }] = await Promise.all([
        admin
          .from("verified_documents")
          .select("*")
          .eq("org_id", org.id)
          .order("created_at", { ascending: false })
          .limit(200),
        admin
          .from("coin_balances")
          .select("balance")
          .eq("user_id", org.user_id)
          .maybeSingle(),
        admin
          .from("verification_logs")
          .select("*")
          .eq("user_id", org.user_id)
          .order("created_at", { ascending: false })
          .limit(100),
      ]);

      const docList = docs || [];
      const revoked = docList.filter(
        (d: any) => d.status === "revoked" || Boolean(d.revoked_at)
      ).length;

      res.json({
        success: true,
        organization: org,
        coinBalance: Number(coinRow?.balance || 0),
        stats: {
          totalRegistered: docList.length,
          totalActive: docList.length - revoked,
          totalRevoked: revoked,
          totalVerified: (logs || []).length,
        },
        documents: docList,
        verificationLogs: logs || [],
      });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : "Failed to load org stats",
      });
    }
  }
);

router.post(
  "/api/v1/org/keys/rotate",
  requireOrgOrBridgeAuth,
  async (req: AuthenticatedRequest, res: Response) => {
    const org = req.callerOrg;
    if (!org) {
      res.status(403).json({ error: "Verified organization required" });
      return;
    }

    try {
      const admin = getSupabaseAdmin();
      const nextKey = generateApiKey();
      const { error } = await admin
        .from("trust_organizations")
        .update({
          api_key_hash: nextKey.keyHash,
          api_key_prefix: nextKey.keyPrefix,
          updated_at: new Date().toISOString(),
        })
        .eq("id", org.id);

      if (error) throw new Error(error.message);

      res.json({
        success: true,
        apiKey: nextKey.plainKey,
        apiKeyPrefix: nextKey.keyPrefix,
      });
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : "Failed to rotate API key",
      });
    }
  }
);

export default router;
