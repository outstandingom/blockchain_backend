import crypto from "crypto";
import { ethers } from "ethers";
import { canonicalKeyId, sha256TextHex } from "./merkle";
import {
  generateMlDsa65Keypair,
  signMlDsa65,
  unwrapPrivateKey,
  verifyMlDsa65,
  wrapPrivateKey,
} from "./pqc";
import { getSupabaseAdmin } from "./supabase";

export const ROLE_ORG_ADMIN = 1;
export const ROLE_ISSUER = 2;
export const ROLE_REVOKER = 4;
export const ROLE_OPERATOR = 8;
export const ROLE_APPROVER = 16;
export const ROLE_OPS_WITHOUT_APPROVER = ROLE_ISSUER | ROLE_REVOKER | ROLE_OPERATOR; // 14

export function getEip712Domain(chainId: number, contractAddress: string) {
  return {
    name: "GrowhazTrustRegistry",
    version: "2",
    chainId,
    verifyingContract: contractAddress,
  };
}

export const EIP712_TYPES = {
  RegisterIssuerKey: [
    { name: "keyId", type: "bytes32" },
    { name: "orgId", type: "bytes32" },
    { name: "ecdsaSigner", type: "address" },
    { name: "actorIdentityHash", type: "bytes32" },
    { name: "pqcPublicKeyHash", type: "bytes32" },
    { name: "keyVersion", type: "uint32" },
    { name: "roleMask", type: "uint8" },
    { name: "expiresAt", type: "uint64" },
    { name: "nonce", type: "uint256" },
    { name: "deadline", type: "uint256" },
  ],
  RevokeIssuerKey: [
    { name: "keyId", type: "bytes32" },
    { name: "orgId", type: "bytes32" },
    { name: "nonce", type: "uint256" },
    { name: "deadline", type: "uint256" },
  ],
  AnchorDocument: [
    { name: "docId", type: "bytes32" },
    { name: "orgId", type: "bytes32" },
    { name: "merkleRoot", type: "bytes32" },
    { name: "fileHash", type: "bytes32" },
    { name: "contentHash", type: "bytes32" },
    { name: "storageCommitment", type: "bytes32" },
    { name: "totalChunks", type: "uint32" },
    { name: "totalTokens", type: "uint32" },
    { name: "docTypeHash", type: "bytes32" },
    { name: "previousDocId", type: "bytes32" },
    { name: "keyId", type: "bytes32" },
    { name: "pqcSignatureHash", type: "bytes32" },
    { name: "nonce", type: "uint256" },
    { name: "deadline", type: "uint256" },
  ],
  ApproveDocument: [
    { name: "docId", type: "bytes32" },
    { name: "keyId", type: "bytes32" },
    { name: "pqcSignatureHash", type: "bytes32" },
    { name: "nonce", type: "uint256" },
    { name: "deadline", type: "uint256" },
  ],
  RevokeDocument: [
    { name: "docId", type: "bytes32" },
    { name: "revokeReasonHash", type: "bytes32" },
    { name: "keyId", type: "bytes32" },
    { name: "pqcSignatureHash", type: "bytes32" },
    { name: "nonce", type: "uint256" },
    { name: "deadline", type: "uint256" },
  ],
  RecordProcessStep: [
    { name: "docId", type: "bytes32" },
    { name: "stage", type: "uint8" },
    { name: "actorIdHash", type: "bytes32" },
    { name: "evidenceHash", type: "bytes32" },
    { name: "notesHash", type: "bytes32" },
    { name: "keyId", type: "bytes32" },
    { name: "pqcSignatureHash", type: "bytes32" },
    { name: "nonce", type: "uint256" },
    { name: "deadline", type: "uint256" },
  ],
};

export interface IndependentIssuerKeyMaterial {
  id?: string;
  orgId: string;
  userId: string;
  keyIdLabel: string;
  keyIdHash: string;
  actorIdentityHash: string;
  wallet: ethers.Wallet;
  mlDsaPublicKeyB64: string;
  mlDsaSecretKeyB64: string;
  pqcPublicKeyHash: string;
  keyVersion: number;
  roleMask: number;
  status: "active" | "rotated" | "revoked";
}

// Memory fallback ONLY used when Supabase env is not configured (e.g., smoke tests)
const inMemoryKeyStore = new Map<string, IndependentIssuerKeyMaterial>();

export function buildActorIdentityHash(userId: string, orgId: string): string {
  return sha256TextHex(`growhaz:actor-identity:${orgId.trim().toLowerCase()}:${userId.trim().toLowerCase()}`);
}

function keyAad(orgId: string, userId: string, keyIdLabel: string): string {
  return `growhaz:issuer-key:v2:${orgId}:${userId}:${keyIdLabel}`;
}

function hasSupabaseConfigured(): boolean {
  return Boolean(process.env.SUPABASE_URL && process.env.SUPABASE_SERVICE_ROLE_KEY);
}

/**
 * Generates completely independent cryptographic keys (random CSPRNG ECDSA secp256k1 +
 * independent FIPS 204 ML-DSA-65 keypair) for a single approved issuer identity.
 * Zero shared master-secret derivation across organizations or users.
 */
export async function createIndependentIssuerKey(params: {
  orgId: string;
  userId: string;
  roleMask: number;
  keyVersion?: number;
  expiresAtIso?: string | null;
  persistToDb?: boolean;
}): Promise<IndependentIssuerKeyMaterial> {
  const wallet = new ethers.Wallet(ethers.Wallet.createRandom().privateKey);
  const mlDsa = await generateMlDsa65Keypair();
  const keyVersion = params.keyVersion ?? 1;
  const suffix = crypto.randomBytes(4).toString("hex");
  const keyIdLabel = `${params.orgId}:${params.userId}:r${params.roleMask}:v${keyVersion}:${suffix}`;
  const keyIdHash = canonicalKeyId(keyIdLabel);
  const actorIdentityHash = buildActorIdentityHash(params.userId, params.orgId);

  const material: IndependentIssuerKeyMaterial = {
    orgId: params.orgId,
    userId: params.userId,
    keyIdLabel,
    keyIdHash,
    actorIdentityHash,
    wallet,
    mlDsaPublicKeyB64: mlDsa.publicKeyB64,
    mlDsaSecretKeyB64: mlDsa.secretKeyB64,
    pqcPublicKeyHash: mlDsa.publicKeyHash,
    keyVersion,
    roleMask: params.roleMask,
    status: "active",
  };

  if (params.persistToDb !== false && hasSupabaseConfigured()) {
    const admin = getSupabaseAdmin();
    const aad = keyAad(params.orgId, params.userId, keyIdLabel);
    const { data, error } = await admin
      .from("trust_issuer_keys")
      .insert({
        org_id: params.orgId,
        user_id: params.userId,
        key_id_label: keyIdLabel,
        key_id_hash: keyIdHash,
        ecdsa_address: wallet.address,
        encrypted_ecdsa_privkey: wrapPrivateKey(wallet.privateKey, aad),
        ml_dsa_65_public_key_b64: mlDsa.publicKeyB64,
        encrypted_ml_dsa_65_privkey: wrapPrivateKey(mlDsa.secretKeyB64, aad),
        pqc_public_key_hash: mlDsa.publicKeyHash,
        key_version: keyVersion,
        role_mask: params.roleMask,
        status: "active",
        expires_at: params.expiresAtIso ?? null,
      })
      .select("id")
      .single();
    if (error) {
      throw new Error(`Failed to persist independent issuer key: ${error.message}`);
    }
    material.id = data.id;
  } else {
    inMemoryKeyStore.set(keyIdLabel, material);
  }

  return material;
}

export async function getOrCreateActiveIssuerKey(params: {
  orgId: string;
  userId: string;
  requiredRoleBit: number;
}): Promise<IndependentIssuerKeyMaterial> {
  if (hasSupabaseConfigured()) {
    const admin = getSupabaseAdmin();
    const { data: rows } = await admin
      .from("trust_issuer_keys")
      .select("*")
      .eq("org_id", params.orgId)
      .eq("user_id", params.userId)
      .eq("status", "active")
      .order("key_version", { ascending: false })
      .limit(10);

    const matching = (rows || []).find(
      (r: any) =>
        (Number(r.role_mask) & params.requiredRoleBit) === params.requiredRoleBit &&
        (!r.expires_at || new Date(r.expires_at).getTime() > Date.now())
    );

    if (matching) {
      const aad = keyAad(matching.org_id, matching.user_id, matching.key_id_label);
      const privHex = unwrapPrivateKey(matching.encrypted_ecdsa_privkey, aad);
      const mlDsaSk = unwrapPrivateKey(matching.encrypted_ml_dsa_65_privkey, aad);
      return {
        id: matching.id,
        orgId: matching.org_id,
        userId: matching.user_id,
        keyIdLabel: matching.key_id_label,
        keyIdHash: matching.key_id_hash,
        actorIdentityHash: buildActorIdentityHash(matching.user_id, matching.org_id),
        wallet: new ethers.Wallet(privHex),
        mlDsaPublicKeyB64: matching.ml_dsa_65_public_key_b64,
        mlDsaSecretKeyB64: mlDsaSk,
        pqcPublicKeyHash: matching.pqc_public_key_hash,
        keyVersion: Number(matching.key_version),
        roleMask: Number(matching.role_mask),
        status: matching.status,
      };
    }

    const defaultRoleMask =
      params.requiredRoleBit === ROLE_APPROVER ? ROLE_APPROVER : ROLE_OPS_WITHOUT_APPROVER;
    return createIndependentIssuerKey({
      orgId: params.orgId,
      userId: params.userId,
      roleMask: defaultRoleMask,
      keyVersion: 1,
      persistToDb: true,
    });
  }

  for (const item of inMemoryKeyStore.values()) {
    if (
      item.orgId === params.orgId &&
      item.userId === params.userId &&
      item.status === "active" &&
      (item.roleMask & params.requiredRoleBit) === params.requiredRoleBit
    ) {
      return item;
    }
  }
  const roleMask =
    params.requiredRoleBit === ROLE_APPROVER ? ROLE_APPROVER : ROLE_OPS_WITHOUT_APPROVER;
  return createIndependentIssuerKey({
    orgId: params.orgId,
    userId: params.userId,
    roleMask,
    persistToDb: false,
  });
}

export async function signPayloadMlDsa65(
  canonicalMessage: string,
  key: IndependentIssuerKeyMaterial
): Promise<{
  algorithm: "ML-DSA-65";
  signatureB64: string;
  signatureHash: string;
}> {
  return signMlDsa65(canonicalMessage, key.mlDsaSecretKeyB64);
}

export async function verifyIssuerMlDsa65Signature(params: {
  canonicalMessage: string;
  signatureB64: string;
  keyIdLabel: string;
}): Promise<boolean> {
  if (!params.signatureB64 || !params.keyIdLabel) return false;
  if (hasSupabaseConfigured()) {
    const admin = getSupabaseAdmin();
    const { data: keyRow } = await admin
      .from("trust_issuer_keys")
      .select("ml_dsa_65_public_key_b64, status")
      .eq("key_id_label", params.keyIdLabel)
      .maybeSingle();
    if (!keyRow?.ml_dsa_65_public_key_b64) return false;
    return verifyMlDsa65(
      params.canonicalMessage,
      params.signatureB64,
      keyRow.ml_dsa_65_public_key_b64
    );
  }
  const mem = inMemoryKeyStore.get(params.keyIdLabel);
  if (!mem) return false;
  return verifyMlDsa65(params.canonicalMessage, params.signatureB64, mem.mlDsaPublicKeyB64);
}

export async function markIssuerKeyRevokedInDb(keyIdLabel: string, revokedByUserId?: string) {
  if (hasSupabaseConfigured()) {
    const admin = getSupabaseAdmin();
    await admin
      .from("trust_issuer_keys")
      .update({
        status: "revoked",
        revoked_at: new Date().toISOString(),
        revoked_by: revokedByUserId || null,
      })
      .eq("key_id_label", keyIdLabel);
  }
  const mem = inMemoryKeyStore.get(keyIdLabel);
  if (mem) mem.status = "revoked";
}
