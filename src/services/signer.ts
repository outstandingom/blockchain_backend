import crypto from "crypto";
import { ethers } from "ethers";
import { config } from "../config";
import { sha256TextHex } from "./merkle";

export const ROLE_ORG_ADMIN = 1;
export const ROLE_ISSUER = 2;
export const ROLE_REVOKER = 4;
export const ROLE_OPERATOR = 8;
export const ROLE_APPROVER = 16;
export const ROLE_ALL_OPS = ROLE_ISSUER | ROLE_REVOKER | ROLE_OPERATOR | ROLE_APPROVER;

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

function getMasterSeed(): string {
  return (
    process.env.ISSUER_KEY_MASTER_SECRET ||
    config.privateKey ||
    "growhaz-ephemeral-dev-seed"
  );
}

/**
 * Derives an organization-isolated ECDSA signing wallet + hybrid PQC commitment
 * keyed strictly to (orgId, roleTag, keyVersion) using HMAC-SHA256.
 * ABC University's derived keys can never authorize XYZ Company's documents.
 */
export function deriveOrgSigner(
  orgId: string,
  roleTag: "admin" | "issuer" | "approver" | "revoker" | "operator",
  keyVersion = 1
): {
  wallet: ethers.Wallet;
  keyIdLabel: string;
  pqcPublicKeyHash: string;
} {
  const master = getMasterSeed();
  const privBytes = crypto
    .createHmac("sha256", master)
    .update(`growhaz:v2:ecdsa:${orgId}:${roleTag}:v${keyVersion}`)
    .digest("hex");
  const wallet = new ethers.Wallet("0x" + privBytes);

  // Hybrid ML-DSA-65 public key commitment placeholder / companion commitment
  const pqcPublicKeyHash =
    "0x" +
    crypto
      .createHmac("sha256", master)
      .update(`growhaz:v2:ml-dsa-65:${orgId}:${roleTag}:v${keyVersion}`)
      .digest("hex");

  return {
    wallet,
    keyIdLabel: `${orgId}:${roleTag}:v${keyVersion}`,
    pqcPublicKeyHash,
  };
}

/**
 * Computes a deterministic hybrid PQC signature commitment bound to the action payload
 * and organization key. Replaced transparently when an organization submits an external ML-DSA-65 signature.
 */
export function computeHybridPqcSignatureHash(
  payloadHash: string,
  orgId: string,
  keyIdLabel: string,
  externalPqcSigHex?: string
): string {
  if (externalPqcSigHex && externalPqcSigHex.trim()) {
    return sha256TextHex(externalPqcSigHex.trim());
  }
  const master = getMasterSeed();
  return (
    "0x" +
    crypto
      .createHmac("sha256", master)
      .update(`growhaz:v2:pqc-sig:${orgId}:${keyIdLabel}:${payloadHash}`)
      .digest("hex")
  );
}
