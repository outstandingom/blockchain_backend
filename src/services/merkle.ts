import crypto from "crypto";
import { ethers } from "ethers";

export enum LifecycleStage {
  NONE = 0,
  ISSUED = 1,
  UPDATED = 2,
  REVIEWED = 3,
  APPROVED = 4,
  COMPLETED = 5,
  BOUGHT = 6,
  DELIVERED = 7,
  VERIFIED = 8,
  DISPUTED = 9,
  CLOSED = 10,
}

export const STAGE_NAMES: Record<number, string> = {
  0: "NONE",
  1: "ISSUED",
  2: "UPDATED",
  3: "REVIEWED",
  4: "APPROVED",
  5: "COMPLETED",
  6: "BOUGHT",
  7: "DELIVERED",
  8: "VERIFIED",
  9: "DISPUTED",
  10: "CLOSED",
};

export const PLATFORM_ORG_ID_BYTES32 = ethers.keccak256(
  ethers.toUtf8Bytes("GROWHAZ_PLATFORM")
);

const BYTES32_RE = /^0x[0-9a-fA-F]{64}$/;
const HEX64_RE = /^[0-9a-fA-F]{64}$/;

export function sha256BufferHex(buf: Buffer): string {
  return "0x" + crypto.createHash("sha256").update(buf).digest("hex");
}

export function sha256TextHex(text: string): string {
  return sha256BufferHex(Buffer.from(text, "utf8"));
}

/**
 * Canonical bytes32 hash conversion:
 * - Accepts an existing 0x-prefixed 32-byte hex string or 64-char raw hex SHA-256 string
 * - Otherwise computes SHA-256 of the UTF-8 string under a domain prefix
 */
export function toBytes32Hash(input: string, domainPrefix = "growhaz:hash:"): string {
  const trimmed = (input || "").trim();
  if (!trimmed) return ethers.ZeroHash;
  if (BYTES32_RE.test(trimmed)) return trimmed.toLowerCase();
  if (HEX64_RE.test(trimmed)) return "0x" + trimmed.toLowerCase();
  return sha256TextHex(`${domainPrefix}${trimmed}`);
}

export function canonicalOrgId(orgId: string): string {
  const trimmed = (orgId || "").trim();
  if (!trimmed) {
    throw new Error("orgId cannot be empty");
  }
  if (trimmed === "platform" || trimmed === "GROWHAZ_PLATFORM") {
    return PLATFORM_ORG_ID_BYTES32;
  }
  if (BYTES32_RE.test(trimmed)) return trimmed.toLowerCase();
  return sha256TextHex(`growhaz:org:${trimmed.toLowerCase()}`);
}

export function canonicalDocId(docId: string): string {
  const trimmed = (docId || "").trim();
  if (!trimmed) {
    throw new Error("docId cannot be empty");
  }
  if (BYTES32_RE.test(trimmed)) return trimmed.toLowerCase();
  return sha256TextHex(`growhaz:doc:${trimmed}`);
}

export function canonicalKeyId(keyId: string): string {
  const trimmed = (keyId || "").trim();
  if (!trimmed) {
    throw new Error("keyId cannot be empty");
  }
  if (BYTES32_RE.test(trimmed)) return trimmed.toLowerCase();
  return sha256TextHex(`growhaz:key:${trimmed}`);
}

export function mapStageToEnum(stage: string | number): LifecycleStage {
  if (typeof stage === "number" && stage >= 1 && stage <= 10) {
    return stage as LifecycleStage;
  }
  const normalized = String(stage || "")
    .trim()
    .toUpperCase()
    .replace(/[\s-]+/g, "_");

  if (normalized === "ISSUED" || normalized === "CREATED") return LifecycleStage.ISSUED;
  if (normalized === "UPDATED" || normalized === "MODIFIED" || normalized === "REVISED") {
    return LifecycleStage.UPDATED;
  }
  if (normalized === "REVIEWED" || normalized === "IN_REVIEW") {
    return LifecycleStage.REVIEWED;
  }
  if (normalized === "APPROVED") return LifecycleStage.APPROVED;
  if (normalized === "COMPLETED" || normalized === "DONE") {
    return LifecycleStage.COMPLETED;
  }
  if (normalized === "BOUGHT" || normalized === "PURCHASED") {
    return LifecycleStage.BOUGHT;
  }
  if (normalized === "DELIVERED" || normalized === "SHIPPED") {
    return LifecycleStage.DELIVERED;
  }
  if (normalized === "VERIFIED" || normalized === "CHECKED") {
    return LifecycleStage.VERIFIED;
  }
  if (normalized === "DISPUTED" || normalized === "FLAGGED") {
    return LifecycleStage.DISPUTED;
  }
  if (normalized === "CLOSED" || normalized === "FINALIZED") {
    return LifecycleStage.CLOSED;
  }
  return LifecycleStage.UPDATED;
}

export interface ChunkedMerkleTree {
  merkleRoot: string;
  leaves: string[];
  levels: string[][];
  totalChunks: number;
  totalTokens: number;
  chunkSizeBytes: number;
}

function hashLeaf(chunk: Buffer): string {
  return (
    "0x" +
    crypto
      .createHash("sha256")
      .update(Buffer.concat([Buffer.from([0x00]), chunk]))
      .digest("hex")
  );
}

function hashNode(leftHex: string, rightHex: string): string {
  const left = Buffer.from(leftHex.slice(2), "hex");
  const right = Buffer.from(rightHex.slice(2), "hex");
  return (
    "0x" +
    crypto
      .createHash("sha256")
      .update(Buffer.concat([Buffer.from([0x01]), left, right]))
      .digest("hex")
  );
}

/**
 * Splits a document payload into fixed byte chunks, hashes each leaf with domain prefix 0x00,
 * and builds a binary SHA-256 Merkle tree (0x01 internal nodes) matching GrowhazTrustRegistry.computeMerkleRoot().
 */
export function buildChunkedMerkleTree(
  payload: Buffer | string,
  chunkSizeBytes = 1024
): ChunkedMerkleTree {
  const buf = typeof payload === "string" ? Buffer.from(payload, "utf8") : payload;
  const safeChunkSize = Math.max(64, chunkSizeBytes);
  const chunks: Buffer[] = [];

  if (buf.length === 0) {
    chunks.push(Buffer.alloc(0));
  } else {
    for (let offset = 0; offset < buf.length; offset += safeChunkSize) {
      chunks.push(buf.subarray(offset, offset + safeChunkSize));
    }
  }

  const leaves = chunks.map(hashLeaf);
  const levels: string[][] = [leaves];

  let current = leaves;
  while (current.length > 1) {
    const nextLevel: string[] = [];
    for (let i = 0; i < current.length; i += 2) {
      const left = current[i];
      const right = i + 1 < current.length ? current[i + 1] : current[i];
      nextLevel.push(hashNode(left, right));
    }
    levels.push(nextLevel);
    current = nextLevel;
  }

  const textStr = buf.toString("utf8");
  const tokens = textStr.trim() ? textStr.trim().split(/\s+/).length : 0;

  return {
    merkleRoot: current[0],
    leaves,
    levels,
    totalChunks: chunks.length,
    totalTokens: tokens,
    chunkSizeBytes: safeChunkSize,
  };
}

export function getMerkleProof(tree: ChunkedMerkleTree, leafIndex: number): string[] {
  if (leafIndex < 0 || leafIndex >= tree.leaves.length) {
    throw new Error(`leafIndex ${leafIndex} out of bounds (0..${tree.leaves.length - 1})`);
  }
  const proof: string[] = [];
  let idx = leafIndex;
  for (let levelIdx = 0; levelIdx < tree.levels.length - 1; levelIdx++) {
    const level = tree.levels[levelIdx];
    const isRight = (idx & 1) === 1;
    const siblingIdx = isRight ? idx - 1 : idx + 1;
    const sibling = siblingIdx < level.length ? level[siblingIdx] : level[idx];
    proof.push(sibling);
    idx >>= 1;
  }
  return proof;
}

export function verifyMerkleProofLocal(
  leafHash: string,
  proof: string[],
  leafIndex: number,
  expectedRoot: string
): boolean {
  let computed = toBytes32Hash(leafHash);
  let idx = leafIndex;
  for (const sibling of proof) {
    const sibHex = toBytes32Hash(sibling);
    computed = (idx & 1) === 0 ? hashNode(computed, sibHex) : hashNode(sibHex, computed);
    idx >>= 1;
  }
  return computed.toLowerCase() === toBytes32Hash(expectedRoot).toLowerCase();
}
