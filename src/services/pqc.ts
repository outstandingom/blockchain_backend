import crypto from "crypto";

const dynamicImport = new Function(
  "specifier",
  "return import(specifier)"
) as (specifier: string) => Promise<any>;

let mlDsaModulePromise: Promise<any> | null = null;
let mlKemModulePromise: Promise<any> | null = null;

function getMlDsaModule() {
  if (!mlDsaModulePromise) {
    mlDsaModulePromise = dynamicImport("@noble/post-quantum/ml-dsa.js");
  }
  return mlDsaModulePromise;
}

function getMlKemModule() {
  if (!mlKemModulePromise) {
    mlKemModulePromise = dynamicImport("@noble/post-quantum/ml-kem.js");
  }
  return mlKemModulePromise;
}

function sha256HexBytes(buf: Uint8Array | Buffer): string {
  return "0x" + crypto.createHash("sha256").update(buf).digest("hex");
}

function getKeyWrappingKey(): Buffer {
  const configured =
    process.env.KMS_ENCRYPTION_KEY ||
    process.env.ISSUER_KEY_WRAP_SECRET ||
    "";
  if (configured.trim()) {
    return crypto.createHash("sha256").update(configured.trim(), "utf8").digest();
  }
  if (process.env.NODE_ENV === "production" && process.env.SUPABASE_URL) {
    throw new Error(
      "KMS_ENCRYPTION_KEY must be configured in production to wrap issuer private keys"
    );
  }
  // Ephemeral fallback ONLY for local unit/smoke tests without DB persistence
  if (!ephemeralTestWrappingKey) {
    ephemeralTestWrappingKey = crypto.randomBytes(32);
  }
  return ephemeralTestWrappingKey;
}

let ephemeralTestWrappingKey: Buffer | null = null;

/**
 * Wraps private key material with AES-256-GCM authenticated encryption bound to contextAad
 * (e.g., orgId:userId:keyIdLabel). Replace or augment with AWS KMS / GCP Cloud KMS envelope
 * wrapping by swapping this provider while keeping the envelope format intact.
 */
export function wrapPrivateKey(plaintextSecret: string, contextAad: string): string {
  const kek = getKeyWrappingKey();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", kek, iv);
  cipher.setAAD(Buffer.from(contextAad, "utf8"));
  const encrypted = Buffer.concat([
    cipher.update(plaintextSecret, "utf8"),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();
  return JSON.stringify({
    v: 1,
    alg: "AES-256-GCM",
    iv: iv.toString("base64"),
    tag: tag.toString("base64"),
    ct: encrypted.toString("base64"),
  });
}

export function unwrapPrivateKey(wrappedJson: string, contextAad: string): string {
  const parsed = JSON.parse(wrappedJson) as {
    iv: string;
    tag: string;
    ct: string;
  };
  const kek = getKeyWrappingKey();
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    kek,
    Buffer.from(parsed.iv, "base64")
  );
  decipher.setAAD(Buffer.from(contextAad, "utf8"));
  decipher.setAuthTag(Buffer.from(parsed.tag, "base64"));
  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(parsed.ct, "base64")),
    decipher.final(),
  ]);
  return decrypted.toString("utf8");
}

// ---------------------------------------------------------------------------
// FIPS 204: Real ML-DSA-65 Digital Signatures
// ---------------------------------------------------------------------------

export async function generateMlDsa65Keypair(): Promise<{
  publicKeyB64: string;
  secretKeyB64: string;
  publicKeyHash: string;
}> {
  const { ml_dsa65 } = await getMlDsaModule();
  const seed = crypto.randomBytes(ml_dsa65.lengths.seed ?? 32);
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  return {
    publicKeyB64: Buffer.from(publicKey).toString("base64"),
    secretKeyB64: Buffer.from(secretKey).toString("base64"),
    publicKeyHash: sha256HexBytes(publicKey),
  };
}

export async function signMlDsa65(
  message: string | Buffer,
  secretKeyB64: string
): Promise<{
  algorithm: "ML-DSA-65";
  signatureB64: string;
  signatureHash: string;
}> {
  const { ml_dsa65 } = await getMlDsaModule();
  const msgBytes = typeof message === "string" ? Buffer.from(message, "utf8") : message;
  const secretBytes = new Uint8Array(Buffer.from(secretKeyB64, "base64"));
  const sigBytes: Uint8Array = ml_dsa65.sign(msgBytes, secretBytes);
  return {
    algorithm: "ML-DSA-65",
    signatureB64: Buffer.from(sigBytes).toString("base64"),
    signatureHash: sha256HexBytes(sigBytes),
  };
}

export async function verifyMlDsa65(
  message: string | Buffer,
  signatureB64: string,
  publicKeyB64: string
): Promise<boolean> {
  try {
    const { ml_dsa65 } = await getMlDsaModule();
    const msgBytes = typeof message === "string" ? Buffer.from(message, "utf8") : message;
    const sigBytes = new Uint8Array(Buffer.from(signatureB64, "base64"));
    const pubBytes = new Uint8Array(Buffer.from(publicKeyB64, "base64"));
    return Boolean(ml_dsa65.verify(sigBytes, msgBytes, pubBytes));
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// FIPS 203 (ML-KEM-768) + HKDF-SHA256 + AES-256-GCM Document Encryption
// ---------------------------------------------------------------------------

export interface HybridPqcEncryptedEnvelope {
  algorithm: "ML-KEM-768+HKDF-SHA256+AES-256-GCM";
  kemCiphertextB64: string;
  ivB64: string;
  authTagB64: string;
  ciphertextB64: string;
}

export async function generateMlKem768Keypair(): Promise<{
  publicKeyB64: string;
  secretKeyB64: string;
}> {
  const { ml_kem768 } = await getMlKemModule();
  const seed = crypto.randomBytes(ml_kem768.lengths.seed ?? 64);
  const { publicKey, secretKey } = ml_kem768.keygen(seed);
  return {
    publicKeyB64: Buffer.from(publicKey).toString("base64"),
    secretKeyB64: Buffer.from(secretKey).toString("base64"),
  };
}

export async function encryptDocumentHybridPqc(
  plaintext: Buffer | string,
  recipientPublicKeyB64: string
): Promise<HybridPqcEncryptedEnvelope> {
  const { ml_kem768 } = await getMlKemModule();
  const pubBytes = new Uint8Array(Buffer.from(recipientPublicKeyB64, "base64"));
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(pubBytes);

  const aesKey = Buffer.from(
    crypto.hkdfSync(
      "sha256",
      Buffer.from(sharedSecret),
      Buffer.alloc(0),
      Buffer.from("growhaz-mlkem768-aes256gcm-v1", "utf8"),
      32
    )
  );

  const iv = crypto.randomBytes(12);
  const plainBuf = typeof plaintext === "string" ? Buffer.from(plaintext, "utf8") : plaintext;
  const cipher = crypto.createCipheriv("aes-256-gcm", aesKey, iv);
  const encrypted = Buffer.concat([cipher.update(plainBuf), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return {
    algorithm: "ML-KEM-768+HKDF-SHA256+AES-256-GCM",
    kemCiphertextB64: Buffer.from(cipherText).toString("base64"),
    ivB64: iv.toString("base64"),
    authTagB64: authTag.toString("base64"),
    ciphertextB64: encrypted.toString("base64"),
  };
}

export async function decryptDocumentHybridPqc(
  envelope: HybridPqcEncryptedEnvelope,
  recipientSecretKeyB64: string
): Promise<Buffer> {
  const { ml_kem768 } = await getMlKemModule();
  const kemCt = new Uint8Array(Buffer.from(envelope.kemCiphertextB64, "base64"));
  const skBytes = new Uint8Array(Buffer.from(recipientSecretKeyB64, "base64"));
  const sharedSecret: Uint8Array = ml_kem768.decapsulate(kemCt, skBytes);

  const aesKey = Buffer.from(
    crypto.hkdfSync(
      "sha256",
      Buffer.from(sharedSecret),
      Buffer.alloc(0),
      Buffer.from("growhaz-mlkem768-aes256gcm-v1", "utf8"),
      32
    )
  );

  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    aesKey,
    Buffer.from(envelope.ivB64, "base64")
  );
  decipher.setAuthTag(Buffer.from(envelope.authTagB64, "base64"));
  return Buffer.concat([
    decipher.update(Buffer.from(envelope.ciphertextB64, "base64")),
    decipher.final(),
  ]);
}
