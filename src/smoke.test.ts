import assert from "node:assert/strict";
import http from "node:http";
import { buildChunkedMerkleTree, getMerkleProof, verifyMerkleProofLocal } from "./services/merkle";
import {
  createIndependentIssuerKey,
  ROLE_ISSUER,
  signPayloadMlDsa65,
  verifyIssuerMlDsa65Signature,
} from "./services/signer";
import {
  decryptDocumentHybridPqc,
  encryptDocumentHybridPqc,
  generateMlKem768Keypair,
  unwrapPrivateKey,
  wrapPrivateKey,
} from "./services/pqc";
import { generateQrDataUrl, generateQrPngBuffer, generateTrackingId } from "./services/qr";
import { createApp } from "./server";

async function run() {
  // 1. Test tracking ID & QR generation
  const id = generateTrackingId();
  assert.match(id, /^GHZ-\d{8}-[A-F0-9]{8}$/);
  const dataUrl = await generateQrDataUrl(id);
  assert.ok(dataUrl.startsWith("data:image/png;base64,"));
  const pngBuf = await generateQrPngBuffer(id);
  assert.ok(pngBuf.length > 100);

  // 2. Test chunked SHA-256 Merkle tree & leaf proofs
  const payload = "GrowHaz V2 Merkle Test Payload ".repeat(120);
  const tree = buildChunkedMerkleTree(payload, 512);
  assert.ok(tree.totalChunks >= 5);
  for (let i = 0; i < tree.leaves.length; i++) {
    const proof = getMerkleProof(tree, i);
    assert.equal(verifyMerkleProofLocal(tree.leaves[i], proof, i, tree.merkleRoot), true);
  }
  assert.equal(verifyMerkleProofLocal("0x" + "00".repeat(32), getMerkleProof(tree, 0), 0, tree.merkleRoot), false);

  // 3. Test independent per-issuer keys, KMS key wrapping, ML-DSA-65, and ML-KEM-768 hybrid encryption
  process.env.KMS_ENCRYPTION_KEY = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  const k1 = await createIndependentIssuerKey({
    orgId: "org-abc",
    userId: "user-1",
    roleMask: ROLE_ISSUER,
    persistToDb: false,
  });
  const k2 = await createIndependentIssuerKey({
    orgId: "org-xyz",
    userId: "user-2",
    roleMask: ROLE_ISSUER,
    persistToDb: false,
  });
  assert.notEqual(k1.wallet.address, k2.wallet.address);
  assert.notEqual(k1.mlDsaPublicKeyB64, k2.mlDsaPublicKeyB64);

  const sampleMsg = "growhaz-v2-test-payload";
  const sig = await signPayloadMlDsa65(sampleMsg, k1);
  assert.equal(
    await verifyIssuerMlDsa65Signature({
      canonicalMessage: sampleMsg,
      signatureB64: sig.signatureB64,
      keyIdLabel: k1.keyIdLabel,
    }),
    true
  );
  assert.equal(
    await verifyIssuerMlDsa65Signature({
      canonicalMessage: sampleMsg,
      signatureB64: sig.signatureB64,
      keyIdLabel: k2.keyIdLabel,
    }),
    false
  );

  const wrapped = wrapPrivateKey("0x" + "ab".repeat(32), "smoke-test-aad");
  assert.equal(unwrapPrivateKey(wrapped, "smoke-test-aad"), "0x" + "ab".repeat(32));

  const kemPair = await generateMlKem768Keypair();
  const plaintext = Buffer.from("Confidential GrowHaz Certificate Payload", "utf8");
  const encrypted = await encryptDocumentHybridPqc(plaintext, kemPair.publicKeyB64);
  const decrypted = await decryptDocumentHybridPqc(encrypted, kemPair.secretKeyB64);
  assert.equal(decrypted.toString("utf8"), plaintext.toString("utf8"));

  // 4. Test Express HTTP routes in memory
  const app = createApp();
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address() as { port: number };
  const base = `http://127.0.0.1:${addr.port}`;

  try {
    const healthRes = await fetch(`${base}/api/health`);
    assert.equal(healthRes.status, 200);
    const healthJson = (await healthRes.json()) as { ok: boolean };
    assert.equal(healthJson.ok, true);

    const pricingRes = await fetch(`${base}/api/v1/pricing`);
    assert.equal(pricingRes.status, 200);
    const pricingJson = (await pricingRes.json()) as any;
    assert.equal(pricingJson.plans.organizationRegistration.baseInr, 999);
    assert.equal(pricingJson.plans.hashVerification.baseInr, 99);
    assert.equal(pricingJson.plans.onchainStorageProcess.baseInr, 299);

    const qrRes = await fetch(`${base}/api/v1/certificates/${encodeURIComponent(id)}/qr`);
    assert.equal(qrRes.status, 200);
    assert.equal(qrRes.headers.get("content-type"), "image/png");

    console.log("ALL SMOKE TESTS PASSED");
  } finally {
    server.close();
  }
}

run().catch((err) => {
  console.error(err);
  process.exit(1);
});
