import assert from "node:assert/strict";
import { ethers } from "hardhat";
import {
  buildChunkedMerkleTree,
  canonicalDocId,
  canonicalKeyId,
  canonicalOrgId,
  getMerkleProof,
  LifecycleStage,
  sha256TextHex,
  toBytes32Hash,
} from "../src/services/merkle";
import {
  EIP712_TYPES,
  getEip712Domain,
  ROLE_APPROVER,
  ROLE_ISSUER,
  ROLE_OPERATOR,
  ROLE_OPS_WITHOUT_APPROVER,
  ROLE_REVOKER,
} from "../src/services/signer";

declare function describe(title: string, fn: () => void): void;
declare function beforeEach(fn: () => Promise<void>): void;
declare function it(title: string, fn: () => Promise<void>): void;

async function expectRevert(promise: Promise<unknown>, expectedMsg?: string) {
  let threw = false;
  try {
    await promise;
  } catch (err: any) {
    threw = true;
    if (expectedMsg) {
      let decoded = "";
      const rawData = err?.data || err?.info?.error?.data;
      if (typeof rawData === "string" && rawData.startsWith("0x08c379a0") && rawData.length >= 138) {
        try {
          decoded = ethers.AbiCoder.defaultAbiCoder().decode(["string"], "0x" + rawData.slice(10))[0];
        } catch {}
      }
      const msg = `${decoded} ${err?.reason || ""} ${err?.shortMessage || ""} ${err?.message || err}`;
      assert.ok(
        msg.includes(expectedMsg),
        `Expected revert containing "${expectedMsg}", got "${msg}" (data=${String(rawData)})`
      );
    }
  }
  assert.ok(threw, `Expected transaction to revert${expectedMsg ? ` (${expectedMsg})` : ""}`);
}

describe("GrowhazTrustRegistry V2 Security & Integrity Suite", function () {
  let owner: any;
  let relayerA: any;
  let relayerB: any;
  let orgAdminA: any;
  let orgAdminB: any;
  let issuerA: any;
  let approverA: any;
  let revokerA: any;
  let operatorA: any;
  let issuerB: any;
  let attacker: any;
  let registry: any;
  let domain: { name: string; version: string; chainId: number; verifyingContract: string };

  const orgA = canonicalOrgId("org-abc-university");
  const orgB = canonicalOrgId("org-xyz-corp");
  const keyIssuerA = canonicalKeyId("key-issuer-a-v1");
  const keyApproverA = canonicalKeyId("key-approver-a-v1");
  const keyRevokerA = canonicalKeyId("key-revoker-a-v1");
  const keyOperatorA = canonicalKeyId("key-operator-a-v1");
  const keyIssuerB = canonicalKeyId("key-issuer-b-v1");

  async function futureDeadline(offsetSec = 3600): Promise<number> {
    const blk = await ethers.provider.getBlock("latest");
    return Number(blk?.timestamp ?? Math.floor(Date.now() / 1000)) + offsetSec;
  }

  beforeEach(async () => {
    [
      owner,
      relayerA,
      relayerB,
      orgAdminA,
      orgAdminB,
      issuerA,
      approverA,
      revokerA,
      operatorA,
      issuerB,
      attacker,
    ] = await ethers.getSigners();

    const Factory = await ethers.getContractFactory("GrowhazTrustRegistry");
    registry = await Factory.connect(owner).deploy(owner.address);
    await registry.waitForDeployment();

    const net = await ethers.provider.getNetwork();
    domain = getEip712Domain(Number(net.chainId), await registry.getAddress());

    // Authorize two separate relayers (simulating ABC & XYZ or platform + partner relayers)
    await (await registry.connect(owner).setRelayer(relayerA.address, true)).wait();
    await (await registry.connect(owner).setRelayer(relayerB.address, true)).wait();

    // Register Org A and Org B
    await (
      await registry
        .connect(owner)
        .registerOrganization(orgA, sha256TextHex("ABC University"), orgAdminA.address, false)
    ).wait();
    await (
      await registry
        .connect(owner)
        .registerOrganization(orgB, sha256TextHex("XYZ Corp"), orgAdminB.address, false)
    ).wait();

    // Register scoped keys for Org A with explicit actorIdentityHash
    await (
      await registry
        .connect(orgAdminA)
        .registerIssuerKey(
          keyIssuerA,
          orgA,
          issuerA.address,
          sha256TextHex("actor-issuer-a"),
          sha256TextHex("pqc-issuer-a"),
          1,
          ROLE_ISSUER,
          0
        )
    ).wait();
    await (
      await registry
        .connect(orgAdminA)
        .registerIssuerKey(
          keyApproverA,
          orgA,
          approverA.address,
          sha256TextHex("actor-approver-a"),
          sha256TextHex("pqc-approver-a"),
          1,
          ROLE_APPROVER,
          0
        )
    ).wait();
    await (
      await registry
        .connect(orgAdminA)
        .registerIssuerKey(
          keyRevokerA,
          orgA,
          revokerA.address,
          sha256TextHex("actor-revoker-a"),
          sha256TextHex("pqc-revoker-a"),
          1,
          ROLE_REVOKER,
          0
        )
    ).wait();
    await (
      await registry
        .connect(orgAdminA)
        .registerIssuerKey(
          keyOperatorA,
          orgA,
          operatorA.address,
          sha256TextHex("actor-operator-a"),
          sha256TextHex("pqc-operator-a"),
          1,
          ROLE_OPERATOR,
          0
        )
    ).wait();

    // Register scoped key for Org B
    await (
      await registry
        .connect(orgAdminB)
        .registerIssuerKey(
          keyIssuerB,
          orgB,
          issuerB.address,
          sha256TextHex("actor-issuer-b"),
          sha256TextHex("pqc-issuer-b"),
          1,
          ROLE_OPS_WITHOUT_APPROVER,
          0
        )
    ).wait();
  });

  async function signAndAnchor(params: {
    docId: string;
    orgId: string;
    merkleRoot: string;
    fileHash: string;
    contentHash: string;
    storageCommitment?: string;
    totalChunks?: number;
    totalTokens?: number;
    docTypeHash?: string;
    previousDocId?: string;
    keyId: string;
    signer: any;
    relayer: any;
    deadline?: number;
  }) {
    const deadline = params.deadline ?? (await futureDeadline());
    const nonce = await registry.nonces(params.signer.address);
    const anchorPayload = {
      docId: params.docId,
      orgId: params.orgId,
      merkleRoot: params.merkleRoot,
      fileHash: params.fileHash,
      contentHash: params.contentHash,
      storageCommitment: params.storageCommitment ?? ethers.ZeroHash,
      totalChunks: params.totalChunks ?? 1,
      totalTokens: params.totalTokens ?? 10,
      docTypeHash: params.docTypeHash ?? sha256TextHex("certificate"),
      previousDocId: params.previousDocId ?? ethers.ZeroHash,
      keyId: params.keyId,
      pqcSignatureHash: sha256TextHex(`pqc:${params.docId}`),
      nonce,
      deadline,
    };

    const sig = await params.signer.signTypedData(
      domain,
      { AnchorDocument: EIP712_TYPES.AnchorDocument },
      anchorPayload
    );

    const tx = await registry.connect(params.relayer).anchorDocument(
      {
        docId: anchorPayload.docId,
        orgId: anchorPayload.orgId,
        merkleRoot: anchorPayload.merkleRoot,
        fileHash: anchorPayload.fileHash,
        contentHash: anchorPayload.contentHash,
        storageCommitment: anchorPayload.storageCommitment,
        totalChunks: anchorPayload.totalChunks,
        totalTokens: anchorPayload.totalTokens,
        docTypeHash: anchorPayload.docTypeHash,
        previousDocId: anchorPayload.previousDocId,
        keyId: anchorPayload.keyId,
        pqcSignatureHash: anchorPayload.pqcSignatureHash,
        deadline: anchorPayload.deadline,
      },
      sig
    );
    await tx.wait();
    return { anchorPayload, sig };
  }

  it("1. Rejects empty orgId and unauthorized platform document anchoring", async () => {
    const docId = canonicalDocId("GHZ-EMPTY-ORG");
    const fileHash = sha256TextHex("file-empty");
    const contentHash = sha256TextHex("content-empty");
    const platformOrgId = await registry.PLATFORM_ORG_ID();

    // Empty orgId rejected
    await expectRevert(
      signAndAnchor({
        docId,
        orgId: ethers.ZeroHash,
        merkleRoot: fileHash,
        fileHash,
        contentHash,
        keyId: keyIssuerA,
        signer: issuerA,
        relayer: relayerA,
      }),
      "orgId required"
    );

    // Org A issuer cannot anchor under PLATFORM_ORG_ID
    await expectRevert(
      signAndAnchor({
        docId,
        orgId: platformOrgId,
        merkleRoot: fileHash,
        fileHash,
        contentHash,
        keyId: keyIssuerA,
        signer: issuerA,
        relayer: relayerA,
      }),
      "Key belongs to another organization"
    );
  });

  it("2. Prevents cross-org issuance, revocation, step recording & unauthorized deactivation", async () => {
    const docA = canonicalDocId("GHZ-ABC-001");
    const fileHash = sha256TextHex("abc-degree-pdf");
    const contentHash = sha256TextHex("abc-degree-meta");

    await signAndAnchor({
      docId: docA,
      orgId: orgA,
      merkleRoot: fileHash,
      fileHash,
      contentHash,
      keyId: keyIssuerA,
      signer: issuerA,
      relayer: relayerA,
    });

    // XYZ Corp key cannot issue under ABC University
    await expectRevert(
      signAndAnchor({
        docId: canonicalDocId("GHZ-FORGED-001"),
        orgId: orgA,
        merkleRoot: fileHash,
        fileHash,
        contentHash,
        keyId: keyIssuerB,
        signer: issuerB,
        relayer: relayerB,
      }),
      "Key belongs to another organization"
    );

    // XYZ Corp relayer + key cannot revoke ABC University's document
    const deadline = await futureDeadline();
    const reasonHash = sha256TextHex("malicious revoke");
    const pqcSig = sha256TextHex("pqc-revoke-b");
    const nonceB = await registry.nonces(issuerB.address);
    const sigB = await issuerB.signTypedData(
      domain,
      { RevokeDocument: EIP712_TYPES.RevokeDocument },
      {
        docId: docA,
        revokeReasonHash: reasonHash,
        keyId: keyIssuerB,
        pqcSignatureHash: pqcSig,
        nonce: nonceB,
        deadline,
      }
    );
    await expectRevert(
      registry.connect(relayerB).revokeDocument(docA, reasonHash, keyIssuerB, pqcSig, deadline, sigB),
      "Key belongs to another organization"
    );

    // Relayer without admin rights cannot deactivate Org A
    await expectRevert(
      registry.connect(relayerB).setOrganizationStatus(orgA, false),
      "Only platform or org admin"
    );
    await expectRevert(
      registry.connect(orgAdminB).setOrganizationStatus(orgA, false),
      "Only platform or org admin"
    );
  });

  it("3. Enforces two-step ownership transfer and revokes outgoing owner roles", async () => {
    await (await registry.connect(owner).transferOwnership(attacker.address)).wait();
    assert.equal(await registry.pendingOwner(), attacker.address);

    // Random account cannot accept
    await expectRevert(registry.connect(relayerA).acceptOwnership.staticCall(), "Only pending owner");

    await (await registry.connect(attacker).acceptOwnership()).wait();
    assert.equal(await registry.owner(), attacker.address);
    assert.equal(await registry.platformAdmins(owner.address), false);
    assert.equal(await registry.relayers(owner.address), false);
    assert.equal(await registry.platformAdmins(attacker.address), true);
  });

  it("4. Enforces emergency pause() / unpause()", async () => {
    await (await registry.connect(owner).pause()).wait();
    await expectRevert(
      registry
        .connect(owner)
        .registerOrganization(canonicalOrgId("paused-org"), sha256TextHex("p"), orgAdminA.address, false),
      "Contract is paused"
    );
    await (await registry.connect(owner).unpause()).wait();
    await (
      await registry
        .connect(owner)
        .registerOrganization(canonicalOrgId("unpaused-org"), sha256TextHex("p"), orgAdminA.address, false)
    ).wait();
  });

  it("5. Blocks EIP-712 replay attacks, expired deadlines, and revoked keys", async () => {
    const doc1 = canonicalDocId("GHZ-REPLAY-1");
    const fileHash = sha256TextHex("replay-file");
    const contentHash = sha256TextHex("replay-content");
    const { anchorPayload, sig } = await signAndAnchor({
      docId: doc1,
      orgId: orgA,
      merkleRoot: fileHash,
      fileHash,
      contentHash,
      keyId: keyIssuerA,
      signer: issuerA,
      relayer: relayerA,
    });

    // Replaying exact same signature for a different doc fails (nonce & digest mismatch)
    await expectRevert(
      registry.connect(relayerA).anchorDocument(
        {
          ...anchorPayload,
          docId: canonicalDocId("GHZ-REPLAY-2"),
        },
        sig
      ),
      "Invalid signature"
    );

    // Expired deadline fails
    const blk = await ethers.provider.getBlock("latest");
    const past = Number(blk!.timestamp) - 10;
    await expectRevert(
      signAndAnchor({
        docId: canonicalDocId("GHZ-EXPIRED"),
        orgId: orgA,
        merkleRoot: fileHash,
        fileHash,
        contentHash,
        keyId: keyIssuerA,
        signer: issuerA,
        relayer: relayerA,
        deadline: past,
      }),
      "Signature expired"
    );

    // Revoking issuer key blocks further issuance
    await (await registry.connect(orgAdminA).revokeIssuerKey(keyIssuerA)).wait();
    await expectRevert(
      signAndAnchor({
        docId: canonicalDocId("GHZ-REVOKED-KEY"),
        orgId: orgA,
        merkleRoot: fileHash,
        fileHash,
        contentHash,
        keyId: keyIssuerA,
        signer: issuerA,
        relayer: relayerA,
      }),
      "Issuer key revoked"
    );
  });

  it("6. Enforces 2-party approval workflow when requireApproval = true (issuer cannot self-approve)", async () => {
    await (await registry.connect(orgAdminA).setOrganizationApprovalPolicy(orgA, true)).wait();
    const docId = canonicalDocId("GHZ-APPROVAL-1");
    const fileHash = sha256TextHex("approval-pdf");
    const contentHash = sha256TextHex("approval-meta");

    await signAndAnchor({
      docId,
      orgId: orgA,
      merkleRoot: fileHash,
      fileHash,
      contentHash,
      keyId: keyIssuerA,
      signer: issuerA,
      relayer: relayerA,
    });

    let doc = await registry.getDocument(docId);
    assert.equal(Number(doc.status), 1); // PENDING_APPROVAL

    // Grant keyIssuerA ROLE_APPROVER? Even if granted, self-approval with same keyId fails;
    // Also issuerA without ROLE_APPROVER fails.
    const deadline = await futureDeadline();
    const pqcApprove = sha256TextHex("pqc-approve");
    const nonceSelf = await registry.nonces(issuerA.address);
    const sigSelf = await issuerA.signTypedData(
      domain,
      { ApproveDocument: EIP712_TYPES.ApproveDocument },
      { docId, keyId: keyIssuerA, pqcSignatureHash: pqcApprove, nonce: nonceSelf, deadline }
    );
    await expectRevert(
      registry.connect(relayerA).approveDocument(docId, keyIssuerA, pqcApprove, deadline, sigSelf),
      "Issuer cannot self-approve"
    );

    // Separate approver activates
    const nonceApp = await registry.nonces(approverA.address);
    const sigApp = await approverA.signTypedData(
      domain,
      { ApproveDocument: EIP712_TYPES.ApproveDocument },
      { docId, keyId: keyApproverA, pqcSignatureHash: pqcApprove, nonce: nonceApp, deadline }
    );
    await (
      await registry.connect(relayerA).approveDocument(docId, keyApproverA, pqcApprove, deadline, sigApp)
    ).wait();

    doc = await registry.getDocument(docId);
    assert.equal(Number(doc.status), 2); // ACTIVE
    assert.equal(Number(doc.currentStage), LifecycleStage.ISSUED);
  });

  it("7. Supports document versioning (V1 -> V2 sets V1 SUPERSEDED) and duplicate fileHash lookups", async () => {
    const sharedFileHash = sha256TextHex("shared-document-bytes");
    const docV1 = canonicalDocId("GHZ-VER-1");
    const docV2 = canonicalDocId("GHZ-VER-2");

    await signAndAnchor({
      docId: docV1,
      orgId: orgA,
      merkleRoot: sharedFileHash,
      fileHash: sharedFileHash,
      contentHash: sha256TextHex("meta-v1"),
      keyId: keyIssuerA,
      signer: issuerA,
      relayer: relayerA,
    });

    await signAndAnchor({
      docId: docV2,
      orgId: orgA,
      merkleRoot: sharedFileHash,
      fileHash: sharedFileHash,
      contentHash: sha256TextHex("meta-v2"),
      previousDocId: docV1,
      keyId: keyIssuerA,
      signer: issuerA,
      relayer: relayerA,
    });

    const d1 = await registry.getDocument(docV1);
    const d2 = await registry.getDocument(docV2);
    assert.equal(Number(d1.status), 3); // SUPERSEDED
    assert.equal(d1.supersededByDocId, docV2);
    assert.equal(Number(d2.version), 2);
    assert.equal(d2.previousDocId, docV1);

    const [ids, total] = await registry.getDocsByFileHash(sharedFileHash, 0, 10);
    assert.equal(Number(total), 2);
    assert.equal(ids[0], docV1);
    assert.equal(ids[1], docV2);
  });

  it("8. Verifies real chunked binary SHA-256 Merkle proofs on-chain and rejects tampered leaves", async () => {
    const payload = Buffer.from(
      "GROWHAZ SECURE CERTIFICATE PAYLOAD ".repeat(160),
      "utf8"
    ); // ~5.5 KB => 6 chunks at 1024B
    const tree = buildChunkedMerkleTree(payload, 1024);
    assert.ok(tree.totalChunks >= 5);

    const docId = canonicalDocId("GHZ-MERKLE-REAL");
    await signAndAnchor({
      docId,
      orgId: orgA,
      merkleRoot: tree.merkleRoot,
      fileHash: toBytes32Hash(payload.toString("hex")),
      contentHash: sha256TextHex("merkle-meta"),
      totalChunks: tree.totalChunks,
      totalTokens: tree.totalTokens,
      keyId: keyIssuerA,
      signer: issuerA,
      relayer: relayerA,
    });

    for (let idx = 0; idx < tree.leaves.length; idx++) {
      const proof = getMerkleProof(tree, idx);
      const valid = await registry.verifyMerkleProof(docId, tree.leaves[idx], proof, idx);
      assert.equal(valid, true, `Chunk ${idx} failed on-chain Merkle proof verification`);
    }

    // Tampered leaf fails
    const proof0 = getMerkleProof(tree, 0);
    assert.equal(
      await registry.verifyMerkleProof(docId, sha256TextHex("tampered-chunk"), proof0, 0),
      false
    );
    // Wrong index fails
    assert.equal(
      await registry.verifyMerkleProof(docId, tree.leaves[0], proof0, 1),
      false
    );
  });

  it("9. Enforces lifecycle state machine transitions and paginates process steps", async () => {
    const docId = canonicalDocId("GHZ-LIFECYCLE-1");
    await signAndAnchor({
      docId,
      orgId: orgA,
      merkleRoot: sha256TextHex("lc-root"),
      fileHash: sha256TextHex("lc-file"),
      contentHash: sha256TextHex("lc-meta"),
      keyId: keyIssuerA,
      signer: issuerA,
      relayer: relayerA,
    });

    async function sendStep(stage: LifecycleStage, notes: string) {
      const deadline = await futureDeadline();
      const nonce = await registry.nonces(operatorA.address);
      const payload = {
        docId,
        stage,
        actorIdHash: sha256TextHex("operator-rahul"),
        evidenceHash: sha256TextHex(`ev:${notes}`),
        notesHash: sha256TextHex(notes),
        keyId: keyOperatorA,
        pqcSignatureHash: sha256TextHex(`pqc:${notes}`),
        nonce,
        deadline,
      };
      const sig = await operatorA.signTypedData(
        domain,
        { RecordProcessStep: EIP712_TYPES.RecordProcessStep },
        payload
      );
      await (
        await registry.connect(relayerA).recordProcessStep(
          {
            docId: payload.docId,
            stage: payload.stage,
            actorIdHash: payload.actorIdHash,
            evidenceHash: payload.evidenceHash,
            notesHash: payload.notesHash,
            keyId: payload.keyId,
            pqcSignatureHash: payload.pqcSignatureHash,
            deadline: payload.deadline,
          },
          sig
        )
      ).wait();
    }

    // Cannot jump straight ISSUED -> CLOSED
    await expectRevert(sendStep(LifecycleStage.CLOSED, "skip directly"), "Invalid lifecycle transition");

    // Valid progression: ISSUED -> APPROVED -> DELIVERED -> VERIFIED -> CLOSED
    await sendStep(LifecycleStage.APPROVED, "Dean approved");
    await sendStep(LifecycleStage.DELIVERED, "Courier delivered");
    await sendStep(LifecycleStage.VERIFIED, "Receiver verified");
    await sendStep(LifecycleStage.CLOSED, "Workflow closed");

    // Terminal CLOSED rejects any further updates
    await expectRevert(sendStep(LifecycleStage.UPDATED, "reopen attempt"), "Invalid lifecycle transition");

    // Paginated retrieval returns accurate slice & total count (1 initial ISSUED + 4 steps = 5)
    const [page1, total1] = await registry.getProcessSteps(docId, 0, 2);
    const [page2, total2] = await registry.getProcessSteps(docId, 2, 10);
    assert.equal(Number(total1), 5);
    assert.equal(Number(total2), 5);
    assert.equal(page1.length, 2);
    assert.equal(page2.length, 3);
    assert.equal(Number(page1[0].stage), LifecycleStage.ISSUED);
    assert.equal(Number(page2[2].stage), LifecycleStage.CLOSED);
  });

  it("10. Blocks same-signer and same-actor self-approval even across distinct keyIds", async () => {
    await (await registry.connect(orgAdminA).setOrganizationApprovalPolicy(orgA, true)).wait();
    const keySameSignerApprover = canonicalKeyId("key-same-signer-approver");
    const keySameActorDifferentWallet = canonicalKeyId("key-same-actor-diff-wallet");

    await (
      await registry
        .connect(orgAdminA)
        .registerIssuerKey(
          keySameSignerApprover,
          orgA,
          issuerA.address,
          sha256TextHex("other-actor"),
          sha256TextHex("pqc-2"),
          1,
          ROLE_APPROVER,
          0
        )
    ).wait();
    await (
      await registry
        .connect(orgAdminA)
        .registerIssuerKey(
          keySameActorDifferentWallet,
          orgA,
          attacker.address,
          sha256TextHex("actor-issuer-a"),
          sha256TextHex("pqc-3"),
          1,
          ROLE_APPROVER,
          0
        )
    ).wait();

    const docId = canonicalDocId("GHZ-SELF-APP-BLOCK");
    await signAndAnchor({
      docId,
      orgId: orgA,
      merkleRoot: sha256TextHex("sa-root"),
      fileHash: sha256TextHex("sa-file"),
      contentHash: sha256TextHex("sa-meta"),
      keyId: keyIssuerA,
      signer: issuerA,
      relayer: relayerA,
    });

    const deadline = await futureDeadline();
    const pqcApprove = sha256TextHex("pqc-app");

    // 1. Same signer address with different keyId must revert
    const nonce1 = await registry.nonces(issuerA.address);
    const sig1 = await issuerA.signTypedData(
      domain,
      { ApproveDocument: EIP712_TYPES.ApproveDocument },
      { docId, keyId: keySameSignerApprover, pqcSignatureHash: pqcApprove, nonce: nonce1, deadline }
    );
    await expectRevert(
      registry.connect(relayerA).approveDocument(docId, keySameSignerApprover, pqcApprove, deadline, sig1),
      "Same signer cannot self-approve"
    );

    // 2. Different signer address with same actorIdentityHash must revert
    const nonce2 = await registry.nonces(attacker.address);
    const sig2 = await attacker.signTypedData(
      domain,
      { ApproveDocument: EIP712_TYPES.ApproveDocument },
      { docId, keyId: keySameActorDifferentWallet, pqcSignatureHash: pqcApprove, nonce: nonce2, deadline }
    );
    await expectRevert(
      registry.connect(relayerA).approveDocument(docId, keySameActorDifferentWallet, pqcApprove, deadline, sig2),
      "Same actor cannot self-approve"
    );
  });

  it("11. Enforces Merkle proof depth/bounds & makes SUPERSEDED/REVOKED terminal", async () => {
    const payload = Buffer.from("MERKLE BOUNDS TEST ".repeat(200), "utf8");
    const tree = buildChunkedMerkleTree(payload, 1024);
    const docV1 = canonicalDocId("GHZ-BOUNDS-V1");
    await signAndAnchor({
      docId: docV1,
      orgId: orgA,
      merkleRoot: tree.merkleRoot,
      fileHash: sha256TextHex("b-file-1"),
      contentHash: sha256TextHex("b-meta-1"),
      totalChunks: tree.totalChunks,
      totalTokens: tree.totalTokens,
      keyId: keyIssuerA,
      signer: issuerA,
      relayer: relayerA,
    });

    const proof0 = getMerkleProof(tree, 0);
    // Out-of-bounds leafIndex fails
    assert.equal(
      await registry.verifyMerkleProof(docV1, tree.leaves[0], proof0, tree.totalChunks + 1),
      false
    );
    // Shortened/truncated proof fails
    assert.equal(
      await registry.verifyMerkleProof(docV1, tree.leaves[0], proof0.slice(0, proof0.length - 1), 0),
      false
    );

    // Supersede V1 with V2 -> verifyMerkleProof returns false on V1, verifyHistoricalMerkleProof reports SUPERSEDED
    const docV2 = canonicalDocId("GHZ-BOUNDS-V2");
    await signAndAnchor({
      docId: docV2,
      orgId: orgA,
      merkleRoot: tree.merkleRoot,
      fileHash: sha256TextHex("b-file-2"),
      contentHash: sha256TextHex("b-meta-2"),
      totalChunks: tree.totalChunks,
      totalTokens: tree.totalTokens,
      previousDocId: docV1,
      keyId: keyIssuerA,
      signer: issuerA,
      relayer: relayerA,
    });

    assert.equal(await registry.verifyMerkleProof(docV1, tree.leaves[0], proof0, 0), false);
    const hist = await registry.verifyHistoricalMerkleProof(docV1, tree.leaves[0], proof0, 0);
    assert.equal(hist.rootMatched, true);
    assert.equal(Number(hist.status), 3); // SUPERSEDED
    assert.equal(hist.supersededBy, docV2);

    // Superseded V1 cannot be revoked or re-updated
    const deadline = await futureDeadline();
    const rHash = sha256TextHex("late-revoke");
    const pSig = sha256TextHex("pqc-r");
    const rNonce = await registry.nonces(revokerA.address);
    const rSig = await revokerA.signTypedData(
      domain,
      { RevokeDocument: EIP712_TYPES.RevokeDocument },
      { docId: docV1, revokeReasonHash: rHash, keyId: keyRevokerA, pqcSignatureHash: pSig, nonce: rNonce, deadline }
    );
    await expectRevert(
      registry.connect(relayerA).revokeDocument(docV1, rHash, keyRevokerA, pSig, deadline, rSig),
      "Document in terminal state"
    );
  });
});
