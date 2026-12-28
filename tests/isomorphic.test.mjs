import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import {
  generatePublisherKeyPair,
  signPluginV2,
  signApplinsIndexV1,
} from "../dist/index.js";

import {
  PLUGIN_SIGNATURE_V2_SCHEMA,
  APPLINS_INDEX_SCHEMA,
  APPLINS_HYBRID_ALG,
  buildPluginSignatureV2Canonical,
  buildApplinsIndexCanonical,
  computePublisherFingerprint,
  isValidSha256Hex,
  isValidKid,
  isValidPublisherDid,
  isValidHttpsDownloadUrl,
  verifyPluginSignatureV2,
  verifyApplinsIndexV1,
} from "../dist/isomorphic.js";

test("dist/isomorphic.js contains zero forbidden Node.js built-in imports", () => {
  const isoPath = fileURLToPath(new URL("../dist/isomorphic.js", import.meta.url));
  const source = readFileSync(isoPath, "utf8");
  const forbidden = ["node:fs", "node:path", "node:crypto", "node:os"];
  for (const mod of forbidden) {
    assert.equal(
      source.includes(mod),
      false,
      `dist/isomorphic.js must not reference ${mod}`
    );
  }
});

test("isomorphic re-exports canonical constants and validators", () => {
  assert.equal(PLUGIN_SIGNATURE_V2_SCHEMA, "portaless-plugin-signature/v2");
  assert.equal(APPLINS_INDEX_SCHEMA, "portaless-applins-index/v1");
  assert.equal(APPLINS_HYBRID_ALG, "ed25519+ml-dsa-65");
  assert.equal(typeof buildPluginSignatureV2Canonical, "function");
  assert.equal(typeof buildApplinsIndexCanonical, "function");
  assert.equal(typeof computePublisherFingerprint, "function");
  assert.equal(isValidSha256Hex("a".repeat(64)), true);
  assert.equal(isValidSha256Hex("not-a-hash"), false);
  assert.equal(isValidKid("did:key:z123#hybrid-1"), true);
  assert.equal(isValidKid("  leading"), false);
  assert.equal(isValidPublisherDid("did:key:z123"), true);
  assert.equal(isValidHttpsDownloadUrl("https://example.org/plugin.tgz"), true);
  assert.equal(isValidHttpsDownloadUrl("http://localhost/plugin.tgz"), false);
});

test("round-trip: plugin and index signed by Node CLI/signing pass isomorphic verifiers", async () => {
  const keys = await generatePublisherKeyPair();
  const pluginSig = await signPluginV2(
    {
      plugin: {
        id: "iso-plugin",
        version: "1.0.0",
        coreMinVersion: "1.3.0",
        capabilities: ["content:read"],
      },
      files: [{ path: "dist/index.js", sha256: "b".repeat(64) }],
    },
    keys
  );

  const vPlugin = await verifyPluginSignatureV2(pluginSig, {
    expectedPublisherDid: keys.did,
    expectedFingerprint: keys.fingerprint,
  });
  assert.equal(vPlugin.ok, true, `expected ok:true, got ${vPlugin.reason}`);
  assert.equal(vPlugin.pluginId, "iso-plugin");
  assert.equal(vPlugin.fingerprint, keys.fingerprint);

  const index = await signApplinsIndexV1(
    {
      repoId: "iso-repo",
      name: "Isomorphic Test Repo",
      applins: [
        {
          id: "iso-plugin",
          name: "Iso Plugin",
          version: "1.0.0",
          capabilities: ["content:read"],
          downloadUrl: "https://releases.example.org/iso-plugin-1.0.0.tgz",
          signature: pluginSig,
        },
      ],
    },
    keys
  );

  const vIndex = await verifyApplinsIndexV1(index, {
    expectedFingerprint: keys.fingerprint,
  });
  assert.equal(vIndex.ok, true, `expected index ok:true, got ${vIndex.reason}`);
  assert.equal(vIndex.validEntries, 1);
  assert.equal(vIndex.invalidEntries, 0);
});

test("fail-closed: key_did_mismatch, pqc downgrade, truncated signature, and tampered kid", async () => {
  const keysA = await generatePublisherKeyPair();
  const keysB = await generatePublisherKeyPair();

  const pluginSig = await signPluginV2(
    {
      plugin: {
        id: "sec-plugin",
        version: "1.0.0",
        coreMinVersion: "1.3.0",
        capabilities: ["content:read"],
      },
      files: [{ path: "index.js", sha256: "c".repeat(64) }],
    },
    keysA
  );

  // 1. key_did_mismatch: publisherDid from keysB with ed25519PublicKey from keysA
  const mismatch = await verifyPluginSignatureV2({
    ...pluginSig,
    publisherDid: keysB.did,
  });
  assert.equal(mismatch.ok, false);
  assert.equal(mismatch.reason, "key_did_mismatch");

  // 2. Downgrade to ed25519
  const downgraded = await verifyPluginSignatureV2({
    ...pluginSig,
    alg: "ed25519",
  });
  assert.equal(downgraded.ok, false);
  assert.equal(downgraded.reason, "pqc_downgrade_rejected");

  // 3. Truncated Ed25519 signature
  const truncatedEd = await verifyPluginSignatureV2({
    ...pluginSig,
    signatures: {
      ...pluginSig.signatures,
      ed25519: pluginSig.signatures.ed25519.slice(0, 16),
    },
  });
  assert.equal(truncatedEd.ok, false);
  assert.equal(truncatedEd.reason, "hybrid_ed25519_invalid");

  // 4. Truncated ML-DSA-65 signature
  const truncatedMl = await verifyPluginSignatureV2({
    ...pluginSig,
    signatures: {
      ...pluginSig.signatures,
      mlDsa65: pluginSig.signatures.mlDsa65.slice(0, 32),
    },
  });
  assert.equal(truncatedMl.ok, false);
  assert.equal(truncatedMl.reason, "hybrid_ml_dsa65_invalid");

  // 5. Altered kid
  const alteredKid = await verifyPluginSignatureV2({
    ...pluginSig,
    kid: `${keysA.did}#tampered`,
  });
  assert.equal(alteredKid.ok, false);
  assert.equal(alteredKid.reason, "hybrid_ed25519_invalid");

  // 6. Same fail-closed checks on ApplinsIndexV1
  const index = await signApplinsIndexV1(
    {
      repoId: "sec-repo",
      name: "Security Test Repo",
      applins: [
        {
          id: "sec-plugin",
          name: "Sec Plugin",
          version: "1.0.0",
          capabilities: ["content:read"],
          downloadUrl: "https://releases.example.org/sec-plugin-1.0.0.tgz",
          signature: pluginSig,
        },
      ],
    },
    keysA
  );

  const idxMismatch = await verifyApplinsIndexV1({
    ...index,
    publisherDid: keysB.did,
  });
  assert.equal(idxMismatch.ok, false);
  assert.equal(idxMismatch.reason, "key_did_mismatch");

  const idxDowngrade = await verifyApplinsIndexV1({
    ...index,
    alg: "ed25519",
  });
  assert.equal(idxDowngrade.ok, false);
  assert.equal(idxDowngrade.reason, "pqc_downgrade_rejected");

  const idxTamperedKid = await verifyApplinsIndexV1({
    ...index,
    kid: `${keysA.did}#tampered`,
  });
  assert.equal(idxTamperedKid.ok, false);
  assert.equal(idxTamperedKid.reason, "index_ed25519_invalid");
});

test("supports custom verifyEd25519 and verifyMlDsa65 hooks", async () => {
  const keys = await generatePublisherKeyPair();
  const pluginSig = await signPluginV2(
    {
      plugin: {
        id: "hook-plugin",
        version: "1.0.0",
        coreMinVersion: "1.3.0",
        capabilities: ["content:read"],
      },
      files: [{ path: "index.js", sha256: "d".repeat(64) }],
    },
    keys
  );

  let edCalled = 0;
  let mlCalled = 0;
  const okRes = await verifyPluginSignatureV2(pluginSig, {
    verifyEd25519: async () => {
      edCalled += 1;
      return true;
    },
    verifyMlDsa65: async () => {
      mlCalled += 1;
      return true;
    },
  });
  assert.equal(okRes.ok, true);
  assert.equal(edCalled, 1);
  assert.equal(mlCalled, 1);

  const rejectMl = await verifyPluginSignatureV2(pluginSig, {
    verifyMlDsa65: () => false,
  });
  assert.equal(rejectMl.ok, false);
  assert.equal(rejectMl.reason, "hybrid_ml_dsa65_invalid");
});
