/**
 * Isomorphic (Web Crypto + pure JS) canonicalization, validation, and fail-closed
 * hybrid Ed25519 + ML-DSA-65 verification for `portaless-plugin-signature/v2`
 * and `portaless-applins-index/v1`.
 *
 * Zero Node.js built-ins (`node:fs`, `node:path`, `node:crypto`, `node:os`).
 * Safe for Cloudflare Workers, browsers, Deno, Bun, and Node.js.
 *
 * Licensed under MIT.
 */

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import {
  APPLINS_HYBRID_ALG,
  APPLINS_INDEX_SCHEMA,
  PLUGIN_SIGNATURE_V2_SCHEMA,
  buildApplinsIndexCanonical,
  buildPluginSignatureV2Canonical,
  computePublisherFingerprint,
  decodeBase64Url,
  didKeyToRawEd25519,
  isValidHttpsDownloadUrl,
  isValidKid,
  isValidPluginId,
  isValidPublisherDid,
  isValidSha256Hex,
  type ApplinsEntry,
  type PluginSignatureV2FileEntry,
} from "./canonical.js";

export * from "./canonical.js";

const ED25519_PUBLIC_KEY_BYTES = 32;
const ED25519_SIGNATURE_BYTES = 64;
const ML_DSA65_PUBLIC_KEY_BYTES = 1952;
const ML_DSA65_SIGNATURE_BYTES = 3309;

export interface VerifyKeyContext {
  publisherDid: string;
  kid: string;
  ed25519PublicKey?: string;
  mlDsa65PublicKey?: string;
}

export type VerifyEd25519Fn = (
  message: Uint8Array,
  signature: Uint8Array,
  publicKey: Uint8Array,
  context: VerifyKeyContext
) => boolean | Promise<boolean>;

export type VerifyMlDsa65Fn = (
  message: Uint8Array,
  signature: Uint8Array,
  publicKey: Uint8Array,
  context: VerifyKeyContext
) => boolean | Promise<boolean>;

export interface VerifyPluginV2IsomorphicOptions {
  expectedPublisherDid?: string | null;
  expectedMlDsa65PublicKey?: string | null;
  expectedFingerprint?: string | null;
  verifyEd25519?: VerifyEd25519Fn;
  verifyMlDsa65?: VerifyMlDsa65Fn;
}

export interface VerifyPluginV2Result {
  ok: boolean;
  reason: string;
  schema: string | null;
  alg: string | null;
  kid: string | null;
  publisherDid: string | null;
  pluginId: string | null;
  version: string | null;
  fingerprint: string | null;
}

export interface VerifyApplinsIndexV1IsomorphicOptions {
  expectedPublisherDid?: string | null;
  expectedFingerprint?: string | null;
  verifyEd25519?: VerifyEd25519Fn;
  verifyMlDsa65?: VerifyMlDsa65Fn;
}

export interface VerifyApplinsEntryResult {
  id: string;
  version: string;
  downloadUrl: string | null;
  ok: boolean;
  reason: string;
}

export interface VerifyApplinsIndexV1Result {
  ok: boolean;
  reason: string;
  schema: string | null;
  repoId: string | null;
  name: string | null;
  publisherDid: string | null;
  fingerprint: string | null;
  updatedAt: string | null;
  validEntries: number;
  invalidEntries: number;
  entries: VerifyApplinsEntryResult[];
}

// ---------------------------------------------------------------------------
// Internal pure-JS & Web Crypto helpers
// ---------------------------------------------------------------------------

function constantTimeBytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

function isNonEmptyTrimmedString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

async function defaultVerifyEd25519(
  message: Uint8Array,
  signature: Uint8Array,
  publicKey: Uint8Array
): Promise<boolean> {
  if (!globalThis.crypto?.subtle) {
    return false;
  }
  try {
    const cryptoKey = await globalThis.crypto.subtle.importKey(
      "raw",
      toArrayBuffer(publicKey),
      { name: "Ed25519" },
      false,
      ["verify"]
    );
    return await globalThis.crypto.subtle.verify(
      { name: "Ed25519" },
      cryptoKey,
      toArrayBuffer(signature),
      toArrayBuffer(message)
    );
  } catch {
    return false;
  }
}

function defaultVerifyMlDsa65(
  message: Uint8Array,
  signature: Uint8Array,
  publicKey: Uint8Array
): boolean {
  try {
    return ml_dsa65.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------------
// Isomorphic fail-closed verifiers
// ---------------------------------------------------------------------------

/**
 * Verifies a `portaless-plugin-signature/v2` hybrid envelope fail-closed
 * using Web Crypto (`Ed25519`) and `@noble/post-quantum` (`ML-DSA-65`), or
 * caller-injected verification hooks.
 */
export async function verifyPluginSignatureV2(
  rawEnvelope: unknown,
  options: VerifyPluginV2IsomorphicOptions = {}
): Promise<VerifyPluginV2Result> {
  const fail = (
    reason: string,
    partial: Partial<VerifyPluginV2Result> = {}
  ): VerifyPluginV2Result => ({
    ok: false,
    reason,
    schema: partial.schema ?? null,
    alg: partial.alg ?? null,
    kid: partial.kid ?? null,
    publisherDid: partial.publisherDid ?? null,
    pluginId: partial.pluginId ?? null,
    version: partial.version ?? null,
    fingerprint: partial.fingerprint ?? null,
  });

  if (!rawEnvelope || typeof rawEnvelope !== "object" || Array.isArray(rawEnvelope)) {
    return fail("invalid_envelope");
  }

  const env = rawEnvelope as Record<string, unknown>;
  const schema = typeof env.schema === "string" ? env.schema : null;
  if (schema !== PLUGIN_SIGNATURE_V2_SCHEMA) {
    return fail("unsupported_schema", { schema });
  }

  const alg = typeof env.alg === "string" ? env.alg : null;
  const kid = typeof env.kid === "string" ? env.kid : null;
  const publisherDid = typeof env.publisherDid === "string" ? env.publisherDid : null;
  const pluginObj =
    env.plugin && typeof env.plugin === "object" && !Array.isArray(env.plugin)
      ? (env.plugin as Record<string, unknown>)
      : null;
  const pluginId = pluginObj && isNonEmptyTrimmedString(pluginObj.id) ? pluginObj.id.trim() : null;
  const version = pluginObj && isNonEmptyTrimmedString(pluginObj.version) ? pluginObj.version.trim() : null;

  const ctx = { schema, alg, kid, publisherDid, pluginId, version };

  if (alg === "ed25519") {
    return fail("pqc_downgrade_rejected", ctx);
  }
  if (alg !== APPLINS_HYBRID_ALG) {
    return fail("unsupported_alg", ctx);
  }

  if (!isValidKid(env.kid)) {
    return fail("invalid_kid", ctx);
  }
  if (!isValidPublisherDid(env.publisherDid)) {
    return fail("invalid_publisher_did", ctx);
  }
  if (!isNonEmptyTrimmedString(env.signedAt)) {
    return fail("invalid_v2_envelope", ctx);
  }

  const coreMinVersion =
    pluginObj && isNonEmptyTrimmedString(pluginObj.coreMinVersion)
      ? pluginObj.coreMinVersion.trim()
      : null;
  const capabilities =
    pluginObj &&
    Array.isArray(pluginObj.capabilities) &&
    pluginObj.capabilities.every((c) => typeof c === "string")
      ? (pluginObj.capabilities as string[])
      : null;

  if (!pluginId || !version || !coreMinVersion || !capabilities) {
    return fail("invalid_v2_plugin_meta", ctx);
  }
  if (!isValidPluginId(pluginId)) {
    return fail("invalid_v2_plugin_id", ctx);
  }

  if (
    !Array.isArray(env.files) ||
    env.files.length === 0 ||
    !env.files.every(
      (f) =>
        f &&
        typeof f === "object" &&
        !Array.isArray(f) &&
        isNonEmptyTrimmedString((f as Record<string, unknown>).path) &&
        isValidSha256Hex((f as Record<string, unknown>).sha256)
    )
  ) {
    return fail("invalid_v2_files", ctx);
  }

  if (typeof env.ed25519PublicKey !== "string" || typeof env.mlDsa65PublicKey !== "string") {
    return fail("hybrid_signature_incomplete", ctx);
  }

  const edPubBytes = decodeBase64Url(env.ed25519PublicKey);
  if (!edPubBytes || edPubBytes.length !== ED25519_PUBLIC_KEY_BYTES) {
    return fail("invalid_ed25519_public_key", ctx);
  }

  if (env.publisherDid.startsWith("did:key:z")) {
    const didPub = didKeyToRawEd25519(env.publisherDid);
    if (!didPub || !constantTimeBytesEqual(didPub, edPubBytes)) {
      return fail("key_did_mismatch", ctx);
    }
  }

  const mlPubBytes = decodeBase64Url(env.mlDsa65PublicKey);
  if (!mlPubBytes || mlPubBytes.length !== ML_DSA65_PUBLIC_KEY_BYTES) {
    return fail("invalid_ml_dsa65_public_key", ctx);
  }

  const sigs =
    env.signatures && typeof env.signatures === "object" && !Array.isArray(env.signatures)
      ? (env.signatures as Record<string, unknown>)
      : null;
  if (!sigs || typeof sigs.ed25519 !== "string" || typeof sigs.mlDsa65 !== "string") {
    return fail("hybrid_signature_incomplete", ctx);
  }

  const edSigBytes = decodeBase64Url(sigs.ed25519);
  const mlSigBytes = decodeBase64Url(sigs.mlDsa65);
  if (!edSigBytes || edSigBytes.length !== ED25519_SIGNATURE_BYTES) {
    return fail("hybrid_ed25519_invalid", ctx);
  }
  if (!mlSigBytes || mlSigBytes.length !== ML_DSA65_SIGNATURE_BYTES) {
    return fail("hybrid_ml_dsa65_invalid", ctx);
  }

  const fingerprint = await computePublisherFingerprint({
    publisherDid: env.publisherDid,
    ed25519PublicKey: env.ed25519PublicKey,
    mlDsa65PublicKey: env.mlDsa65PublicKey,
  });

  if (options.expectedPublisherDid && env.publisherDid !== options.expectedPublisherDid) {
    return fail("publisher_did_mismatch", { ...ctx, fingerprint });
  }
  if (options.expectedMlDsa65PublicKey && env.mlDsa65PublicKey !== options.expectedMlDsa65PublicKey) {
    return fail("pqc_key_mismatch", { ...ctx, fingerprint });
  }
  if (options.expectedFingerprint && fingerprint !== options.expectedFingerprint) {
    return fail("fingerprint_mismatch", { ...ctx, fingerprint });
  }

  const canonical = buildPluginSignatureV2Canonical({
    schema: PLUGIN_SIGNATURE_V2_SCHEMA,
    alg: APPLINS_HYBRID_ALG,
    kid: env.kid,
    publisherDid: env.publisherDid,
    ed25519PublicKey: env.ed25519PublicKey,
    mlDsa65PublicKey: env.mlDsa65PublicKey,
    plugin: {
      id: pluginId,
      version,
      coreMinVersion,
      capabilities,
    },
    files: env.files as PluginSignatureV2FileEntry[],
    signedAt: env.signedAt,
  });
  const payloadBytes = new TextEncoder().encode(canonical);

  const keyContext: VerifyKeyContext = {
    publisherDid: env.publisherDid,
    kid: env.kid,
    ed25519PublicKey: env.ed25519PublicKey,
    mlDsa65PublicKey: env.mlDsa65PublicKey,
  };

  let edOk = false;
  try {
    edOk = options.verifyEd25519
      ? Boolean(await options.verifyEd25519(payloadBytes, edSigBytes, edPubBytes, keyContext))
      : await defaultVerifyEd25519(payloadBytes, edSigBytes, edPubBytes);
  } catch {
    edOk = false;
  }
  if (!edOk) {
    return fail("hybrid_ed25519_invalid", { ...ctx, fingerprint });
  }

  let mlOk = false;
  try {
    mlOk = options.verifyMlDsa65
      ? Boolean(await options.verifyMlDsa65(payloadBytes, mlSigBytes, mlPubBytes, keyContext))
      : defaultVerifyMlDsa65(payloadBytes, mlSigBytes, mlPubBytes);
  } catch {
    mlOk = false;
  }
  if (!mlOk) {
    return fail("hybrid_ml_dsa65_invalid", { ...ctx, fingerprint });
  }

  return {
    ok: true,
    reason: "ok",
    schema: PLUGIN_SIGNATURE_V2_SCHEMA,
    alg: APPLINS_HYBRID_ALG,
    kid: env.kid,
    publisherDid: env.publisherDid,
    pluginId,
    version,
    fingerprint,
  };
}

/**
 * Verifies a `portaless-applins-index/v1` signed catalog fail-closed using
 * Web Crypto (`Ed25519`) and `@noble/post-quantum` (`ML-DSA-65`), or
 * caller-injected verification hooks.
 */
export async function verifyApplinsIndexV1(
  rawIndex: unknown,
  expectedFingerprintOrOptions?: string | VerifyApplinsIndexV1IsomorphicOptions
): Promise<VerifyApplinsIndexV1Result> {
  const options: VerifyApplinsIndexV1IsomorphicOptions =
    typeof expectedFingerprintOrOptions === "string"
      ? { expectedFingerprint: expectedFingerprintOrOptions }
      : expectedFingerprintOrOptions ?? {};

  const fail = (
    reason: string,
    partial: Partial<VerifyApplinsIndexV1Result> = {}
  ): VerifyApplinsIndexV1Result => ({
    ok: false,
    reason,
    schema: partial.schema ?? null,
    repoId: partial.repoId ?? null,
    name: partial.name ?? null,
    publisherDid: partial.publisherDid ?? null,
    fingerprint: partial.fingerprint ?? null,
    updatedAt: partial.updatedAt ?? null,
    validEntries: partial.validEntries ?? 0,
    invalidEntries: partial.invalidEntries ?? 0,
    entries: partial.entries ?? [],
  });

  if (!rawIndex || typeof rawIndex !== "object" || Array.isArray(rawIndex)) {
    return fail("invalid_index");
  }

  const idx = rawIndex as Record<string, unknown>;
  const schema = typeof idx.schema === "string" ? idx.schema : null;
  if (schema !== APPLINS_INDEX_SCHEMA) {
    return fail("unsupported_index_schema", { schema });
  }

  const repoId = isNonEmptyTrimmedString(idx.repoId) ? idx.repoId.trim() : null;
  const name = isNonEmptyTrimmedString(idx.name) ? idx.name.trim() : null;
  const publisherDid = typeof idx.publisherDid === "string" ? idx.publisherDid : null;
  const updatedAt = isNonEmptyTrimmedString(idx.updatedAt) ? idx.updatedAt.trim() : null;
  const ctx = { schema, repoId, name, publisherDid, updatedAt };

  if (idx.alg === "ed25519") {
    return fail("pqc_downgrade_rejected", ctx);
  }
  if (idx.alg !== APPLINS_HYBRID_ALG) {
    return fail("index_requires_hybrid_pqc", ctx);
  }

  if (!isValidKid(idx.kid)) {
    return fail("invalid_kid", ctx);
  }
  if (!isValidPublisherDid(idx.publisherDid)) {
    return fail("invalid_publisher_did", ctx);
  }
  if (
    !repoId ||
    !name ||
    !updatedAt ||
    typeof idx.ed25519PublicKey !== "string" ||
    typeof idx.mlDsa65PublicKey !== "string" ||
    !Array.isArray(idx.applins)
  ) {
    return fail("invalid_index_fields", ctx);
  }

  const edPubBytes = decodeBase64Url(idx.ed25519PublicKey);
  if (!edPubBytes || edPubBytes.length !== ED25519_PUBLIC_KEY_BYTES) {
    return fail("invalid_ed25519_public_key", ctx);
  }
  if (idx.publisherDid.startsWith("did:key:z")) {
    const didPub = didKeyToRawEd25519(idx.publisherDid);
    if (!didPub || !constantTimeBytesEqual(didPub, edPubBytes)) {
      return fail("key_did_mismatch", ctx);
    }
  }

  const mlPubBytes = decodeBase64Url(idx.mlDsa65PublicKey);
  if (!mlPubBytes || mlPubBytes.length !== ML_DSA65_PUBLIC_KEY_BYTES) {
    return fail("invalid_ml_dsa65_public_key", ctx);
  }

  const sigs =
    idx.signatures && typeof idx.signatures === "object" && !Array.isArray(idx.signatures)
      ? (idx.signatures as Record<string, unknown>)
      : null;
  if (!sigs || typeof sigs.ed25519 !== "string" || typeof sigs.mlDsa65 !== "string") {
    return fail("index_signature_incomplete", ctx);
  }

  const edSigBytes = decodeBase64Url(sigs.ed25519);
  const mlSigBytes = decodeBase64Url(sigs.mlDsa65);
  if (!edSigBytes || edSigBytes.length !== ED25519_SIGNATURE_BYTES) {
    return fail("index_ed25519_invalid", ctx);
  }
  if (!mlSigBytes || mlSigBytes.length !== ML_DSA65_SIGNATURE_BYTES) {
    return fail("index_ml_dsa65_invalid", ctx);
  }

  const fingerprint = await computePublisherFingerprint({
    publisherDid: idx.publisherDid,
    ed25519PublicKey: idx.ed25519PublicKey,
    mlDsa65PublicKey: idx.mlDsa65PublicKey,
  });

  if (options.expectedPublisherDid && idx.publisherDid !== options.expectedPublisherDid) {
    return fail("publisher_did_mismatch", { ...ctx, fingerprint });
  }
  if (options.expectedFingerprint && fingerprint !== options.expectedFingerprint) {
    return fail("fingerprint_mismatch", { ...ctx, fingerprint });
  }

  const canonical = buildApplinsIndexCanonical({
    schema: APPLINS_INDEX_SCHEMA,
    repoId,
    name,
    publisherDid: idx.publisherDid,
    alg: idx.alg,
    kid: idx.kid,
    ed25519PublicKey: idx.ed25519PublicKey,
    mlDsa65PublicKey: idx.mlDsa65PublicKey,
    updatedAt,
    applins: idx.applins as ApplinsEntry[],
  });
  const payloadBytes = new TextEncoder().encode(canonical);

  const keyContext: VerifyKeyContext = {
    publisherDid: idx.publisherDid,
    kid: idx.kid,
    ed25519PublicKey: idx.ed25519PublicKey,
    mlDsa65PublicKey: idx.mlDsa65PublicKey,
  };

  let edOk = false;
  try {
    edOk = options.verifyEd25519
      ? Boolean(await options.verifyEd25519(payloadBytes, edSigBytes, edPubBytes, keyContext))
      : await defaultVerifyEd25519(payloadBytes, edSigBytes, edPubBytes);
  } catch {
    edOk = false;
  }
  if (!edOk) {
    return fail("index_ed25519_invalid", { ...ctx, fingerprint });
  }

  let mlOk = false;
  try {
    mlOk = options.verifyMlDsa65
      ? Boolean(await options.verifyMlDsa65(payloadBytes, mlSigBytes, mlPubBytes, keyContext))
      : defaultVerifyMlDsa65(payloadBytes, mlSigBytes, mlPubBytes);
  } catch {
    mlOk = false;
  }
  if (!mlOk) {
    return fail("index_ml_dsa65_invalid", { ...ctx, fingerprint });
  }

  const entries: VerifyApplinsEntryResult[] = [];
  let validEntries = 0;
  let invalidEntries = 0;

  for (const rawEntry of idx.applins) {
    const entry =
      rawEntry && typeof rawEntry === "object" && !Array.isArray(rawEntry)
        ? (rawEntry as Record<string, unknown>)
        : {};
    const entryId = isNonEmptyTrimmedString(entry.id) ? entry.id.trim() : "unknown";
    const entryVersion = isNonEmptyTrimmedString(entry.version) ? entry.version.trim() : "0.0.0";
    const downloadUrl = typeof entry.downloadUrl === "string" ? entry.downloadUrl : null;

    if (!isValidPluginId(entryId)) {
      invalidEntries += 1;
      entries.push({
        id: entryId,
        version: entryVersion,
        downloadUrl,
        ok: false,
        reason: "invalid_plugin_id",
      });
      continue;
    }

    if (!isValidHttpsDownloadUrl(entry.downloadUrl)) {
      invalidEntries += 1;
      entries.push({
        id: entryId,
        version: entryVersion,
        downloadUrl,
        ok: false,
        reason: "invalid_download_url",
      });
      continue;
    }

    const sigRes = await verifyPluginSignatureV2(entry.signature, {
      verifyEd25519: options.verifyEd25519,
      verifyMlDsa65: options.verifyMlDsa65,
    });
    if (!sigRes.ok) {
      invalidEntries += 1;
      entries.push({
        id: entryId,
        version: entryVersion,
        downloadUrl,
        ok: false,
        reason: sigRes.reason,
      });
      continue;
    }

    if (sigRes.pluginId !== entryId || sigRes.version !== entryVersion) {
      invalidEntries += 1;
      entries.push({
        id: entryId,
        version: entryVersion,
        downloadUrl,
        ok: false,
        reason: "entry_signature_metadata_mismatch",
      });
      continue;
    }

    validEntries += 1;
    entries.push({
      id: entryId,
      version: entryVersion,
      downloadUrl,
      ok: true,
      reason: "ok",
    });
  }

  if (invalidEntries > 0) {
    return {
      ok: false,
      reason: "invalid_applins_entries",
      schema: APPLINS_INDEX_SCHEMA,
      repoId,
      name,
      publisherDid: idx.publisherDid,
      fingerprint,
      updatedAt,
      validEntries,
      invalidEntries,
      entries,
    };
  }

  return {
    ok: true,
    reason: "ok",
    schema: APPLINS_INDEX_SCHEMA,
    repoId,
    name,
    publisherDid: idx.publisherDid,
    fingerprint,
    updatedAt,
    validEntries,
    invalidEntries,
    entries,
  };
}
