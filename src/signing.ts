/**
 * Hybrid Ed25519 + ML-DSA-65 (FIPS 204) key generation, signing, verification,
 * and deterministic file hashing for Portaless plugins (`portaless-plugin-signature/v2`)
 * and Applins catalogs (`portaless-applins-index/v1`).
 *
 * Licensed under MIT. Uses `node:crypto` + `@noble/post-quantum` (MIT).
 */

import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
} from "node:crypto";
import { lstatSync, readdirSync, readFileSync } from "node:fs";
import { join, relative, resolve, sep } from "node:path";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import {
  APPLINS_HYBRID_ALG,
  APPLINS_INDEX_SCHEMA,
  PLUGIN_ID_RE,
  PLUGIN_SIGNATURE_V2_SCHEMA,
  buildApplinsIndexCanonical,
  buildPluginSignatureV2Canonical,
  computePublisherFingerprint,
  decodeBase64Url,
  didKeyToRawEd25519,
  encodeBase64Url,
  isValidHttpsDownloadUrl,
  isValidKid,
  isValidPluginId,
  isValidPublisherDid,
  isValidSha256Hex,
  rawEd25519ToDidKey,
  type ApplinsEntry,
  type ApplinsIndexV1,
  type PluginSignatureV2,
  type PluginSignatureV2FileEntry,
  type PluginSignatureV2PluginMeta,
} from "./canonical.js";

const ED25519_PUBLIC_KEY_BYTES = 32;
const ED25519_PRIVATE_KEY_BYTES = 32;
const ED25519_SIGNATURE_BYTES = 64;
const ML_DSA65_PUBLIC_KEY_BYTES = 1952;
const ML_DSA65_SECRET_KEY_BYTES = 4032;
const ML_DSA65_SIGNATURE_BYTES = 3309;

export const PUBLISHER_KEYPAIR_SCHEMA = "portaless-publisher-keypair/v1" as const;

export interface PublisherKeyPair {
  schema: typeof PUBLISHER_KEYPAIR_SCHEMA;
  alg: typeof APPLINS_HYBRID_ALG;
  did: string;
  kid: string;
  ed25519PublicKey: string;
  ed25519PrivateKey: string;
  mlDsa65PublicKey: string;
  mlDsa65SecretKey: string;
  fingerprint: string;
  createdAt: string;
}

export interface PublisherPublicSummary {
  alg: typeof APPLINS_HYBRID_ALG;
  did: string;
  kid: string;
  ed25519PublicKey: string;
  mlDsa65PublicKey: string;
  fingerprint: string;
}

export interface GeneratePublisherKeyPairOptions {
  did?: string;
  kid?: string;
}

export interface SignPluginV2Input {
  plugin: PluginSignatureV2PluginMeta;
  files: PluginSignatureV2FileEntry[];
  signedAt?: string;
  publisherDid?: string;
  kid?: string;
}

export interface SignApplinsIndexV1Input {
  repoId: string;
  name: string;
  updatedAt?: string;
  publisherDid?: string;
  kid?: string;
  applins: ApplinsEntry[];
}

export interface VerifyPluginV2Options {
  expectedPublisherDid?: string | null;
  expectedMlDsa65PublicKey?: string | null;
  expectedFingerprint?: string | null;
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

export interface VerifyApplinsIndexV1Options {
  expectedPublisherDid?: string | null;
  expectedFingerprint?: string | null;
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

export interface HashPluginFilesOptions {
  ignore?: string[];
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

function isNonEmptyTrimmedString(value: unknown): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

function importEd25519PrivateKey(ed25519PublicKey: string, ed25519PrivateKey: string) {
  const pubBytes = decodeBase64Url(ed25519PublicKey);
  const privBytes = decodeBase64Url(ed25519PrivateKey);
  if (!pubBytes || pubBytes.length !== ED25519_PUBLIC_KEY_BYTES) {
    throw new Error("Invalid Ed25519 public key material");
  }
  if (!privBytes || privBytes.length !== ED25519_PRIVATE_KEY_BYTES) {
    throw new Error("Invalid Ed25519 private key material");
  }

  let privateKey;
  try {
    privateKey = createPrivateKey({
      key: {
        kty: "OKP",
        crv: "Ed25519",
        x: ed25519PublicKey,
        d: ed25519PrivateKey,
      },
      format: "jwk",
    });
  } catch {
    throw new Error("Ed25519 private key does not match declared public key");
  }

  // Verify the private key actually corresponds to the declared public key.
  const derivedJwk = createPublicKey(privateKey).export({ format: "jwk" });
  if (typeof derivedJwk.x !== "string" || derivedJwk.x !== ed25519PublicKey) {
    throw new Error("Ed25519 private key does not match declared public key");
  }
  return { privateKey, pubBytes };
}

function importEd25519PublicKey(ed25519PublicKey: string) {
  const pubBytes = decodeBase64Url(ed25519PublicKey);
  if (!pubBytes || pubBytes.length !== ED25519_PUBLIC_KEY_BYTES) {
    return null;
  }
  try {
    const publicKey = createPublicKey({
      key: {
        kty: "OKP",
        crv: "Ed25519",
        x: ed25519PublicKey,
      },
      format: "jwk",
    });
    return { publicKey, pubBytes };
  } catch {
    return null;
  }
}

function validateKeyPairForSigning(
  keys: PublisherKeyPair,
  publisherDid: string,
  kid: string
) {
  if (!keys || typeof keys !== "object") {
    throw new Error("Invalid publisher key pair object");
  }
  if (keys.alg !== APPLINS_HYBRID_ALG) {
    throw new Error(`Unsupported key pair algorithm; expected "${APPLINS_HYBRID_ALG}"`);
  }
  if (!isValidPublisherDid(publisherDid)) {
    throw new Error("Invalid publisherDid: must be a non-empty DID without whitespace");
  }
  if (!isValidKid(kid)) {
    throw new Error("Invalid kid: must be a non-empty string without leading/trailing whitespace");
  }

  const { privateKey, pubBytes } = importEd25519PrivateKey(
    keys.ed25519PublicKey,
    keys.ed25519PrivateKey
  );

  if (publisherDid.startsWith("did:key:z")) {
    const didPub = didKeyToRawEd25519(publisherDid);
    if (!didPub || !bytesEqual(didPub, pubBytes)) {
      throw new Error("Publisher did:key does not match Ed25519 public key");
    }
  }

  const mlPubBytes = decodeBase64Url(keys.mlDsa65PublicKey);
  const mlSecBytes = decodeBase64Url(keys.mlDsa65SecretKey);
  if (!mlPubBytes || mlPubBytes.length !== ML_DSA65_PUBLIC_KEY_BYTES) {
    throw new Error("Invalid ML-DSA-65 public key material");
  }
  if (!mlSecBytes || mlSecBytes.length !== ML_DSA65_SECRET_KEY_BYTES) {
    throw new Error("Invalid ML-DSA-65 secret key material");
  }

  return { privateKey, mlSecBytes };
}

// ---------------------------------------------------------------------------
// Public API: key generation & summary
// ---------------------------------------------------------------------------

/**
 * Generates a fresh hybrid Ed25519 + ML-DSA-65 publisher key pair.
 * Defaults `did` to `did:key:z...` derived from the Ed25519 public key.
 */
export async function generatePublisherKeyPair(
  options: GeneratePublisherKeyPairOptions = {}
): Promise<PublisherKeyPair> {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const pubJwk = publicKey.export({ format: "jwk" });
  const privJwk = privateKey.export({ format: "jwk" });

  if (typeof pubJwk.x !== "string" || typeof privJwk.d !== "string") {
    throw new Error("Failed to export Ed25519 key pair");
  }

  const rawEdPub = decodeBase64Url(pubJwk.x);
  if (!rawEdPub || rawEdPub.length !== ED25519_PUBLIC_KEY_BYTES) {
    throw new Error("Unexpected Ed25519 public key length");
  }

  const derivedDidKey = rawEd25519ToDidKey(rawEdPub);
  const did = options.did !== undefined ? options.did : derivedDidKey;
  if (!isValidPublisherDid(did)) {
    throw new Error("Invalid DID: must start with \"did:\" and contain no whitespace");
  }
  if (did.startsWith("did:key:z") && did !== derivedDidKey) {
    throw new Error("Custom did:key cannot override the generated Ed25519 public key");
  }

  const kid = options.kid !== undefined ? options.kid : `${did}#hybrid-1`;
  if (!isValidKid(kid)) {
    throw new Error("Invalid kid: must be non-empty and contain no leading/trailing whitespace");
  }

  const mlKeys = ml_dsa65.keygen();
  const mlDsa65PublicKey = encodeBase64Url(mlKeys.publicKey);
  const mlDsa65SecretKey = encodeBase64Url(mlKeys.secretKey);

  const fingerprint = await computePublisherFingerprint({
    publisherDid: did,
    ed25519PublicKey: pubJwk.x,
    mlDsa65PublicKey,
  });

  return {
    schema: PUBLISHER_KEYPAIR_SCHEMA,
    alg: APPLINS_HYBRID_ALG,
    did,
    kid,
    ed25519PublicKey: pubJwk.x,
    ed25519PrivateKey: privJwk.d,
    mlDsa65PublicKey,
    mlDsa65SecretKey,
    fingerprint,
    createdAt: new Date().toISOString(),
  };
}

/** Strips private key material and returns only shareable public publisher metadata. */
export function toPublisherPublicSummary(keys: PublisherKeyPair): PublisherPublicSummary {
  return {
    alg: keys.alg,
    did: keys.did,
    kid: keys.kid,
    ed25519PublicKey: keys.ed25519PublicKey,
    mlDsa65PublicKey: keys.mlDsa65PublicKey,
    fingerprint: keys.fingerprint,
  };
}

// ---------------------------------------------------------------------------
// Deterministic plugin file hashing
// ---------------------------------------------------------------------------

const DEFAULT_IGNORED_NAMES = new Set([".git", "node_modules", "plugin-signature.json"]);

/**
 * Computes deterministic SHA-256 digests (lowercase 64-hex) for all files
 * under `pluginDir`, ignoring `.git/`, `node_modules/`, and `plugin-signature.json`.
 * Rejects symlinks to prevent directory traversal or ambiguous digests.
 */
export function hashPluginFiles(
  pluginDir: string,
  options: HashPluginFilesOptions = {}
): PluginSignatureV2FileEntry[] {
  const rootDir = resolve(pluginDir);
  const rootStat = lstatSync(rootDir);
  if (!rootStat.isDirectory()) {
    throw new Error(`Plugin path is not a directory: ${pluginDir}`);
  }

  const ignored = new Set<string>([...DEFAULT_IGNORED_NAMES, ...(options.ignore ?? [])]);
  const entries: PluginSignatureV2FileEntry[] = [];

  const walk = (currentDir: string) => {
    const dirents = readdirSync(currentDir, { withFileTypes: true }).sort((a, b) =>
      a.name < b.name ? -1 : a.name > b.name ? 1 : 0
    );

    for (const dirent of dirents) {
      if (ignored.has(dirent.name)) continue;
      const fullPath = join(currentDir, dirent.name);
      const stat = lstatSync(fullPath);

      if (stat.isSymbolicLink()) {
        throw new Error(`Symlinks are not permitted inside signed plugin directories: ${dirent.name}`);
      }
      if (stat.isDirectory()) {
        walk(fullPath);
      } else if (stat.isFile()) {
        const relPosix = relative(rootDir, fullPath).split(sep).join("/");
        const content = readFileSync(fullPath);
        const sha256 = createHash("sha256").update(content).digest("hex");
        entries.push({ path: relPosix, sha256 });
      }
    }
  };

  walk(rootDir);

  if (entries.length === 0) {
    throw new Error("Plugin directory contains no signable files");
  }

  entries.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return entries;
}

// ---------------------------------------------------------------------------
// Signing & verifying: portaless-plugin-signature/v2
// ---------------------------------------------------------------------------

/**
 * Signs a plugin package in `portaless-plugin-signature/v2` format using both
 * Ed25519 and ML-DSA-65. Never includes private keys in the returned envelope.
 */
export async function signPluginV2(
  input: SignPluginV2Input,
  keys: PublisherKeyPair
): Promise<PluginSignatureV2> {
  const publisherDid = input.publisherDid ?? keys.did;
  const kid = input.kid ?? keys.kid;
  const { privateKey, mlSecBytes } = validateKeyPairForSigning(keys, publisherDid, kid);

  if (!input.plugin || typeof input.plugin !== "object") {
    throw new Error("signPluginV2: plugin metadata is required");
  }
  const { id, version, coreMinVersion, capabilities } = input.plugin;
  if (!isNonEmptyTrimmedString(id) || !isNonEmptyTrimmedString(version) || !isNonEmptyTrimmedString(coreMinVersion)) {
    throw new Error("signPluginV2: plugin.id, plugin.version, and plugin.coreMinVersion must be non-empty strings");
  }
  if (!isValidPluginId(id.trim())) {
    throw new Error(`signPluginV2: invalid plugin.id "${id}" (must match ${PLUGIN_ID_RE}, 1..64 chars)`);
  }
  if (!Array.isArray(capabilities) || !capabilities.every((c) => typeof c === "string")) {
    throw new Error("signPluginV2: plugin.capabilities must be an array of strings");
  }

  if (!Array.isArray(input.files) || input.files.length === 0) {
    throw new Error("signPluginV2: files must be a non-empty array");
  }
  const normalizedFiles: PluginSignatureV2FileEntry[] = input.files.map((f) => {
    if (!f || typeof f !== "object" || !isNonEmptyTrimmedString(f.path)) {
      throw new Error("signPluginV2: every file entry must have a non-empty path");
    }
    if (!isValidSha256Hex(f.sha256)) {
      throw new Error(`signPluginV2: invalid sha256 digest for "${f.path}" (expected 64 lowercase hex chars)`);
    }
    return { path: f.path, sha256: f.sha256 };
  });

  const signedAt = input.signedAt ?? new Date().toISOString();
  if (!isNonEmptyTrimmedString(signedAt)) {
    throw new Error("signPluginV2: signedAt must be a non-empty ISO timestamp string");
  }

  const unsigned = {
    schema: PLUGIN_SIGNATURE_V2_SCHEMA,
    alg: APPLINS_HYBRID_ALG,
    kid,
    publisherDid,
    ed25519PublicKey: keys.ed25519PublicKey,
    mlDsa65PublicKey: keys.mlDsa65PublicKey,
    plugin: {
      id: id.trim(),
      version: version.trim(),
      coreMinVersion: coreMinVersion.trim(),
      capabilities: [...capabilities],
    },
    files: normalizedFiles,
    signedAt: signedAt.trim(),
  };

  const canonical = buildPluginSignatureV2Canonical(unsigned);
  const payloadBytes = new TextEncoder().encode(canonical);

  const edSig = cryptoSign(null, payloadBytes, privateKey);
  const mlSig = ml_dsa65.sign(payloadBytes, mlSecBytes);

  return {
    ...unsigned,
    signatures: {
      ed25519: encodeBase64Url(edSig),
      mlDsa65: encodeBase64Url(mlSig),
    },
  };
}

/**
 * Verifies a `portaless-plugin-signature/v2` hybrid envelope fail-closed.
 * Rejects any downgrade to Ed25519-only, whitespace/empty `kid`, malformed hashes,
 * inconsistent key/DID pairs, or tampered signatures/fields.
 */
export async function verifyPluginSignatureV2(
  rawEnvelope: unknown,
  options: VerifyPluginV2Options = {}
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

  const edImported = importEd25519PublicKey(env.ed25519PublicKey);
  if (!edImported) {
    return fail("invalid_ed25519_public_key", ctx);
  }

  if (env.publisherDid.startsWith("did:key:z")) {
    const didPub = didKeyToRawEd25519(env.publisherDid);
    if (!didPub || !bytesEqual(didPub, edImported.pubBytes)) {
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

  let edOk = false;
  try {
    edOk = cryptoVerify(null, payloadBytes, edImported.publicKey, edSigBytes);
  } catch {
    edOk = false;
  }
  if (!edOk) {
    return fail("hybrid_ed25519_invalid", { ...ctx, fingerprint });
  }

  let mlOk = false;
  try {
    mlOk = ml_dsa65.verify(mlSigBytes, payloadBytes, mlPubBytes);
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

// ---------------------------------------------------------------------------
// Signing & verifying: portaless-applins-index/v1
// ---------------------------------------------------------------------------

/**
 * Builds and signs a `portaless-applins-index/v1` catalog using Ed25519 + ML-DSA-65.
 * Validates fail-closed that every entry has a valid public `https://` `downloadUrl`
 * and a valid `portaless-plugin-signature/v2` hybrid signature.
 */
export async function signApplinsIndexV1(
  input: SignApplinsIndexV1Input,
  keys: PublisherKeyPair
): Promise<ApplinsIndexV1> {
  const publisherDid = input.publisherDid ?? keys.did;
  const kid = input.kid ?? keys.kid;
  const { privateKey, mlSecBytes } = validateKeyPairForSigning(keys, publisherDid, kid);

  if (!isNonEmptyTrimmedString(input.repoId) || !isNonEmptyTrimmedString(input.name)) {
    throw new Error("signApplinsIndexV1: repoId and name must be non-empty strings");
  }
  if (!Array.isArray(input.applins)) {
    throw new Error("signApplinsIndexV1: applins must be an array");
  }

  const validatedEntries: ApplinsEntry[] = [];
  for (let i = 0; i < input.applins.length; i += 1) {
    const entry = input.applins[i];
    if (!entry || typeof entry !== "object") {
      throw new Error(`signApplinsIndexV1: entry at index ${i} must be an object`);
    }
    if (
      !isNonEmptyTrimmedString(entry.id) ||
      !isNonEmptyTrimmedString(entry.name) ||
      !isNonEmptyTrimmedString(entry.version)
    ) {
      throw new Error(`signApplinsIndexV1: entry[${i}] requires non-empty id, name, and version`);
    }
    if (!isValidPluginId(entry.id.trim())) {
      throw new Error(
        `signApplinsIndexV1: entry "${entry.id}" has invalid id (must match ${PLUGIN_ID_RE}, 1..64 chars)`
      );
    }
    if (!Array.isArray(entry.capabilities) || !entry.capabilities.every((c) => typeof c === "string")) {
      throw new Error(`signApplinsIndexV1: entry "${entry.id}" capabilities must be a string array`);
    }
    if (!isValidHttpsDownloadUrl(entry.downloadUrl)) {
      throw new Error(
        `signApplinsIndexV1: entry "${entry.id}" has invalid downloadUrl (public https:// required)`
      );
    }
    const sigCheck = await verifyPluginSignatureV2(entry.signature);
    if (!sigCheck.ok) {
      throw new Error(
        `signApplinsIndexV1: entry "${entry.id}" has invalid v2 signature (${sigCheck.reason})`
      );
    }
    if (sigCheck.pluginId !== entry.id.trim() || sigCheck.version !== entry.version.trim()) {
      throw new Error(
        `signApplinsIndexV1: entry "${entry.id}@${entry.version}" does not match signed plugin metadata (${sigCheck.pluginId}@${sigCheck.version})`
      );
    }
    validatedEntries.push({
      id: entry.id.trim(),
      name: entry.name.trim(),
      version: entry.version.trim(),
      ...(entry.category !== undefined ? { category: entry.category } : {}),
      ...(entry.summary !== undefined ? { summary: entry.summary } : {}),
      capabilities: [...entry.capabilities],
      ...(entry.egress !== undefined ? { egress: entry.egress } : {}),
      downloadUrl: entry.downloadUrl,
      ...(typeof entry.manifestJson === "string" ? { manifestJson: entry.manifestJson } : {}),
      signature: entry.signature,
    });
  }

  const updatedAt = input.updatedAt ?? new Date().toISOString();
  if (!isNonEmptyTrimmedString(updatedAt)) {
    throw new Error("signApplinsIndexV1: updatedAt must be a non-empty ISO timestamp string");
  }

  const unsigned = {
    schema: APPLINS_INDEX_SCHEMA,
    repoId: input.repoId.trim(),
    name: input.name.trim(),
    publisherDid,
    alg: APPLINS_HYBRID_ALG,
    kid,
    ed25519PublicKey: keys.ed25519PublicKey,
    mlDsa65PublicKey: keys.mlDsa65PublicKey,
    updatedAt: updatedAt.trim(),
    applins: validatedEntries,
  };

  const canonical = buildApplinsIndexCanonical(unsigned);
  const payloadBytes = new TextEncoder().encode(canonical);

  const edSig = cryptoSign(null, payloadBytes, privateKey);
  const mlSig = ml_dsa65.sign(payloadBytes, mlSecBytes);

  return {
    ...unsigned,
    signatures: {
      ed25519: encodeBase64Url(edSig),
      mlDsa65: encodeBase64Url(mlSig),
    },
  };
}

/**
 * Verifies a `portaless-applins-index/v1` signed catalog fail-closed, including
 * optional TOFU publisher fingerprint pinning and full v2 verification of every entry.
 */
export async function verifyApplinsIndexV1(
  rawIndex: unknown,
  expectedFingerprintOrOptions?: string | VerifyApplinsIndexV1Options
): Promise<VerifyApplinsIndexV1Result> {
  const options: VerifyApplinsIndexV1Options =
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

  const edImported = importEd25519PublicKey(idx.ed25519PublicKey);
  if (!edImported) {
    return fail("invalid_ed25519_public_key", ctx);
  }
  if (idx.publisherDid.startsWith("did:key:z")) {
    const didPub = didKeyToRawEd25519(idx.publisherDid);
    if (!didPub || !bytesEqual(didPub, edImported.pubBytes)) {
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

  let edOk = false;
  try {
    edOk = cryptoVerify(null, payloadBytes, edImported.publicKey, edSigBytes);
  } catch {
    edOk = false;
  }
  if (!edOk) {
    return fail("index_ed25519_invalid", { ...ctx, fingerprint });
  }

  let mlOk = false;
  try {
    mlOk = ml_dsa65.verify(mlSigBytes, payloadBytes, mlPubBytes);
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

    const sigRes = await verifyPluginSignatureV2(entry.signature);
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
