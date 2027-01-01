/**
 * Pure, zero-dependency canonicalization, encoding, and validation primitives
 * for `portaless-plugin-signature/v2` and `portaless-applins-index/v1`.
 *
 * Licensed under MIT. Independent clean-room implementation of the wire format.
 */

export const PLUGIN_SIGNATURE_V2_SCHEMA = "portaless-plugin-signature/v2" as const;
export const PLUGIN_SIGNATURE_V2_DOMAIN = "portaless-plugin-signature/v2\n" as const;
export const APPLINS_INDEX_SCHEMA = "portaless-applins-index/v1" as const;
export const APPLINS_INDEX_DOMAIN = "portaless-applins-index/v1\n" as const;
export const APPLINS_HYBRID_ALG = "ed25519+ml-dsa-65" as const;

export interface PluginSignatureV2FileEntry {
  path: string;
  sha256: string;
}

export interface PluginSignatureV2PluginMeta {
  id: string;
  version: string;
  coreMinVersion: string;
  capabilities: string[];
}

export interface PluginSignatureV2 {
  schema: typeof PLUGIN_SIGNATURE_V2_SCHEMA;
  alg: typeof APPLINS_HYBRID_ALG;
  kid: string;
  publisherDid: string;
  ed25519PublicKey: string;
  mlDsa65PublicKey: string;
  plugin: PluginSignatureV2PluginMeta;
  files: PluginSignatureV2FileEntry[];
  signedAt: string;
  signatures: {
    ed25519: string;
    mlDsa65: string;
  };
}

/** Alias matching the envelope naming used in verification surfaces. */
export type PluginSignatureV2Envelope = PluginSignatureV2;

export interface ApplinsEntry {
  id: string;
  name: string;
  version: string;
  category?: string;
  summary?: string;
  capabilities: string[];
  egress?: "none" | "declared" | string;
  downloadUrl: string;
  manifestJson?: string;
  signature: PluginSignatureV2;
}

/** Alias for catalog entry consumers. */
export type ApplinsCatalogEntry = ApplinsEntry;

export interface ApplinsIndexV1 {
  schema: typeof APPLINS_INDEX_SCHEMA;
  repoId: string;
  name: string;
  publisherDid: string;
  alg: typeof APPLINS_HYBRID_ALG;
  kid: string;
  ed25519PublicKey: string;
  mlDsa65PublicKey: string;
  updatedAt: string;
  applins: ApplinsEntry[];
  signatures: {
    ed25519: string;
    mlDsa65: string;
  };
}

export type UnsignedPluginSignatureV2 = {
  schema: typeof PLUGIN_SIGNATURE_V2_SCHEMA;
  alg: string;
  kid: string;
  publisherDid: string;
  ed25519PublicKey: string;
  mlDsa65PublicKey?: string;
  plugin: PluginSignatureV2PluginMeta;
  files: PluginSignatureV2FileEntry[];
  signedAt: string;
};

export type UnsignedApplinsIndexV1 = Omit<ApplinsIndexV1, "signatures" | "alg"> & {
  alg: string;
};

// ---------------------------------------------------------------------------
// Encoding primitives (pure JS, no external dependencies)
// ---------------------------------------------------------------------------

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

export function encodeBase64Url(bytes: Uint8Array): string {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = "";
  for (let i = 0; i < view.length; i += 1) {
    binary += String.fromCharCode(view[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function decodeBase64Url(input: string): Uint8Array | null {
  if (typeof input !== "string" || input.length === 0 || !BASE64URL_RE.test(input)) {
    return null;
  }
  const mod = input.length % 4;
  if (mod === 1) return null;
  const padded = input.replace(/-/g, "+").replace(/_/g, "/") + (mod === 0 ? "" : "=".repeat(4 - mod));
  try {
    const binary = atob(padded);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

export function toHex(bytes: ArrayBuffer | Uint8Array): string {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let out = "";
  for (let i = 0; i < view.length; i += 1) {
    out += view[i].toString(16).padStart(2, "0");
  }
  return out;
}

export function base58Encode(bytes: Uint8Array): string {
  let value = 0n;
  for (let i = 0; i < bytes.length; i += 1) {
    value = (value << 8n) | BigInt(bytes[i]);
  }
  let encoded = "";
  while (value > 0n) {
    const rem = Number(value % 58n);
    value /= 58n;
    encoded = BASE58_ALPHABET[rem] + encoded;
  }
  for (let i = 0; i < bytes.length; i += 1) {
    if (bytes[i] === 0) encoded = "1" + encoded;
    else break;
  }
  return encoded;
}

export function base58Decode(str: string): Uint8Array | null {
  if (typeof str !== "string" || str.length === 0) return null;
  let value = 0n;
  for (const ch of str) {
    const idx = BASE58_ALPHABET.indexOf(ch);
    if (idx === -1) return null;
    value = value * 58n + BigInt(idx);
  }
  const bytes: number[] = [];
  while (value > 0n) {
    bytes.unshift(Number(value & 0xffn));
    value >>= 8n;
  }
  for (const ch of str) {
    if (ch === "1") bytes.unshift(0);
    else break;
  }
  return new Uint8Array(bytes);
}

/** Encodes a 32-byte raw Ed25519 public key into a `did:key:z...` identifier. */
export function rawEd25519ToDidKey(rawPublicKey: Uint8Array): string {
  if (!(rawPublicKey instanceof Uint8Array) || rawPublicKey.length !== 32) {
    throw new Error("Expected 32-byte raw Ed25519 public key");
  }
  const multicodec = new Uint8Array(34);
  multicodec[0] = 0xed;
  multicodec[1] = 0x01;
  multicodec.set(rawPublicKey, 2);
  return `did:key:z${base58Encode(multicodec)}`;
}

/** Decodes a `did:key:z...` Ed25519 identifier back to its 32-byte raw public key. */
export function didKeyToRawEd25519(did: string): Uint8Array | null {
  if (typeof did !== "string" || !did.startsWith("did:key:z")) return null;
  const decoded = base58Decode(did.slice("did:key:z".length));
  if (!decoded || decoded.length !== 34 || decoded[0] !== 0xed || decoded[1] !== 0x01) {
    return null;
  }
  return decoded.slice(2);
}

// ---------------------------------------------------------------------------
// Deterministic canonical JSON & payload builders
// ---------------------------------------------------------------------------

/**
 * Deterministic canonical JSON serialization with lexicographically sorted keys
 * and no extraneous whitespace.
 */
export function canonicalJson(value: unknown): string {
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  if (value !== null && typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort();
    const parts = keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`);
    return `{${parts.join(",")}}`;
  }
  return JSON.stringify(value);
}

/**
 * Builds the exact domain-separated UTF-8 canonical string signed by both
 * Ed25519 and ML-DSA-65 for a `portaless-plugin-signature/v2` envelope.
 * Excludes `signatures`.
 */
export function buildPluginSignatureV2Canonical(envelope: UnsignedPluginSignatureV2): string {
  const payload: Record<string, unknown> = {
    schema: envelope.schema,
    alg: envelope.alg,
    kid: envelope.kid,
    publisherDid: envelope.publisherDid,
    ed25519PublicKey: envelope.ed25519PublicKey,
    ...(envelope.mlDsa65PublicKey !== undefined
      ? { mlDsa65PublicKey: envelope.mlDsa65PublicKey }
      : {}),
    plugin: {
      id: envelope.plugin.id,
      version: envelope.plugin.version,
      coreMinVersion: envelope.plugin.coreMinVersion,
      capabilities: [...envelope.plugin.capabilities],
    },
    files: envelope.files.map((f) => ({ path: f.path, sha256: f.sha256 })),
    signedAt: envelope.signedAt,
  };
  return `${PLUGIN_SIGNATURE_V2_DOMAIN}${canonicalJson(payload)}`;
}

/**
 * Builds the exact domain-separated UTF-8 canonical string signed by both
 * Ed25519 and ML-DSA-65 for a `portaless-applins-index/v1` catalog.
 * Excludes `signatures`.
 */
export function buildApplinsIndexCanonical(index: UnsignedApplinsIndexV1): string {
  const payload = {
    schema: index.schema,
    repoId: index.repoId,
    name: index.name,
    publisherDid: index.publisherDid,
    alg: index.alg,
    kid: index.kid,
    ed25519PublicKey: index.ed25519PublicKey,
    mlDsa65PublicKey: index.mlDsa65PublicKey,
    updatedAt: index.updatedAt,
    applins: index.applins,
  };
  return `${APPLINS_INDEX_DOMAIN}${canonicalJson(payload)}`;
}

/**
 * Computes the deterministic SHA-256 publisher fingerprint (`sha256:<hex>`)
 * used for TOFU pinning of an Applins publisher.
 */
export async function computePublisherFingerprint(input: {
  publisherDid: string;
  ed25519PublicKey: string;
  mlDsa65PublicKey: string;
}): Promise<string> {
  const material = canonicalJson({
    publisherDid: input.publisherDid,
    ed25519PublicKey: input.ed25519PublicKey,
    mlDsa65PublicKey: input.mlDsa65PublicKey,
  });
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(material));
  return `sha256:${toHex(digest)}`;
}

// ---------------------------------------------------------------------------
// Fail-closed validators
// ---------------------------------------------------------------------------

/**
 * Canonical plugin identifier pattern (1 to 64 characters, lowercase ASCII).
 * Matches `UI_IDENTIFIER_RE` (`isSafeUiIdentifier`) in `./ui.ts` and Core's
 * `PLUGIN_ID_RE` so any valid plugin ID works across manifests, signatures,
 * installer, runtime, and declarative UI surfaces (F-24).
 */
export const PLUGIN_ID_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;

/** Validates a canonical plugin identifier (1..64 chars, `/^[a-z0-9][a-z0-9._-]{0,63}$/`). */
export function isValidPluginId(value: unknown): value is string {
  return typeof value === "string" && PLUGIN_ID_RE.test(value);
}

/** Validates a lowercase 64-character hexadecimal SHA-256 digest. */
export function isValidSha256Hex(value: unknown): value is string {
  return typeof value === "string" && SHA256_HEX_RE.test(value);
}

/** Validates a non-empty `kid` with no leading or trailing whitespace. */
export function isValidKid(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.trim() === value;
}

/** Validates a non-empty DID string with no peripheral whitespace. */
export function isValidPublisherDid(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 4 &&
    value.trim() === value &&
    value.startsWith("did:") &&
    !/\s/.test(value)
  );
}

function isPrivateOrReservedIpv4(host: string): boolean {
  const parts = host.split(".");
  if (parts.length !== 4) return false;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return false;
    const n = Number(part);
    if (n < 0 || n > 255) return false;
    nums.push(n);
  }
  const [a, b] = nums;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 (CGNAT)
  if (a === 127) return true; // 127.0.0.0/8 (loopback)
  if (a === 169 && b === 254) return true; // 169.254.0.0/16 (link-local)
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 0 && nums[2] === 0) return true; // 192.0.0.0/24
  if (a === 192 && b === 0 && nums[2] === 2) return true; // TEST-NET-1
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmark
  if (a >= 224) return true; // multicast & reserved
  return false;
}

function parseIpv6Words(host: string): number[] | null {
  let addr = host;
  // Normalize trailing embedded IPv4 (e.g. 64:ff9b::127.0.0.1) into two 16-bit hextets
  const lastColon = addr.lastIndexOf(":");
  const tail = lastColon !== -1 ? addr.slice(lastColon + 1) : "";
  if (tail.includes(".")) {
    const parts = tail.split(".");
    if (parts.length !== 4) return null;
    const octets = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : -1));
    if (octets.some((n) => n < 0 || n > 255)) return null;
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    addr = `${addr.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const halves = addr.split("::");
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(":") : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && missing !== 0) return null;
  if (halves.length === 2 && missing < 1) return null;

  const groups = [...left, ...Array<string>(missing).fill("0"), ...right];
  if (groups.length !== 8) return null;

  const words: number[] = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/i.test(g)) return null;
    words.push(Number.parseInt(g, 16));
  }
  return words;
}

function isPrivateOrReservedIpv6(rawHost: string): boolean {
  const host = rawHost.replace(/^\[|\]$/g, "").toLowerCase();
  if (!host.includes(":")) return false;
  if (host === "::" || host === "::1" || host === "0:0:0:0:0:0:0:1" || host === "0:0:0:0:0:0:0:0") {
    return true;
  }
  // IPv4-mapped IPv6 (e.g. ::ffff:127.0.0.1 or ::ffff:7f00:1)
  if (host.startsWith("::ffff:")) {
    return true;
  }

  const words = parseIpv6Words(host);
  if (!words) return true; // fail closed on malformed IPv6

  const firstWord = words[0];
  if (words.every((w) => w === 0)) return true; // ::/128
  if (words.slice(0, 7).every((w) => w === 0) && words[7] === 1) return true; // ::1/128
  if ((firstWord & 0xfe00) === 0xfc00) return true; // fc00::/7 (unique local)
  if ((firstWord & 0xffc0) === 0xfe80) return true; // fe80::/10 (link-local)
  if ((firstWord & 0xff00) === 0xff00) return true; // ff00::/8 (multicast)

  // NAT64 prefixes translating to IPv4: 64:ff9b::/96 and 64:ff9b:1::/48
  if (words[0] === 0x0064 && words[1] === 0xff9b) {
    if (words[2] === 0 && words[3] === 0 && words[4] === 0 && words[5] === 0) return true;
    if (words[2] === 0x0001) return true;
  }

  return false;
}

/**
 * Validates that an Applins catalog `downloadUrl` uses HTTPS on a public host.
 * Fail-closed: rejects `http://`, credentials in URL, `localhost`, `.local`/`.internal`,
 * numeric IP obfuscations, and private/loopback/link-local IPv4 or IPv6 addresses.
 */
export function isValidHttpsDownloadUrl(value: unknown): value is string {
  if (typeof value !== "string" || value.trim() !== value || value.length === 0) {
    return false;
  }
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    return false;
  }
  if (parsed.protocol !== "https:") return false;
  if (parsed.username || parsed.password) return false;

  const hostname = parsed.hostname.toLowerCase();
  if (!hostname) return false;

  if (
    hostname === "localhost" ||
    hostname.endsWith(".localhost") ||
    hostname.endsWith(".local") ||
    hostname.endsWith(".internal")
  ) {
    return false;
  }

  // Reject IPv6 literals if private/loopback/link-local/mapped
  if (hostname.startsWith("[") || hostname.includes(":")) {
    return !isPrivateOrReservedIpv6(hostname);
  }

  // Reject raw integer or hex/octal IPv4 encodings (e.g. 2130706433 or 0x7f000001)
  if (/^(0x[0-9a-f]+|\d+)$/i.test(hostname)) {
    return false;
  }

  // Reject private/loopback/link-local dotted IPv4
  if (/^\d+\.\d+\.\d+\.\d+$/.test(hostname)) {
    return !isPrivateOrReservedIpv4(hostname);
  }

  // Require at least one dot for public DNS hostnames
  if (!hostname.includes(".")) return false;

  return true;
}
