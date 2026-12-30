# `@portaless/plugin-sdk`

[![Plugin SDK CI](https://github.com/geroiloyola/portaless-plugin-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/geroiloyola/portaless-plugin-sdk/actions/workflows/ci.yml)

MIT-licensed public surface for **third-party Portaless plugin (Applins) authors**. Import
it into a closed-source or open-source plugin without pulling in any AGPL-3.0 code.

## Install via GitHub Release Tarball (No Registry Token Required)

```sh
npm install https://github.com/geroiloyola/portaless-plugin-sdk/releases/download/v0.3.0/portaless-plugin-sdk-0.3.0.tgz
```

## Plugin Authoring Contract

```ts
import {
  validateManifest,
  capabilityRegistry,
  PLUGIN_CAPABILITY_IDS,
  type PluginManifest,
  type PluginEntry,
} from "@portaless/plugin-sdk";

const manifest: PluginManifest = {
  name: "my-plugin",
  version: "1.0.0",
  entry: "index.js",
  requestedCapabilities: [
    { id: "content:read", reason: "Reads pages to generate a summary." },
  ],
  runtime: "javascript",
};

const { valid, errors } = validateManifest(manifest);
```

A plugin entry receives injected globals, declared here as `PluginEntry`:

```ts
const entry: PluginEntry = async (payload, { capabilities, fetchAllowed, console }) => {
  const pages = await capabilities.readContent({});
  console.log("pages", pages);
  return { ok: true };
};
```

---

## Hybrid PQC Signing (`portaless-plugin-signature/v2`) & Applins Catalog (`portaless-applins-index/v1`)

Starting in **`v0.2.0`**, `@portaless/plugin-sdk` ships a clean-room MIT implementation of:

- **Hybrid `Ed25519 + ML-DSA-65` (FIPS 204)** key generation, signing, and fail-closed verification (`alg: "ed25519+ml-dsa-65"`).
- **`portaless-plugin-signature/v2`** plugin envelopes binding `schema`, `alg`, `kid`, `publisherDid`, both public keys, plugin metadata, SHA-256 file hashes, and `signedAt`.
- **`portaless-applins-index/v1`** signed F-Droid-style Applins catalogs with TOFU publisher fingerprints (`sha256:...`) and strict public `https://` `downloadUrl` validation.
- **`portaless-applins` CLI** for end-to-end Applins publishing.

### End-to-End CLI Workflow (Author → GitHub Pages / HTTPS)

#### 1. Generate a hybrid publisher key pair (`0o600` permissions)

```sh
npx portaless-applins keygen --out ~/.config/portaless/publisher.key.json
# Optional custom DID & key id:
# npx portaless-applins keygen --out ./publisher.key.json --did did:apw:example.org --kid did:apw:example.org#hybrid-1
```

The CLI saves the key file with `0o600` permissions, refuses to overwrite an existing file without `--force`, and prints **only** public metadata (`did`, `kid`, `ed25519PublicKey`, `mlDsa65PublicKey`, and TOFU `fingerprint`) to stdout. Never commit your private key file.

> **DID compatibility note:** `portaless` Core verifies `did:key:z...` (the default produced by `keygen`) out of the box; `did:apw:...` publishers require a custom `verifyEd25519` callback / resolver in the verifier.

#### 2. Sign your plugin package (`portaless-plugin-signature/v2`)

```sh
npx portaless-applins sign-plugin \
  --dir ./my-applin \
  --key ~/.config/portaless/publisher.key.json \
  --out ./my-applin/plugin-signature.json
```

`sign-plugin` deterministically hashes all files under `--dir` (ignoring `.git/`, `node_modules/`, and `plugin-signature.json`, and rejecting symlinks), reads defaults from `manifest.json`, and emits `plugin-signature.json`.

#### 3. Build and sign your Applins catalog (`portaless-applins-index/v1`)

Prepare a `catalog-draft.json`:

```json
{
  "repoId": "acme-applins",
  "name": "Acme Applins Repository",
  "applins": [
    {
      "id": "my-applin",
      "name": "My Applin",
      "version": "1.0.0",
      "category": "tools",
      "summary": "Zero-egress helper Applin",
      "capabilities": ["content:read"],
      "egress": "none",
      "downloadUrl": "https://acme.github.io/applins/releases/my-applin-1.0.0.tgz",
      "signature": { "...contents of plugin-signature.json..." }
    }
  ]
}
```

Then sign the index:

```sh
npx portaless-applins sign-index \
  --input ./catalog-draft.json \
  --key ~/.config/portaless/publisher.key.json \
  --out ./public/index.json
```

`sign-index` validates fail-closed that every entry has a public `https://` `downloadUrl` (rejecting `http://`, `localhost`, and private/loopback/link-local IPs) and a valid hybrid `v2` signature before signing `index.json`.

#### 4. Verify offline before publishing

```sh
npx portaless-applins verify --file ./my-applin/plugin-signature.json
npx portaless-applins verify --file ./public/index.json --fingerprint sha256:<your-publisher-fingerprint>
```

`verify` auto-detects `portaless-plugin-signature/v2` and `portaless-applins-index/v1`, outputs structured JSON, and exits `0` only if every cryptographic check passes (`1` otherwise).

#### 5. Publish via HTTPS / GitHub Pages

Host `public/index.json` and your plugin tarballs over HTTPS (for example, GitHub Pages or GitHub Releases). Portaless nodes can then verify your catalog URL directly via `POST /admin/api/plugins/verify` with TOFU fingerprint pinning.

### Programmatic API

```ts
import {
  generatePublisherKeyPair,
  hashPluginFiles,
  signPluginV2,
  verifyPluginSignatureV2,
  signApplinsIndexV1,
  verifyApplinsIndexV1,
  computePublisherFingerprint,
  buildPluginSignatureV2Canonical,
  buildApplinsIndexCanonical,
  PLUGIN_SIGNATURE_V2_SCHEMA,
  APPLINS_INDEX_SCHEMA,
} from "@portaless/plugin-sdk";

const keys = await generatePublisherKeyPair();
const files = hashPluginFiles("./my-applin");
const envelope = await signPluginV2(
  {
    plugin: {
      id: "my-applin",
      version: "1.0.0",
      coreMinVersion: "1.3.0",
      capabilities: ["content:read"],
    },
    files,
  },
  keys
);

const check = await verifyPluginSignatureV2(envelope);
```

### Isomorphic Verification (`@portaless/plugin-sdk/isomorphic`)

Starting in **`v0.2.1`**, `@portaless/plugin-sdk/isomorphic` provides a zero-`node:fs` / zero-`node:path` / zero-`node:crypto` / zero-`node:os` entrypoint built on Web Crypto (`crypto.subtle`) and pure JS (`@noble/post-quantum`) for Cloudflare Workers, browsers, Deno, and Node.js:

```ts
import {
  verifyPluginSignatureV2,
  verifyApplinsIndexV1,
  computePublisherFingerprint,
  buildPluginSignatureV2Canonical,
  buildApplinsIndexCanonical,
  isValidHttpsDownloadUrl,
  PLUGIN_SIGNATURE_V2_SCHEMA,
  APPLINS_INDEX_SCHEMA,
  APPLINS_HYBRID_ALG,
} from "@portaless/plugin-sdk/isomorphic";

const pluginRes = await verifyPluginSignatureV2(envelope);
const indexRes = await verifyApplinsIndexV1(index, {
  expectedFingerprint: "sha256:...",
});
```

Both verifiers enforce fail-closed anti-downgrade (`alg === "ed25519+ml-dsa-65"`), byte-for-byte `did:key` ↔ `ed25519PublicKey` binding (`key_did_mismatch`), and optional custom `verifyEd25519` / `verifyMlDsa65` injection hooks.

### Declarative UI Contract (`@portaless/plugin-sdk/ui`, `portaless-ui/v1`)

Starting in **`v0.3.0`**, `@portaless/plugin-sdk/ui` defines the **`portaless-ui/v1`** declarative UI contract: a zero-dependency, zero-`node:*` pure module (no `@noble/post-quantum`) so both third-party Applins (MIT/proprietary) and `portaless` Core can validate and render declarative interfaces without dragging in PQC crypto.

A plugin declares its admin panels and public slots as plain JSON — 10 block types (`heading`, `callout`, `metrics`, `badge`, `keyValue`, `table`, `disclosure`, `form`, `actions`, `empty`), 4 locales (`en`, `es`, `zh`, `pt`), and tones/tiers — and the host validates everything **fail-closed** before rendering:

```ts
import {
  validateUiSurface,
  resolveUiText,
  PORTALESS_UI_SCHEMA,
  type UiSurface,
} from "@portaless/plugin-sdk/ui";

const surface: UiSurface = {
  schema: PORTALESS_UI_SCHEMA, // "portaless-ui/v1"
  surface: "slot",
  slot: "post.meta",
  pluginId: "portaless-reading-badge",
  blocks: [
    {
      type: "badge",
      label: { en: "5 min read", es: "5 min de lectura", zh: "阅读需时5分钟", pt: "5 min de leitura" },
      tone: "neutral",
    },
  ],
};

const { valid, errors } = validateUiSurface(surface); // strict whitelists, safe URLs, limits
resolveUiText({ en: "Hello", es: "Hola" }, "pt"); // → "Hello" (locale → en → es → first available)
```

Fail-closed guarantees: strict property whitelists (unknown keys rejected), prototype-pollution key rejection (`__proto__`/`constructor`/`prototype`), `https://`-only or single-`/` relative `href`/`action` URLs (no credentials, no `javascript:`/`data:`/`http:`), kebab-case identifiers, array/depth/length limits (`UI_LIMITS`), and slot rules (`post.meta` forbids `table`/`form`; slot surfaces are `href`-only — admin `actionId`s never leak into public slots).

---

## What this repo is

- **The capability catalog** (`capabilityRegistry`) and the IDs a manifest may request (`PLUGIN_CAPABILITY_IDS`).
- **Manifest validation** (`validateManifest`, `isEngineCompatible`) — same rules the Portaless core enforces.
- **The typed sandbox contract:** `PluginManifest`, `CapabilityRequest`, `GrantedCapabilities`, `CapabilityHostBridge`, `SandboxExecutionInput`, `SandboxExecutionResult`, `SandboxAdapter`, and the runtime globals (`PluginEntry`, `PluginCapabilities`, `PluginFetchAllowed`).
- **Hybrid PQC signing & Applins Store tooling:** `portaless-plugin-signature/v2`, `portaless-applins-index/v1`, pure canonicalizers, isomorphic Web Crypto verifiers (`./isomorphic`), and the `portaless-applins` CLI.
- **Declarative UI contract (`./ui`):** `portaless-ui/v1` surfaces, the 10 MVP block types, and fail-closed validators (`validateUiSurface`, `validateUiBlocks`, `isSafeUiHref`, `isSafeUiIdentifier`, `resolveUiText`) — zero dependencies, zero `node:*`.

## What this repo is not

- It does **not** import `@portaless/plugin-sandbox` or any AGPL-3.0 code. Its only runtime dependency is `@noble/post-quantum` (MIT, pinned) for FIPS 204 ML-DSA-65. Equivalence with Portaless core is verified by contract tests.
- It ships **no sandbox engine or plugin runtime**: the isolate sandbox and Permissions Center live in Portaless core.

---

## Roadmap (`portaless-plugin-sdk`)

- `[x]` Standalone MIT package `@portaless/plugin-sdk` `v0.1.0` compiled to `dist/` (`ESM .js` + `.d.ts`) with automated release tarballs.
- `[x]` `v0.2.0`: Hybrid `Ed25519 + ML-DSA-65` signing (`portaless-plugin-signature/v2`), signed Applins catalog (`portaless-applins-index/v1`), and `portaless-applins` CLI.
- `[x]` `v0.2.1`: Pure MIT `LICENSE`, zero-Node-builtin `./isomorphic` export, automated SPDX license check (`verify:license`), and release Gates (a)/(c).
- `[x]` `v0.3.0`: Zero-deps `portaless-ui/v1` declarative UI contract (`./ui` entrypoint) with fail-closed validators for third-party Applins and Portaless Core.
- `[ ]` Stabilize the capability surface toward `v1.0.0` as Portaless core wires the remaining five `501 NOT_CONFIGURED` plugin capabilities (`media:*`, `commerce:*`, `site:admin`).

---

## Development & Verification

```sh
npm ci
npm run build
npm run typecheck
npm test
npm run verify:license
npm run smoke:tarball
```

## Ecosystem (5 connected gears)

| Repository | Role | License |
|---|---|---|
| [`verared/vera-trust-spec`](https://github.com/verared/vera-trust-spec) | Normative specification, schemas & conformance vectors (`@verared/spec`) | **CC BY 4.0** |
| [`verared/vera-trust-stack`](https://github.com/verared/vera-trust-stack) | Neutral reference implementation (`@verared/*`, L0-net/L1/L2) | **Apache-2.0** |
| **`geroiloyola/portaless-plugin-sdk`** *(this repo)* | Third-party plugin types, manifest validator, capability catalog & hybrid Applins signer (`@portaless/plugin-sdk`) | **MIT** |
| [`geroiloyola/portaless-templates`](https://github.com/geroiloyola/portaless-templates) | Official fictional demo profile, templates, SVGs & live demo (`@portaless/templates`) | **CC0-1.0** |
| [`geroiloyola/portaless`](https://github.com/geroiloyola/portaless) | Sovereign reference CMS node (`starter` default) | **AGPL-3.0-or-later** |

## License & Ecosystem Boundary

This package is licensed under the **MIT License** — see [`LICENSE`](./LICENSE).

Note: this license applies to `@portaless/plugin-sdk` (`geroiloyola/portaless-plugin-sdk`),
the public Plugin SDK surface for third-party Portaless plugin authors. The Portaless
host repository (`geroiloyola/portaless`) is separately licensed under `AGPL-3.0-or-later`;
see [licensing-boundaries.md](https://github.com/geroiloyola/portaless/blob/main/docs/architecture/licensing-boundaries.md).
