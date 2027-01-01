/**
 * Ergonomic, fail-closed CLI (`portaless-applins`) for generating hybrid
 * Ed25519 + ML-DSA-65 publisher keys, signing plugins (`portaless-plugin-signature/v2`),
 * signing Applins catalogs (`portaless-applins-index/v1`), and offline verification.
 *
 * Licensed under MIT.
 */

import { randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  existsSync,
  fchmodSync,
  lstatSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import {
  APPLINS_HYBRID_ALG,
  APPLINS_INDEX_SCHEMA,
  PLUGIN_ID_RE,
  PLUGIN_SIGNATURE_V2_SCHEMA,
  computePublisherFingerprint,
  isValidPluginId,
  type ApplinsEntry,
} from "./canonical.js";
import {
  PUBLISHER_KEYPAIR_SCHEMA,
  generatePublisherKeyPair,
  hashPluginFiles,
  signApplinsIndexV1,
  signPluginV2,
  toPublisherPublicSummary,
  verifyApplinsIndexV1,
  verifyPluginSignatureV2,
  type PublisherKeyPair,
} from "./signing.js";

export interface CliIo {
  stdout: (line: string) => void;
  stderr: (line: string) => void;
}

const DEFAULT_IO: CliIo = {
  stdout: (line) => process.stdout.write(`${line}\n`),
  stderr: (line) => process.stderr.write(`${line}\n`),
};

const VALUE_FLAGS = new Set([
  "out",
  "did",
  "kid",
  "dir",
  "key",
  "input",
  "file",
  "fingerprint",
  "id",
  "version",
  "core-min-version",
  "capabilities",
  "signed-at",
]);

function parseFlags(args: string[]): { flags: Record<string, string | boolean>; positional: string[] } {
  const flags: Record<string, string | boolean> = {};
  const positional: string[] = [];

  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (arg === "-h" || arg === "--help") {
      flags.help = true;
      continue;
    }
    if (arg.startsWith("--")) {
      const eqIdx = arg.indexOf("=");
      if (eqIdx !== -1) {
        const key = arg.slice(2, eqIdx);
        const val = arg.slice(eqIdx + 1);
        if (VALUE_FLAGS.has(key) && val.length === 0) {
          throw new Error(`Missing value for --${key}`);
        }
        flags[key] = val;
      } else {
        const key = arg.slice(2);
        const next = args[i + 1];
        if (key === "force" || key === "help") {
          flags[key] = true;
        } else if (VALUE_FLAGS.has(key)) {
          if (next === undefined || next.startsWith("--") || next.length === 0) {
            throw new Error(`Missing value for --${key}`);
          }
          flags[key] = next;
          i += 1;
        } else if (next !== undefined && !next.startsWith("--")) {
          flags[key] = next;
          i += 1;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positional.push(arg);
    }
  }

  return { flags, positional };
}

function getStringFlag(flags: Record<string, string | boolean>, name: string): string | undefined {
  const val = flags[name];
  return typeof val === "string" && val.length > 0 ? val : undefined;
}

function loadPublisherKeyPair(keyPath: string): PublisherKeyPair {
  const absPath = resolve(keyPath);
  if (!existsSync(absPath)) {
    throw new Error(`Key file not found: ${keyPath}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(absPath, "utf8"));
  } catch {
    throw new Error("Key file could not be parsed as valid JSON");
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Key file must contain a JSON object");
  }
  const obj = parsed as Record<string, unknown>;
  const requiredStrings = [
    "did",
    "kid",
    "ed25519PublicKey",
    "ed25519PrivateKey",
    "mlDsa65PublicKey",
    "mlDsa65SecretKey",
  ];
  for (const field of requiredStrings) {
    if (typeof obj[field] !== "string" || (obj[field] as string).trim().length === 0) {
      throw new Error(`Key file is missing required field "${field}"`);
    }
  }
  if (obj.alg !== APPLINS_HYBRID_ALG) {
    throw new Error(`Key file must declare alg "${APPLINS_HYBRID_ALG}"`);
  }
  if (obj.schema !== undefined && obj.schema !== PUBLISHER_KEYPAIR_SCHEMA) {
    throw new Error(`Unsupported key file schema`);
  }
  return obj as unknown as PublisherKeyPair;
}

function printUsage(io: CliIo): void {
  io.stdout(
    [
      "portaless-applins — Hybrid Ed25519 + ML-DSA-65 signer & verifier for Portaless Applins",
      "",
      "Usage:",
      "  portaless-applins keygen --out <keyfile.json> [--did <did:...>] [--kid <kid>] [--force]",
      "  portaless-applins sign-plugin --dir <pluginDir> --key <keyfile.json> --out <plugin-signature.json>",
      "                                [--id <id>] [--version <ver>] [--core-min-version <ver>]",
      "                                [--capabilities <c1,c2>] [--signed-at <iso>]",
      "  portaless-applins sign-index --input <catalog-draft.json> --key <keyfile.json> --out <index.json>",
      "  portaless-applins verify --file <json> [--fingerprint <sha256:...>] [--did <did:...>]",
    ].join("\n")
  );
}

async function cmdKeygen(args: string[], io: CliIo): Promise<number> {
  const { flags } = parseFlags(args);
  if (flags.help) {
    printUsage(io);
    return 0;
  }

  const outArg = getStringFlag(flags, "out");
  if (!outArg) {
    io.stderr("Error: keygen requires --out <keyfile.json>");
    return 1;
  }

  const outPath = resolve(outArg);
  const force = flags.force === true;
  const did = getStringFlag(flags, "did");
  const kid = getStringFlag(flags, "kid");

  // Fail closed before generating keys if --force is set on a symlink, or if
  // --force is not set and an entry already exists at outPath.
  let existingStat: ReturnType<typeof lstatSync> | null = null;
  try {
    existingStat = lstatSync(outPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      throw err;
    }
  }

  if (existingStat) {
    if (existingStat.isSymbolicLink()) {
      io.stderr(`Error: refusing to write key file to symlink "${outArg}"`);
      return 1;
    }
    if (!force) {
      io.stderr(`Error: refusing to overwrite existing key file "${outArg}" without --force`);
      return 1;
    }
  }

  const keyPair = await generatePublisherKeyPair({ did, kid });

  mkdirSync(dirname(outPath), { recursive: true });
  const serialized = `${JSON.stringify(keyPair, null, 2)}\n`;
  const openFlags =
    constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0);

  if (!force) {
    let fd: number | undefined;
    try {
      fd = openSync(outPath, openFlags, 0o600);
      writeFileSync(fd, serialized, "utf8");
      fchmodSync(fd, 0o600);
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "EEXIST") {
        io.stderr(`Error: refusing to overwrite existing key file "${outArg}" without --force`);
        return 1;
      }
      throw err;
    } finally {
      if (fd !== undefined) {
        closeSync(fd);
      }
    }
  } else {
    const tmpPath = join(
      dirname(outPath),
      `.${basename(outPath)}.tmp-${process.pid}-${randomBytes(6).toString("hex")}`
    );
    let fd: number | undefined;
    try {
      fd = openSync(tmpPath, openFlags, 0o600);
      writeFileSync(fd, serialized, "utf8");
      fchmodSync(fd, 0o600);
      closeSync(fd);
      fd = undefined;

      // Re-check right before rename to narrow any race on symlink replacement.
      try {
        if (lstatSync(outPath).isSymbolicLink()) {
          throw new Error(`refusing to write key file to symlink "${outArg}"`);
        }
      } catch (err) {
        if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
          throw err;
        }
      }

      renameSync(tmpPath, outPath);
    } catch (err) {
      if (fd !== undefined) {
        try {
          closeSync(fd);
        } catch {
          // ignore close error during cleanup
        }
      }
      rmSync(tmpPath, { force: true });
      throw err;
    }
  }

  const summary = {
    ...toPublisherPublicSummary(keyPair),
    keyFile: outPath,
  };
  io.stdout(JSON.stringify(summary, null, 2));
  return 0;
}

async function cmdSignPlugin(args: string[], io: CliIo): Promise<number> {
  const { flags } = parseFlags(args);
  if (flags.help) {
    printUsage(io);
    return 0;
  }

  const dirArg = getStringFlag(flags, "dir");
  const keyArg = getStringFlag(flags, "key");
  const outArg = getStringFlag(flags, "out");
  if (!dirArg || !keyArg || !outArg) {
    io.stderr("Error: sign-plugin requires --dir <pluginDir> --key <keyfile.json> --out <plugin-signature.json>");
    return 1;
  }

  const pluginDir = resolve(dirArg);
  const keys = loadPublisherKeyPair(keyArg);

  // Read optional manifest.json from pluginDir for metadata defaults.
  let manifestId: string | undefined;
  let manifestVersion: string | undefined;
  let manifestCoreMin: string | undefined;
  let manifestCapabilities: string[] | undefined;

  const manifestPath = join(pluginDir, "manifest.json");
  if (existsSync(manifestPath)) {
    const manifestRaw = JSON.parse(readFileSync(manifestPath, "utf8")) as Record<string, unknown>;
    if (typeof manifestRaw.id === "string" && manifestRaw.id.trim()) {
      manifestId = manifestRaw.id.trim();
    } else if (typeof manifestRaw.name === "string" && manifestRaw.name.trim()) {
      manifestId = manifestRaw.name.trim();
    }
    if (typeof manifestRaw.version === "string" && manifestRaw.version.trim()) {
      manifestVersion = manifestRaw.version.trim();
    }
    const engines = manifestRaw.engines as Record<string, unknown> | undefined;
    if (engines && typeof engines.portaless === "string" && engines.portaless.trim()) {
      manifestCoreMin = engines.portaless.trim();
    }
    if (Array.isArray(manifestRaw.requestedCapabilities)) {
      manifestCapabilities = manifestRaw.requestedCapabilities
        .map((c) => (c && typeof c === "object" ? (c as Record<string, unknown>).id : null))
        .filter((id): id is string => typeof id === "string" && id.trim().length > 0);
    }
  }

  const id = getStringFlag(flags, "id") ?? manifestId;
  const version = getStringFlag(flags, "version") ?? manifestVersion;
  const coreMinVersion = getStringFlag(flags, "core-min-version") ?? manifestCoreMin ?? "1.3.0";
  const capsFlag = getStringFlag(flags, "capabilities");
  const capabilities =
    capsFlag !== undefined
      ? capsFlag
          .split(",")
          .map((s) => s.trim())
          .filter(Boolean)
      : manifestCapabilities ?? [];

  if (!id || !version) {
    io.stderr("Error: plugin id and version are required (provide manifest.json or --id and --version)");
    return 1;
  }
  if (!isValidPluginId(id)) {
    io.stderr(`Error: invalid plugin id "${id}" (must match ${PLUGIN_ID_RE}, 1..64 chars)`);
    return 1;
  }

  const files = hashPluginFiles(pluginDir);
  const signedAt = getStringFlag(flags, "signed-at");

  const envelope = await signPluginV2(
    {
      plugin: { id, version, coreMinVersion, capabilities },
      files,
      signedAt,
    },
    keys
  );

  const outPath = resolve(outArg);
  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, `${JSON.stringify(envelope, null, 2)}\n`, "utf8");

  const fingerprint = await computePublisherFingerprint({
    publisherDid: envelope.publisherDid,
    ed25519PublicKey: envelope.ed25519PublicKey,
    mlDsa65PublicKey: envelope.mlDsa65PublicKey,
  });

  io.stdout(
    JSON.stringify(
      {
        ok: true,
        schema: envelope.schema,
        alg: envelope.alg,
        kid: envelope.kid,
        publisherDid: envelope.publisherDid,
        fingerprint,
        pluginId: envelope.plugin.id,
        version: envelope.plugin.version,
        filesCount: envelope.files.length,
        outFile: outPath,
      },
      null,
      2
    )
  );
  return 0;
}

async function cmdSignIndex(args: string[], io: CliIo): Promise<number> {
  const { flags } = parseFlags(args);
  if (flags.help) {
    printUsage(io);
    return 0;
  }

  const inputArg = getStringFlag(flags, "input");
  const keyArg = getStringFlag(flags, "key");
  const outArg = getStringFlag(flags, "out");
  if (!inputArg || !keyArg || !outArg) {
    io.stderr("Error: sign-index requires --input <catalog-draft.json> --key <keyfile.json> --out <index.json>");
    return 1;
  }

  const inputPath = resolve(inputArg);
  if (!existsSync(inputPath)) {
    io.stderr(`Error: catalog draft file not found: ${inputArg}`);
    return 1;
  }

  const draft = JSON.parse(readFileSync(inputPath, "utf8")) as Record<string, unknown>;
  const keys = loadPublisherKeyPair(keyArg);

  const index = await signApplinsIndexV1(
    {
      repoId: typeof draft.repoId === "string" ? draft.repoId : "",
      name: typeof draft.name === "string" ? draft.name : "",
      updatedAt: typeof draft.updatedAt === "string" ? draft.updatedAt : undefined,
      applins: Array.isArray(draft.applins) ? (draft.applins as ApplinsEntry[]) : [],
    },
    keys
  );

  const outPath = resolve(outArg);
  mkdirSync(dirname(outPath), { recursive: true });
  writeFileSync(outPath, `${JSON.stringify(index, null, 2)}\n`, "utf8");

  const fingerprint = await computePublisherFingerprint({
    publisherDid: index.publisherDid,
    ed25519PublicKey: index.ed25519PublicKey,
    mlDsa65PublicKey: index.mlDsa65PublicKey,
  });

  io.stdout(
    JSON.stringify(
      {
        ok: true,
        schema: index.schema,
        alg: index.alg,
        kid: index.kid,
        repoId: index.repoId,
        name: index.name,
        publisherDid: index.publisherDid,
        fingerprint,
        entriesCount: index.applins.length,
        outFile: outPath,
      },
      null,
      2
    )
  );
  return 0;
}

async function cmdVerify(args: string[], io: CliIo): Promise<number> {
  const { flags } = parseFlags(args);
  if (flags.help) {
    printUsage(io);
    return 0;
  }

  const fileArg = getStringFlag(flags, "file");
  if (!fileArg) {
    io.stderr("Error: verify requires --file <json>");
    return 1;
  }

  const filePath = resolve(fileArg);
  if (!existsSync(filePath)) {
    io.stdout(JSON.stringify({ ok: false, reason: "file_not_found", file: fileArg }, null, 2));
    return 1;
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(filePath, "utf8"));
  } catch {
    io.stdout(JSON.stringify({ ok: false, reason: "invalid_json", file: fileArg }, null, 2));
    return 1;
  }

  const expectedFingerprint = getStringFlag(flags, "fingerprint") ?? null;
  const expectedPublisherDid = getStringFlag(flags, "did") ?? null;
  const schema =
    parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>).schema
      : null;

  if (schema === PLUGIN_SIGNATURE_V2_SCHEMA) {
    const result = await verifyPluginSignatureV2(parsed, {
      expectedFingerprint,
      expectedPublisherDid,
    });
    io.stdout(JSON.stringify(result, null, 2));
    return result.ok ? 0 : 1;
  }

  if (schema === APPLINS_INDEX_SCHEMA) {
    const result = await verifyApplinsIndexV1(parsed, {
      expectedFingerprint,
      expectedPublisherDid,
    });
    io.stdout(JSON.stringify(result, null, 2));
    return result.ok ? 0 : 1;
  }

  io.stdout(
    JSON.stringify(
      {
        ok: false,
        reason: "unsupported_schema",
        schema: typeof schema === "string" ? schema : null,
      },
      null,
      2
    )
  );
  return 1;
}

export async function runCli(argv: string[], io: CliIo = DEFAULT_IO): Promise<number> {
  const [command, ...rest] = argv;
  if (!command || command === "-h" || command === "--help") {
    printUsage(io);
    return 0;
  }

  try {
    switch (command) {
      case "keygen":
        return await cmdKeygen(rest, io);
      case "sign-plugin":
        return await cmdSignPlugin(rest, io);
      case "sign-index":
        return await cmdSignIndex(rest, io);
      case "verify":
        return await cmdVerify(rest, io);
      default:
        io.stderr(`Error: unknown command "${command}"`);
        printUsage(io);
        return 1;
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    io.stderr(`Error: ${message}`);
    return 1;
  }
}
