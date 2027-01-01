import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import {
  APPLINS_HYBRID_ALG,
  APPLINS_INDEX_SCHEMA,
  PLUGIN_SIGNATURE_V2_SCHEMA,
  buildApplinsIndexCanonical,
  buildPluginSignatureV2Canonical,
  computePublisherFingerprint,
  generatePublisherKeyPair,
  hashPluginFiles,
  isValidHttpsDownloadUrl,
  isValidKid,
  isValidSha256Hex,
  signApplinsIndexV1,
  signPluginV2,
  toPublisherPublicSummary,
  verifyApplinsIndexV1,
  verifyPluginSignatureV2,
} from '../dist/index.js';

const ROOT = fileURLToPath(new URL('../', import.meta.url));
const CLI_BIN = resolve(ROOT, 'bin/portaless-applins.mjs');

function runCliBin(args) {
  try {
    const stdout = execFileSync(process.execPath, [CLI_BIN, ...args], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { status: 0, stdout, stderr: '' };
  } catch (err) {
    return {
      status: typeof err.status === 'number' ? err.status : 1,
      stdout: String(err.stdout ?? ''),
      stderr: String(err.stderr ?? ''),
    };
  }
}

test('round-trip signPluginV2 and verifyPluginSignatureV2 (did:key and did:apw)', async () => {
  const keys = await generatePublisherKeyPair();
  assert.equal(keys.alg, APPLINS_HYBRID_ALG);
  assert.ok(keys.did.startsWith('did:key:z'));
  assert.ok(keys.fingerprint.startsWith('sha256:'));
  assert.equal(keys.fingerprint.length, 'sha256:'.length + 64);

  const envelope = await signPluginV2(
    {
      plugin: {
        id: 'community-analytics',
        version: '1.0.0',
        coreMinVersion: '1.3.0',
        capabilities: ['content:read', 'storage:read'],
      },
      files: [{ path: 'dist/plugin-entry.js', sha256: 'a'.repeat(64) }],
      signedAt: '2026-12-19T00:00:00Z',
    },
    keys,
  );

  // Never leaks private keys
  const serialized = JSON.stringify(envelope);
  assert.ok(!serialized.includes(keys.ed25519PrivateKey));
  assert.ok(!serialized.includes(keys.mlDsa65SecretKey));

  const res = await verifyPluginSignatureV2(envelope, {
    expectedPublisherDid: keys.did,
    expectedMlDsa65PublicKey: keys.mlDsa65PublicKey,
    expectedFingerprint: keys.fingerprint,
  });
  assert.equal(res.ok, true, JSON.stringify(res));
  assert.equal(res.reason, 'ok');
  assert.equal(res.schema, PLUGIN_SIGNATURE_V2_SCHEMA);
  assert.equal(res.alg, APPLINS_HYBRID_ALG);
  assert.equal(res.pluginId, 'community-analytics');
  assert.equal(res.version, '1.0.0');
  assert.equal(res.fingerprint, keys.fingerprint);

  // Custom did:apw publisher
  const apwKeys = await generatePublisherKeyPair({
    did: 'did:apw:publisher.example',
    kid: 'did:apw:publisher.example#pqc-2026',
  });
  const apwEnv = await signPluginV2(
    {
      plugin: {
        id: 'apw-plugin',
        version: '0.2.0',
        coreMinVersion: '1.3.0',
        capabilities: [],
      },
      files: [{ path: 'manifest.json', sha256: 'b'.repeat(64) }],
    },
    apwKeys,
  );
  const apwRes = await verifyPluginSignatureV2(apwEnv);
  assert.equal(apwRes.ok, true, JSON.stringify(apwRes));
  assert.equal(apwRes.publisherDid, 'did:apw:publisher.example');
});

test('anti-tamper: rejects alg, kid, mlDsa65PublicKey, files, downgrade, truncated sigs, and key mismatch', async () => {
  const keys = await generatePublisherKeyPair();
  const attacker = await generatePublisherKeyPair();
  const env = await signPluginV2(
    {
      plugin: {
        id: 'tamper-target',
        version: '1.0.0',
        coreMinVersion: '1.3.0',
        capabilities: ['content:read'],
      },
      files: [{ path: 'dist/plugin-entry.js', sha256: 'c'.repeat(64) }],
      signedAt: '2026-12-19T00:00:00Z',
    },
    keys,
  );

  // 1. Tamper alg
  const badAlg = await verifyPluginSignatureV2({ ...env, alg: 'ed25519+ml-dsa-87' });
  assert.equal(badAlg.ok, false);
  assert.equal(badAlg.reason, 'unsupported_alg');

  // 2. Downgrade to ed25519-only
  const downgrade = await verifyPluginSignatureV2({ ...env, alg: 'ed25519' });
  assert.equal(downgrade.ok, false);
  assert.equal(downgrade.reason, 'pqc_downgrade_rejected');

  // 3. Tamper kid after signing
  const badKid = await verifyPluginSignatureV2({ ...env, kid: `${keys.did}#rotated-99` });
  assert.equal(badKid.ok, false);
  assert.equal(badKid.reason, 'hybrid_ed25519_invalid');

  // 4. Empty or whitespace kid
  for (const wsKid of ['', '   ', ` ${keys.kid}`, `${keys.kid} `]) {
    const res = await verifyPluginSignatureV2({ ...env, kid: wsKid });
    assert.equal(res.ok, false);
    assert.equal(res.reason, 'invalid_kid');
  }

  // 5. Substituted mlDsa65PublicKey
  const subMlKey = await verifyPluginSignatureV2({ ...env, mlDsa65PublicKey: attacker.mlDsa65PublicKey });
  assert.equal(subMlKey.ok, false);

  // 6. Tampered files
  const badFiles = await verifyPluginSignatureV2({
    ...env,
    files: [{ path: 'dist/plugin-entry.js', sha256: 'd'.repeat(64) }],
  });
  assert.equal(badFiles.ok, false);
  assert.equal(badFiles.reason, 'hybrid_ed25519_invalid');

  // 7. Invalid sha256 (uppercase or short)
  const badSha = await verifyPluginSignatureV2({
    ...env,
    files: [{ path: 'dist/plugin-entry.js', sha256: 'A'.repeat(64) }],
  });
  assert.equal(badSha.ok, false);
  assert.equal(badSha.reason, 'invalid_v2_files');

  // 8. Truncated Ed25519 signature
  const truncEd = await verifyPluginSignatureV2({
    ...env,
    signatures: { ...env.signatures, ed25519: env.signatures.ed25519.slice(0, 20) },
  });
  assert.equal(truncEd.ok, false);
  assert.equal(truncEd.reason, 'hybrid_ed25519_invalid');

  // 9. Truncated ML-DSA-65 signature
  const truncMl = await verifyPluginSignatureV2({
    ...env,
    signatures: { ...env.signatures, mlDsa65: env.signatures.mlDsa65.slice(0, 100) },
  });
  assert.equal(truncMl.ok, false);
  assert.equal(truncMl.reason, 'hybrid_ml_dsa65_invalid');

  // 10. Key/DID mismatch
  const keyDidMismatch = await verifyPluginSignatureV2({
    ...env,
    ed25519PublicKey: attacker.ed25519PublicKey,
  });
  assert.equal(keyDidMismatch.ok, false);
  assert.equal(keyDidMismatch.reason, 'key_did_mismatch');

  // 11. Signing with inconsistent private/public key pair fails closed
  await assert.rejects(
    () =>
      signPluginV2(
        {
          plugin: { id: 'x', version: '1.0.0', coreMinVersion: '1.3.0', capabilities: [] },
          files: [{ path: 'a.js', sha256: 'e'.repeat(64) }],
        },
        { ...keys, ed25519PrivateKey: attacker.ed25519PrivateKey },
      ),
    /does not match/i,
  );
});

test('Applins index v1 round-trip, TOFU pinning, tamper rejection, and HTTPS downloadUrl validation', async () => {
  const keys = await generatePublisherKeyPair();
  const pluginSig = await signPluginV2(
    {
      plugin: {
        id: 'zero-egress-stats',
        version: '1.2.0',
        coreMinVersion: '1.3.0',
        capabilities: ['content:read'],
      },
      files: [{ path: 'dist/plugin-entry.js', sha256: 'f'.repeat(64) }],
      signedAt: '2026-12-19T00:00:00Z',
    },
    keys,
  );

  const index = await signApplinsIndexV1(
    {
      repoId: 'community-applins',
      name: 'Community Applins Store',
      updatedAt: '2026-12-19T00:00:00Z',
      applins: [
        {
          id: 'zero-egress-stats',
          name: 'Zero Egress Stats',
          version: '1.2.0',
          category: 'analytics',
          summary: 'Privacy-preserving page stats',
          capabilities: ['content:read'],
          egress: 'none',
          downloadUrl: 'https://applins.example.org/releases/zero-egress-stats-1.2.0.tgz',
          signature: pluginSig,
        },
      ],
    },
    keys,
  );

  // Never leaks private keys
  const rawIdx = JSON.stringify(index);
  assert.ok(!rawIdx.includes(keys.ed25519PrivateKey));
  assert.ok(!rawIdx.includes(keys.mlDsa65SecretKey));

  const fp = await computePublisherFingerprint({
    publisherDid: keys.did,
    ed25519PublicKey: keys.ed25519PublicKey,
    mlDsa65PublicKey: keys.mlDsa65PublicKey,
  });
  assert.equal(fp, keys.fingerprint);

  const ok = await verifyApplinsIndexV1(index, fp);
  assert.equal(ok.ok, true, JSON.stringify(ok));
  assert.equal(ok.schema, APPLINS_INDEX_SCHEMA);
  assert.equal(ok.validEntries, 1);
  assert.equal(ok.invalidEntries, 0);

  // TOFU fingerprint mismatch
  const badPin = await verifyApplinsIndexV1(index, `sha256:${'0'.repeat(64)}`);
  assert.equal(badPin.ok, false);
  assert.equal(badPin.reason, 'fingerprint_mismatch');

  // Tampered index name
  const badName = await verifyApplinsIndexV1({ ...index, name: 'Hijacked Store' });
  assert.equal(badName.ok, false);
  assert.equal(badName.reason, 'index_ed25519_invalid');

  // Tampered catalog entry
  const badEntry = await verifyApplinsIndexV1({
    ...index,
    applins: [{ ...index.applins[0], summary: 'Injected text' }],
  });
  assert.equal(badEntry.ok, false);
  assert.equal(badEntry.reason, 'index_ed25519_invalid');

  // Downgrade index alg
  const badAlg = await verifyApplinsIndexV1({ ...index, alg: 'ed25519' });
  assert.equal(badAlg.ok, false);
  assert.equal(badAlg.reason, 'pqc_downgrade_rejected');

  // Invalid downloadUrls rejected fail-closed
  const rejectedUrls = [
    'http://applins.example.org/plugin.tgz',
    'https://localhost/plugin.tgz',
    'https://sub.localhost/plugin.tgz',
    'https://127.0.0.1/plugin.tgz',
    'https://10.0.0.5/plugin.tgz',
    'https://172.16.0.1/plugin.tgz',
    'https://192.168.1.10/plugin.tgz',
    'https://169.254.169.254/latest/meta-data',
    'https://[::1]/plugin.tgz',
    'https://[fe80::1]/plugin.tgz',
    'https://[fc00::1]/plugin.tgz',
    'https://[64:ff9b::127.0.0.1]/applin.tgz',
    'https://[64:ff9b::7f00:1]/applin.tgz',
    'https://[64:ff9b:1::7f00:1]/applin.tgz',
    'https://user:pass@applins.example.org/plugin.tgz',
    'https://2130706433/plugin.tgz',
  ];
  for (const url of rejectedUrls) {
    assert.equal(isValidHttpsDownloadUrl(url), false, `Expected rejected URL: ${url}`);
    await assert.rejects(
      () =>
        signApplinsIndexV1(
          {
            repoId: 'r',
            name: 'n',
            applins: [
              {
                id: 'zero-egress-stats',
                name: 'Zero Egress Stats',
                version: '1.2.0',
                capabilities: ['content:read'],
                downloadUrl: url,
                signature: pluginSig,
              },
            ],
          },
          keys,
        ),
      /downloadUrl/i,
    );
  }
  assert.equal(isValidHttpsDownloadUrl('https://github.com/org/repo/releases/download/v1.0.0/p.tgz'), true);
});

test('validators and canonical builders are deterministic', () => {
  assert.equal(isValidSha256Hex('0123456789abcdef'.repeat(4)), true);
  assert.equal(isValidSha256Hex('0123456789ABCDEF'.repeat(4)), false);
  assert.equal(isValidSha256Hex('abc'), false);
  assert.equal(isValidKid('did:key:z1#k1'), true);
  assert.equal(isValidKid(' did:key:z1#k1'), false);
  assert.equal(isValidKid(''), false);

  const c1 = buildPluginSignatureV2Canonical({
    schema: PLUGIN_SIGNATURE_V2_SCHEMA,
    alg: APPLINS_HYBRID_ALG,
    kid: 'k1',
    publisherDid: 'did:apw:a.example',
    ed25519PublicKey: 'edpub',
    mlDsa65PublicKey: 'mlpub',
    plugin: { id: 'p', version: '1.0.0', coreMinVersion: '1.3.0', capabilities: ['content:read'] },
    files: [{ path: 'a.js', sha256: 'a'.repeat(64) }],
    signedAt: '2026-12-19T00:00:00Z',
  });
  assert.ok(c1.startsWith('portaless-plugin-signature/v2\n{'));

  const idx1 = buildApplinsIndexCanonical({
    schema: APPLINS_INDEX_SCHEMA,
    repoId: 'repo',
    name: 'Repo',
    publisherDid: 'did:apw:a.example',
    alg: APPLINS_HYBRID_ALG,
    kid: 'k1',
    ed25519PublicKey: 'edpub',
    mlDsa65PublicKey: 'mlpub',
    updatedAt: '2026-12-19T00:00:00Z',
    applins: [],
  });
  assert.ok(idx1.startsWith('portaless-applins-index/v1\n{'));
});

test('hashPluginFiles ignores .git, node_modules, plugin-signature.json and rejects symlinks', () => {
  const dir = mkdtempSync(join(tmpdir(), 'portaless-sdk-hash-'));
  try {
    mkdirSync(join(dir, '.git'), { recursive: true });
    mkdirSync(join(dir, 'node_modules/pkg'), { recursive: true });
    mkdirSync(join(dir, 'dist'), { recursive: true });
    writeFileSync(join(dir, '.git/HEAD'), 'ref: refs/heads/main\n');
    writeFileSync(join(dir, 'node_modules/pkg/index.js'), 'export {};\n');
    writeFileSync(join(dir, 'plugin-signature.json'), '{}');
    writeFileSync(join(dir, 'manifest.json'), '{"name":"demo","version":"1.0.0"}\n');
    writeFileSync(join(dir, 'dist/plugin-entry.js'), 'export default () => ({ ok: true });\n');

    const files = hashPluginFiles(dir);
    assert.deepEqual(
      files.map((f) => f.path),
      ['dist/plugin-entry.js', 'manifest.json'],
    );
    for (const f of files) {
      assert.equal(isValidSha256Hex(f.sha256), true);
    }

    // Symlink must be rejected fail-closed
    symlinkSync('/etc/hosts', join(dir, 'evil-link'));
    assert.throws(() => hashPluginFiles(dir), /Symlinks are not permitted/i);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('CLI end-to-end: keygen (0o600 + no secret leak), sign-plugin, sign-index, verify', () => {
  const work = mkdtempSync(join(tmpdir(), 'portaless-sdk-cli-'));
  try {
    const keyFile = join(work, 'publisher.key.json');
    const pluginDir = join(work, 'demo-plugin');
    const sigFile = join(work, 'plugin-signature.json');
    const draftFile = join(work, 'catalog-draft.json');
    const indexFile = join(work, 'index.json');

    // 1. keygen
    const kg = runCliBin(['keygen', '--out', keyFile]);
    assert.equal(kg.status, 0, kg.stderr);
    const kgSummary = JSON.parse(kg.stdout);
    const savedKey = JSON.parse(readFileSync(keyFile, 'utf8'));

    // Key file permissions must be 0o600
    const mode = statSync(keyFile).mode & 0o777;
    assert.equal(mode, 0o600, `Expected 0o600, got 0o${mode.toString(8)}`);

    // Stdout and stderr must NEVER contain private keys
    assert.ok(!kg.stdout.includes(savedKey.ed25519PrivateKey));
    assert.ok(!kg.stdout.includes(savedKey.mlDsa65SecretKey));
    assert.ok(!kg.stderr.includes(savedKey.ed25519PrivateKey));
    assert.ok(!kg.stderr.includes(savedKey.mlDsa65SecretKey));
    assert.equal(kgSummary.did, savedKey.did);
    assert.equal(kgSummary.fingerprint, savedKey.fingerprint);
    assert.deepEqual(toPublisherPublicSummary(savedKey).fingerprint, kgSummary.fingerprint);

    // Refuses overwrite without --force
    const kgOverwrite = runCliBin(['keygen', '--out', keyFile]);
    assert.equal(kgOverwrite.status, 1);
    assert.match(kgOverwrite.stderr, /--force/);

    // 2. sign-plugin
    mkdirSync(join(pluginDir, 'dist'), { recursive: true });
    writeFileSync(
      join(pluginDir, 'manifest.json'),
      JSON.stringify({
        name: 'demo-applin',
        version: '1.0.0',
        entry: 'dist/plugin-entry.js',
        engines: { portaless: '>=1.3.0' },
        requestedCapabilities: [{ id: 'content:read', reason: 'Reads pages for demo' }],
        runtime: 'javascript',
      }),
    );
    writeFileSync(join(pluginDir, 'dist/plugin-entry.js'), 'export default () => ({ ok: true });\n');

    const sp = runCliBin(['sign-plugin', '--dir', pluginDir, '--key', keyFile, '--out', sigFile]);
    assert.equal(sp.status, 0, sp.stderr);
    const spOut = JSON.parse(sp.stdout);
    assert.equal(spOut.ok, true);
    assert.equal(spOut.filesCount, 2);

    // 3. verify plugin-signature.json
    const vp = runCliBin(['verify', '--file', sigFile, '--fingerprint', savedKey.fingerprint]);
    assert.equal(vp.status, 0, vp.stdout + vp.stderr);
    assert.equal(JSON.parse(vp.stdout).ok, true);

    // 4. sign-index
    const signedPlugin = JSON.parse(readFileSync(sigFile, 'utf8'));
    writeFileSync(
      draftFile,
      JSON.stringify({
        repoId: 'demo-store',
        name: 'Demo Applins Store',
        applins: [
          {
            id: 'demo-applin',
            name: 'Demo Applin',
            version: '1.0.0',
            category: 'tools',
            summary: 'A signed demo Applin',
            capabilities: ['content:read'],
            egress: 'none',
            downloadUrl: 'https://downloads.example.org/demo-applin-1.0.0.tgz',
            signature: signedPlugin,
          },
        ],
      }),
    );

    const si = runCliBin(['sign-index', '--input', draftFile, '--key', keyFile, '--out', indexFile]);
    assert.equal(si.status, 0, si.stderr);
    const siOut = JSON.parse(si.stdout);
    assert.equal(siOut.ok, true);
    assert.equal(siOut.entriesCount, 1);

    // 5. verify index.json
    const vi = runCliBin(['verify', '--file', indexFile, '--fingerprint', savedKey.fingerprint]);
    assert.equal(vi.status, 0, vi.stdout + vi.stderr);
    assert.equal(JSON.parse(vi.stdout).ok, true);

    // 6. verify tampered index fails with exit 1
    const tamperedIndex = JSON.parse(readFileSync(indexFile, 'utf8'));
    tamperedIndex.name = 'Tampered Store';
    const tamperedFile = join(work, 'tampered-index.json');
    writeFileSync(tamperedFile, JSON.stringify(tamperedIndex));
    const vTampered = runCliBin(['verify', '--file', tamperedFile]);
    assert.equal(vTampered.status, 1);
    assert.equal(JSON.parse(vTampered.stdout).ok, false);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('CLI security (F-1 & F-3): rejects symlink key targets, enforces 0o600 on --force, and rejects missing flag values', () => {
  const work = mkdtempSync(join(tmpdir(), 'portaless-sdk-cli-sec-'));
  try {
    // F-1a: Symlink at outPath must fail closed both without and with --force, leaving target untouched
    const targetFile = join(work, 'external-target.txt');
    const symlinkKey = join(work, 'symlink.key.json');
    writeFileSync(targetFile, 'DO_NOT_OVERWRITE', 'utf8');
    symlinkSync(targetFile, symlinkKey);

    const symNoForce = runCliBin(['keygen', '--out', symlinkKey]);
    assert.equal(symNoForce.status, 1);
    assert.match(symNoForce.stderr, /symlink/i);
    assert.equal(readFileSync(targetFile, 'utf8'), 'DO_NOT_OVERWRITE');

    const symWithForce = runCliBin(['keygen', '--out', symlinkKey, '--force']);
    assert.equal(symWithForce.status, 1);
    assert.match(symWithForce.stderr, /symlink/i);
    assert.equal(readFileSync(targetFile, 'utf8'), 'DO_NOT_OVERWRITE');

    // F-1b: Regular file with 0o644 overwritten with --force must result in 0o600
    const regularKey = join(work, 'existing.key.json');
    writeFileSync(regularKey, '{"old":true}\n', { encoding: 'utf8', mode: 0o644 });
    chmodSync(regularKey, 0o644);
    assert.equal(statSync(regularKey).mode & 0o777, 0o644);

    const forceOk = runCliBin(['keygen', '--out', regularKey, '--force']);
    assert.equal(forceOk.status, 0, forceOk.stderr);
    assert.equal(statSync(regularKey).mode & 0o777, 0o600);

    // F-3: Missing or empty value for value-requiring flags must fail closed with exit 1
    const indexStub = join(work, 'stub.json');
    writeFileSync(indexStub, '{}', 'utf8');

    const missingFp = runCliBin(['verify', '--file', indexStub, '--fingerprint']);
    assert.equal(missingFp.status, 1);
    assert.match(missingFp.stderr, /Missing value for --fingerprint/);

    const emptyFp = runCliBin(['verify', '--file', indexStub, '--fingerprint=']);
    assert.equal(emptyFp.status, 1);
    assert.match(emptyFp.stderr, /Missing value for --fingerprint/);

    const flagAsValue = runCliBin(['verify', '--file', '--fingerprint', 'sha256:abc']);
    assert.equal(flagAsValue.status, 1);
    assert.match(flagAsValue.stderr, /Missing value for --file/);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test('F-24: sign-plugin, sign-index, and signing APIs enforce strict 1..64 char plugin IDs', async () => {
  const work = mkdtempSync(join(tmpdir(), 'portaless-sdk-f24-'));
  try {
    const keyFile = join(work, 'publisher.key.json');
    const kg = runCliBin(['keygen', '--out', keyFile]);
    assert.equal(kg.status, 0, kg.stderr);
    const keys = JSON.parse(readFileSync(keyFile, 'utf8'));

    const id64 = 'p' + 'a'.repeat(63);
    const id65 = 'p' + 'a'.repeat(64);
    assert.equal(id64.length, 64);
    assert.equal(id65.length, 65);

    // 1. 64-char ID succeeds in signPluginV2 and CLI sign-plugin
    const dir64 = join(work, 'plugin-64');
    mkdirSync(dir64, { recursive: true });
    writeFileSync(
      join(dir64, 'manifest.json'),
      JSON.stringify({
        id: id64,
        name: 'Plugin 64',
        version: '1.0.0',
        entry: 'index.js',
        runtime: 'javascript',
        requestedCapabilities: [],
      }),
    );
    writeFileSync(join(dir64, 'index.js'), 'return { ok: true };\n');

    const sig64Path = join(work, 'sig-64.json');
    const sp64 = runCliBin(['sign-plugin', '--dir', dir64, '--key', keyFile, '--out', sig64Path]);
    assert.equal(sp64.status, 0, sp64.stderr);
    const sig64 = JSON.parse(readFileSync(sig64Path, 'utf8'));
    assert.equal(sig64.plugin.id, id64);

    // 2. 65-char ID fails closed in CLI sign-plugin and signPluginV2
    const dir65 = join(work, 'plugin-65');
    mkdirSync(dir65, { recursive: true });
    writeFileSync(
      join(dir65, 'manifest.json'),
      JSON.stringify({
        id: id65,
        name: 'Plugin 65',
        version: '1.0.0',
        entry: 'index.js',
        runtime: 'javascript',
        requestedCapabilities: [],
      }),
    );
    writeFileSync(join(dir65, 'index.js'), 'return { ok: true };\n');

    const sp65 = runCliBin(['sign-plugin', '--dir', dir65, '--key', keyFile, '--out', join(work, 'sig-65.json')]);
    assert.equal(sp65.status, 1);
    assert.match(sp65.stderr, /invalid plugin id/i);

    const spUpper = runCliBin(['sign-plugin', '--dir', dir64, '--id', 'BadUpper', '--key', keyFile, '--out', join(work, 'sig-up.json')]);
    assert.equal(spUpper.status, 1);
    assert.match(spUpper.stderr, /invalid plugin id/i);

    await assert.rejects(
      () =>
        signPluginV2(
          {
            plugin: { id: id65, version: '1.0.0', coreMinVersion: '>=2.4.0', capabilities: [] },
            files: [{ path: 'manifest.json', sha256: 'a'.repeat(64) }],
          },
          keys,
        ),
      /invalid plugin\.id/i,
    );

    // 3. 65-char ID fails closed in CLI sign-index and signApplinsIndexV1
    const badDraft = join(work, 'bad-draft.json');
    writeFileSync(
      badDraft,
      JSON.stringify({
        repoId: 'test-repo',
        name: 'Test Repo',
        applins: [
          {
            id: id65,
            name: 'Too Long',
            version: '1.0.0',
            capabilities: [],
            downloadUrl: 'https://downloads.example.org/p.tgz',
            signature: sig64,
          },
        ],
      }),
    );
    const si65 = runCliBin(['sign-index', '--input', badDraft, '--key', keyFile, '--out', join(work, 'idx-65.json')]);
    assert.equal(si65.status, 1);
    assert.match(si65.stderr, /invalid id/i);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
