import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  capabilityRegistry,
  listCapabilitiesByCategory,
  validateManifest,
  PLUGIN_CAPABILITY_IDS,
  PLUGIN_ID_RE,
  isValidPluginId,
  isSafeUiIdentifier,
  isSafeUiFormAction,
} from '../dist/index.js';

test('capabilityRegistry exposes 17 capabilities and 13 requestable plugin capability IDs', () => {
  assert.equal(Object.keys(capabilityRegistry).length, 17);
  assert.equal(PLUGIN_CAPABILITY_IDS.length, 13);
  assert.ok(PLUGIN_CAPABILITY_IDS.includes('site:identity:read'));
  assert.equal(capabilityRegistry['site:identity:read'].risk, 'bajo');
  const byCategory = listCapabilitiesByCategory();
  assert.equal(typeof byCategory, 'object');
  assert.ok(Object.keys(byCategory).length > 0);
});

test('validateManifest accepts valid manifests and rejects network:fetch without allowedHosts', () => {
  const ok = validateManifest({
    name: 'example-plugin',
    version: '1.0.0',
    entry: 'index.js',
    requestedCapabilities: [{ id: 'content:read', reason: 'reads site pages' }],
    runtime: 'javascript',
  });
  assert.equal(ok.valid, true, JSON.stringify(ok.errors));

  const bad = validateManifest({
    name: 'example-plugin',
    version: '1.0.0',
    entry: 'index.js',
    requestedCapabilities: [{ id: 'network:fetch', reason: 'missing allowedHosts' }],
    runtime: 'javascript',
  });
  assert.equal(bad.valid, false);
  assert.ok(bad.errors.length > 0);
});

test('F-24: canonical plugin ID enforces strict 1..64 char limit matching isSafeUiIdentifier', () => {
  const id64 = 'a' + 'b'.repeat(63);
  const id65 = 'a' + 'b'.repeat(64);
  assert.equal(id64.length, 64);
  assert.equal(id65.length, 65);
  assert.equal(PLUGIN_ID_RE.test(id64), true);
  assert.equal(PLUGIN_ID_RE.test(id65), false);
  assert.equal(isValidPluginId(id64), true);
  assert.equal(isValidPluginId(id65), false);
  assert.equal(isSafeUiIdentifier(id64), true);
  assert.equal(isSafeUiIdentifier(id65), false);

  const ok64 = validateManifest({
    id: id64,
    name: 'Human Display Name',
    version: '1.0.0',
    entry: 'index.js',
    requestedCapabilities: [],
    runtime: 'javascript',
  });
  assert.equal(ok64.valid, true, JSON.stringify(ok64.errors));

  const fail65 = validateManifest({
    id: id65,
    name: 'Human Display Name',
    version: '1.0.0',
    entry: 'index.js',
    requestedCapabilities: [],
    runtime: 'javascript',
  });
  assert.equal(fail65.valid, false);
  assert.ok(fail65.errors.some((e) => e.includes('"id"')));

  const failUpper = validateManifest({
    id: 'UpperCase-Plugin',
    name: 'Human Display Name',
    version: '1.0.0',
    entry: 'index.js',
    requestedCapabilities: [],
    runtime: 'javascript',
  });
  assert.equal(failUpper.valid, false);

  const failFallback65 = validateManifest({
    name: id65,
    version: '1.0.0',
    entry: 'index.js',
    requestedCapabilities: [],
    runtime: 'javascript',
  });
  assert.equal(failFallback65.valid, false);

  assert.equal(typeof isSafeUiFormAction, 'function');
});
