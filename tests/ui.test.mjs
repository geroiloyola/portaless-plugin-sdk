import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import {
  PORTALESS_UI_SCHEMA,
  UI_LOCALES,
  UI_TONES,
  UI_TIERS,
  UI_SURFACES,
  UI_SLOT_IDS,
  UI_BLOCK_TYPES,
  UI_FIELD_TYPES,
  UI_ACTION_VARIANTS,
  UI_LIMITS,
  isSafeUiHref,
  isSafeUiFormAction,
  isSafeUiIdentifier,
  validateUiBlocks,
  validateUiSurface,
  resolveUiText,
} from "../dist/ui.js";

// ---------------------------------------------------------------------------
// Zero-deps guard
// ---------------------------------------------------------------------------

test("dist/ui.js contains zero external imports (no node:*, no @noble/*, no require)", () => {
  const uiPath = fileURLToPath(new URL("../dist/ui.js", import.meta.url));
  const source = readFileSync(uiPath, "utf8");

  // Any static/dynamic import or require of any external module fails closed.
  const externalRe =
    /(?:^|[;\n])\s*(?:import|export)\s[^;]*?\bfrom\s*["']([^"']+)["']|(?:^|[;\n])\s*import\s*["']([^"']+)["']|\brequire\s*\(\s*["']([^"']+)["']\s*\)|\bimport\s*\(\s*["']([^"']+)["']\s*\)/g;
  const matches = [...source.matchAll(externalRe)].map((m) => m[1] ?? m[2] ?? m[3] ?? m[4]);
  assert.deepEqual(matches, [], `dist/ui.js must have 0 external imports, found: ${matches}`);

  for (const forbidden of ["node:", "@noble/"]) {
    assert.equal(
      source.includes(forbidden),
      false,
      `dist/ui.js must not reference ${forbidden}`,
    );
  }
});

test("constants match the portaless-ui/v1 contract", () => {
  assert.equal(PORTALESS_UI_SCHEMA, "portaless-ui/v1");
  assert.deepEqual([...UI_LOCALES], ["en", "es", "zh", "pt"]);
  assert.deepEqual([...UI_TONES], ["neutral", "ok", "warn", "err", "trust"]);
  assert.deepEqual([...UI_TIERS], ["both", "simple", "pro"]);
  assert.deepEqual([...UI_SURFACES], ["admin", "slot"]);
  assert.deepEqual([...UI_SLOT_IDS], ["post.meta", "post.footer", "site.trust-bar"]);
  assert.deepEqual([...UI_BLOCK_TYPES], [
    "heading", "callout", "metrics", "badge", "keyValue",
    "table", "disclosure", "form", "actions", "empty",
  ]);
  assert.deepEqual([...UI_FIELD_TYPES], [
    "text", "email", "textarea", "select", "checkbox", "number", "hidden",
  ]);
  assert.deepEqual([...UI_ACTION_VARIANTS], ["primary", "ghost", "danger"]);
  assert.deepEqual(UI_LIMITS, {
    maxBlocksAdmin: 64,
    maxBlocksSlot: 8,
    maxDepth: 3,
    maxStringLength: 1000,
    maxShortTextLength: 160,
    maxMetricsItems: 6,
    maxKeyValueItems: 32,
    maxTableColumns: 6,
    maxTableRows: 100,
    maxFormFields: 20,
    maxSelectOptions: 50,
    maxActions: 4,
    maxActionParamKeys: 32,
    maxActionParamKeyLength: 64,
  });
});

// ---------------------------------------------------------------------------
// isSafeUiHref / isSafeUiIdentifier
// ---------------------------------------------------------------------------

test("isSafeUiHref accepts https URLs and single-/ relative paths", () => {
  assert.equal(isSafeUiHref("https://example.com/path?q=1"), true);
  assert.equal(isSafeUiHref("https://example.com"), true);
  assert.equal(isSafeUiHref("/blog/nota"), true);
  assert.equal(isSafeUiHref("/"), true);
});

test("isSafeUiHref rejects unsafe schemes, credentials, and protocol-relative URLs", () => {
  for (const bad of [
    "http://example.com",
    "javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "vbscript:msgbox(1)",
    "file:///etc/passwd",
    "blob:https://example.com/abc",
    "//evil.com",
    "/\\evil.com",
    "https://user:pass@example.com",
    "https://user@example.com",
    "https://exa mple.com",
    "https://example.com/\ninject",
    "https://example.com/\0null",
    "/path with spaces",
    "relative/path",
    "ftp://example.com",
    "",
    42,
    null,
    undefined,
  ]) {
    assert.equal(isSafeUiHref(bad), false, `expected rejection of ${JSON.stringify(bad)}`);
  }
});

test("isSafeUiIdentifier enforces kebab-case safe identifiers", () => {
  assert.equal(isSafeUiIdentifier("my-plugin"), true);
  assert.equal(isSafeUiIdentifier("a"), true);
  assert.equal(isSafeUiIdentifier("1abc"), true);
  assert.equal(isSafeUiIdentifier("post.meta"), true);
  assert.equal(isSafeUiIdentifier("field_name-2"), true);
  assert.equal(isSafeUiIdentifier("x".repeat(64)), true);
  for (const bad of [
    "",
    "-leading-dash",
    "_leading-underscore",
    ".leading-dot",
    "UpperCase",
    "has spaces",
    "x".repeat(65),
    "with/slash",
    42,
    null,
  ]) {
    assert.equal(isSafeUiIdentifier(bad), false, `expected rejection of ${JSON.stringify(bad)}`);
  }
});

// ---------------------------------------------------------------------------
// Valid real-world surfaces
// ---------------------------------------------------------------------------

test("valid: provenance-audit admin report (metrics + table + disclosure with keyValue, tier pro)", () => {
  const surface = {
    schema: "portaless-ui/v1",
    surface: "admin",
    pluginId: "provenance-audit",
    title: { en: "Provenance audit", es: "Auditoría de procedencia" },
    blocks: [
      { type: "heading", level: 2, text: { en: "Audit report", es: "Informe de auditoría" } },
      {
        type: "metrics",
        items: [
          { label: { en: "Verified", es: "Verificados" }, value: "128", tone: "ok" },
          { label: { en: "Pending", es: "Pendientes" }, value: "3", unit: "items", tone: "warn" },
        ],
      },
      {
        type: "table",
        caption: { en: "Recent signatures" },
        columns: [
          { key: "plugin", label: { en: "Plugin" } },
          { key: "status", label: { en: "Status" } },
          { key: "score", label: { en: "Score" }, numeric: true },
        ],
        rows: [
          { plugin: "reading-badge", status: "ok", score: 98 },
          { plugin: "forms", status: "pending", score: null },
        ],
      },
      {
        type: "disclosure",
        summary: { en: "Technical details", es: "Detalles técnicos" },
        defaultOpen: false,
        blocks: [
          {
            type: "keyValue",
            tier: "pro",
            items: [
              { label: { en: "Algorithm" }, value: "ed25519+ml-dsa-65", mono: true },
              { label: { en: "Fingerprint" }, value: "sha256:abc123", mono: true },
            ],
          },
        ],
      },
      {
        type: "actions",
        items: [
          { label: { en: "Re-run audit" }, variant: "primary", actionId: "rerun-audit", params: { deep: true } },
          { label: { en: "Docs" }, variant: "ghost", href: "https://example.com/docs" },
        ],
      },
    ],
  };
  const result = validateUiSurface(surface);
  assert.deepEqual(result, { valid: true, errors: [] });
});

test("valid: portaless-reading-badge in slot post.meta (badge in 4 locales)", () => {
  const surface = {
    schema: "portaless-ui/v1",
    surface: "slot",
    slot: "post.meta",
    pluginId: "portaless-reading-badge",
    blocks: [
      {
        type: "badge",
        label: { en: "5 min read", es: "5 min de lectura", zh: "阅读需时5分钟", pt: "5 min de leitura" },
        tone: "neutral",
        mono: true,
      },
    ],
  };
  const result = validateUiSurface(surface);
  assert.deepEqual(result, { valid: true, errors: [] });
});

test("valid: portaless-plugin-forms in slot post.footer (honeypot, select, email, textarea)", () => {
  const surface = {
    schema: "portaless-ui/v1",
    surface: "slot",
    slot: "post.footer",
    pluginId: "portaless-plugin-forms",
    blocks: [
      {
        type: "form",
        formId: "contact-form",
        action: "/api/forms/contact",
        fields: [
          { name: "email", type: "email", label: { en: "Email", es: "Correo" }, required: true },
          { name: "topic", type: "select", label: { en: "Topic" }, options: [
            { value: "general", label: { en: "General" } },
            { value: "support", label: { en: "Support" } },
          ] },
          { name: "message", type: "textarea", label: { en: "Message" }, maxLength: 500 },
          { name: "website", type: "hidden", label: { en: "Website" }, honeypot: true },
        ],
        submitLabel: { en: "Send", es: "Enviar" },
        honeypotField: "website",
      },
      {
        type: "empty",
        title: { en: "No forms yet" },
        body: { en: "Be the first to reach out." },
        action: { label: { en: "Refresh" }, href: "/blog" },
      },
    ],
  };
  const result = validateUiSurface(surface);
  assert.deepEqual(result, { valid: true, errors: [] });
});

test("valid: portaless-plugin-forms in admin (metrics + table with rowActions + actions)", () => {
  const surface = {
    schema: "portaless-ui/v1",
    surface: "admin",
    pluginId: "portaless-plugin-forms",
    blocks: [
      {
        type: "metrics",
        items: [
          { label: { en: "Submissions" }, value: "42", tone: "trust" },
          { label: { en: "Spam blocked" }, value: "7", tone: "ok" },
        ],
      },
      {
        type: "table",
        columns: [
          { key: "form", label: { en: "Form" } },
          { key: "count", label: { en: "Count" }, numeric: true },
        ],
        rows: [{ form: "contact", count: 42 }],
        rowActions: [
          { label: { en: "Export" }, variant: "ghost", actionId: "export-form", params: { format: "csv" } },
        ],
      },
      {
        type: "actions",
        items: [
          { label: { en: "New form" }, variant: "primary", actionId: "create-form" },
          { label: { en: "Delete all" }, variant: "danger", actionId: "delete-all" },
        ],
      },
      {
        type: "form",
        formId: "settings-form",
        actionId: "save-settings",
        fields: [
          { name: "notify", type: "checkbox", label: { en: "Notify on new submission" } },
        ],
        submitLabel: { en: "Save" },
      },
    ],
  };
  const result = validateUiSurface(surface);
  assert.deepEqual(result, { valid: true, errors: [] });
});

test("valid: all 10 block types in one admin surface", () => {
  const surface = {
    schema: "portaless-ui/v1",
    surface: "admin",
    blocks: [
      { type: "heading", level: 3, text: "T", subtitle: "S" },
      { type: "callout", tone: "warn", title: "C", body: "B" },
      { type: "metrics", items: [{ label: "L", value: "1" }] },
      { type: "badge", label: "B", tone: "err" },
      { type: "keyValue", items: [{ label: "K", value: "V" }] },
      { type: "table", columns: [{ key: "k", label: "L" }], rows: [{ k: "v" }] },
      { type: "disclosure", summary: "S", blocks: [{ type: "badge", label: "inner" }] },
      {
        type: "form",
        formId: "f",
        actionId: "submit-f",
        fields: [{ name: "n", type: "text", label: "L" }],
        submitLabel: "Go",
      },
      { type: "actions", items: [{ label: "A", href: "/x" }] },
      { type: "empty", title: "T", body: "B" },
    ],
  };
  const result = validateUiSurface(surface);
  assert.deepEqual(result, { valid: true, errors: [] });
});

test("valid: validateUiBlocks with explicit options", () => {
  const ok = validateUiBlocks([{ type: "badge", label: "hi" }], { surface: "slot", slot: "post.footer" });
  assert.deepEqual(ok, { valid: true, errors: [] });
  const custom = validateUiBlocks([{ type: "badge", label: "hi" }], { maxBlocks: 1, maxDepth: 1 });
  assert.deepEqual(custom, { valid: true, errors: [] });
});

// ---------------------------------------------------------------------------
// Fail-closed negatives: surface-level
// ---------------------------------------------------------------------------

test("fail-closed: wrong schema, invalid surface, slot without slot id", () => {
  const base = { schema: "portaless-ui/v1", surface: "admin", blocks: [] };

  const wrongSchema = validateUiSurface({ ...base, schema: "portaless-ui/v2" });
  assert.equal(wrongSchema.valid, false);
  assert.ok(wrongSchema.errors.some((e) => e.includes("schema")));

  const badSurface = validateUiSurface({ ...base, surface: "frontend" });
  assert.equal(badSurface.valid, false);

  const slotNoSlot = validateUiSurface({ schema: "portaless-ui/v1", surface: "slot", blocks: [] });
  assert.equal(slotNoSlot.valid, false);
  assert.ok(slotNoSlot.errors.some((e) => e.includes("slot")));

  const badSlot = validateUiSurface({ schema: "portaless-ui/v1", surface: "slot", slot: "post.header", blocks: [] });
  assert.equal(badSlot.valid, false);

  const adminWithSlot = validateUiSurface({ ...base, slot: "post.meta" });
  assert.equal(adminWithSlot.valid, false);

  const notObject = validateUiSurface("not-an-object");
  assert.equal(notObject.valid, false);

  const missingBlocks = validateUiSurface({ schema: "portaless-ui/v1", surface: "admin" });
  assert.equal(missingBlocks.valid, false);
});

test("fail-closed: unknown keys at surface, block, and inner item level", () => {
  const base = {
    schema: "portaless-ui/v1",
    surface: "admin",
    blocks: [{ type: "badge", label: "hi" }],
  };

  const surfaceExtra = validateUiSurface({ ...base, surprise: true });
  assert.equal(surfaceExtra.valid, false);
  assert.ok(surfaceExtra.errors.some((e) => e.includes("unknown key")));

  const blockExtra = validateUiSurface({
    ...base,
    blocks: [{ type: "badge", label: "hi", extra: 1 }],
  });
  assert.equal(blockExtra.valid, false);
  assert.ok(blockExtra.errors.some((e) => e.includes("unknown key")));

  const itemExtra = validateUiSurface({
    ...base,
    blocks: [{ type: "metrics", items: [{ label: "L", value: "1", bogus: true }] }],
  });
  assert.equal(itemExtra.valid, false);
  assert.ok(itemExtra.errors.some((e) => e.includes("unknown key")));
});

test("fail-closed: prototype pollution keys via JSON.parse", () => {
  for (const evilKey of ["__proto__", "constructor", "prototype"]) {
    const surfacePolluted = JSON.parse(
      `{"schema":"portaless-ui/v1","surface":"admin","blocks":[{"type":"badge","label":"hi"}],"${evilKey}":{"polluted":true}}`,
    );
    const r1 = validateUiSurface(surfacePolluted);
    assert.equal(r1.valid, false, `surface-level ${evilKey} must be rejected`);
    assert.ok(r1.errors.some((e) => e.includes("prototype-pollution")));

    const blockPolluted = JSON.parse(
      `{"schema":"portaless-ui/v1","surface":"admin","blocks":[{"type":"badge","label":"hi","${evilKey}":{"polluted":true}}]}`,
    );
    const r2 = validateUiSurface(blockPolluted);
    assert.equal(r2.valid, false, `block-level ${evilKey} must be rejected`);
    assert.ok(r2.errors.some((e) => e.includes("prototype-pollution")));

    const itemPolluted = JSON.parse(
      `{"schema":"portaless-ui/v1","surface":"admin","blocks":[{"type":"metrics","items":[{"label":"L","value":"1","${evilKey}":1}]}]}`,
    );
    const r3 = validateUiSurface(itemPolluted);
    assert.equal(r3.valid, false, `item-level ${evilKey} must be rejected`);
  }

  // Object.create(null) maps must not smuggle polluted prototypes either.
  const nullProto = Object.create(null);
  nullProto.schema = "portaless-ui/v1";
  nullProto.surface = "admin";
  nullProto.blocks = [];
  assert.equal(validateUiSurface(nullProto).valid, true);

  const weirdProto = Object.create({ inherited: 1 });
  weirdProto.schema = "portaless-ui/v1";
  weirdProto.surface = "admin";
  weirdProto.blocks = [];
  assert.equal(validateUiSurface(weirdProto).valid, false);
});

test("fail-closed: depth > 3 in nested disclosures; block count limits", () => {
  const nest = (depth) => {
    let block = { type: "badge", label: "core" };
    for (let i = 0; i < depth; i++) {
      block = { type: "disclosure", summary: `level-${i}`, blocks: [block] };
    }
    return block;
  };

  // 3 nested disclosures: valid.
  const okDepth = validateUiSurface({
    schema: "portaless-ui/v1",
    surface: "admin",
    blocks: [nest(3)],
  });
  assert.deepEqual(okDepth, { valid: true, errors: [] });

  // 4 nested disclosures: rejected.
  const badDepth = validateUiSurface({
    schema: "portaless-ui/v1",
    surface: "admin",
    blocks: [nest(4)],
  });
  assert.equal(badDepth.valid, false);
  assert.ok(badDepth.errors.some((e) => e.includes("max depth")));

  // 65 blocks in admin: rejected (max 64).
  const manyAdmin = validateUiSurface({
    schema: "portaless-ui/v1",
    surface: "admin",
    blocks: Array.from({ length: 65 }, () => ({ type: "badge", label: "x" })),
  });
  assert.equal(manyAdmin.valid, false);

  // 64 blocks in admin: valid.
  const exactAdmin = validateUiSurface({
    schema: "portaless-ui/v1",
    surface: "admin",
    blocks: Array.from({ length: 64 }, () => ({ type: "badge", label: "x" })),
  });
  assert.equal(exactAdmin.valid, true);

  // 9 blocks in slot: rejected (max 8).
  const manySlot = validateUiSurface({
    schema: "portaless-ui/v1",
    surface: "slot",
    slot: "post.footer",
    blocks: Array.from({ length: 9 }, () => ({ type: "badge", label: "x" })),
  });
  assert.equal(manySlot.valid, false);

  // 8 blocks in slot: valid.
  const exactSlot = validateUiSurface({
    schema: "portaless-ui/v1",
    surface: "slot",
    slot: "post.footer",
    blocks: Array.from({ length: 8 }, () => ({ type: "badge", label: "x" })),
  });
  assert.equal(exactSlot.valid, true);
});

test("fail-closed: table and form forbidden in slot post.meta", () => {
  const withTable = validateUiSurface({
    schema: "portaless-ui/v1",
    surface: "slot",
    slot: "post.meta",
    blocks: [{ type: "table", columns: [{ key: "k", label: "L" }], rows: [] }],
  });
  assert.equal(withTable.valid, false);
  assert.ok(withTable.errors.some((e) => e.includes("post.meta")));

  const withForm = validateUiSurface({
    schema: "portaless-ui/v1",
    surface: "slot",
    slot: "post.meta",
    blocks: [{
      type: "form",
      formId: "f",
      action: "/x",
      fields: [{ name: "n", type: "text", label: "L" }],
      submitLabel: "Go",
    }],
  });
  assert.equal(withForm.valid, false);
  assert.ok(withForm.errors.some((e) => e.includes("post.meta")));

  // Same blocks are fine in post.footer.
  const footerTable = validateUiSurface({
    schema: "portaless-ui/v1",
    surface: "slot",
    slot: "post.footer",
    blocks: [{ type: "table", columns: [{ key: "k", label: "L" }], rows: [] }],
  });
  assert.equal(footerTable.valid, true);
});

test("fail-closed: actionId forbidden in slot surfaces (actions, empty.action, form, rowActions)", () => {
  const slotBase = { schema: "portaless-ui/v1", surface: "slot", slot: "post.footer" };

  const actionsWithId = validateUiSurface({
    ...slotBase,
    blocks: [{ type: "actions", items: [{ label: "A", actionId: "admin-only" }] }],
  });
  assert.equal(actionsWithId.valid, false);
  assert.ok(actionsWithId.errors.some((e) => e.includes("actionId")));

  const emptyWithId = validateUiSurface({
    ...slotBase,
    blocks: [{ type: "empty", title: "T", body: "B", action: { label: "A", actionId: "admin-only" } }],
  });
  assert.equal(emptyWithId.valid, false);

  const formWithId = validateUiSurface({
    ...slotBase,
    blocks: [{
      type: "form",
      formId: "f",
      actionId: "admin-only",
      fields: [{ name: "n", type: "text", label: "L" }],
      submitLabel: "Go",
    }],
  });
  assert.equal(formWithId.valid, false);
  assert.ok(formWithId.errors.some((e) => e.includes("actionId")));

  const rowActionsWithId = validateUiSurface({
    ...slotBase,
    blocks: [{
      type: "table",
      columns: [{ key: "k", label: "L" }],
      rows: [],
      rowActions: [{ label: "A", actionId: "admin-only" }],
    }],
  });
  assert.equal(rowActionsWithId.valid, false);

  // href-only actions in slot: valid.
  const hrefOnly = validateUiSurface({
    ...slotBase,
    blocks: [{ type: "actions", items: [{ label: "A", href: "/ok" }] }],
  });
  assert.equal(hrefOnly.valid, true);
});

test("fail-closed: unsafe hrefs and form actions", () => {
  const badHrefs = [
    "javascript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "http://example.com",
    "//evil.com",
    "/\\evil.com",
    "https://user:pass@example.com",
  ];
  for (const href of badHrefs) {
    const r = validateUiSurface({
      schema: "portaless-ui/v1",
      surface: "admin",
      blocks: [{ type: "actions", items: [{ label: "A", href }] }],
    });
    assert.equal(r.valid, false, `expected rejection of href ${JSON.stringify(href)}`);

    const rForm = validateUiSurface({
      schema: "portaless-ui/v1",
      surface: "admin",
      blocks: [{
        type: "form",
        formId: "f",
        action: href,
        fields: [{ name: "n", type: "text", label: "L" }],
        submitLabel: "Go",
      }],
    });
    assert.equal(rForm.valid, false, `expected rejection of form action ${JSON.stringify(href)}`);
  }
});

test("fail-closed: UiActionItem with both or neither of actionId/href", () => {
  const both = validateUiSurface({
    schema: "portaless-ui/v1",
    surface: "admin",
    blocks: [{ type: "actions", items: [{ label: "A", actionId: "x", href: "/y" }] }],
  });
  assert.equal(both.valid, false);
  assert.ok(both.errors.some((e) => e.includes("exactly one")));

  const neither = validateUiSurface({
    schema: "portaless-ui/v1",
    surface: "admin",
    blocks: [{ type: "actions", items: [{ label: "A" }] }],
  });
  assert.equal(neither.valid, false);
  assert.ok(neither.errors.some((e) => e.includes("required")));

  const formBoth = validateUiSurface({
    schema: "portaless-ui/v1",
    surface: "admin",
    blocks: [{
      type: "form",
      formId: "f",
      actionId: "x",
      action: "/y",
      fields: [{ name: "n", type: "text", label: "L" }],
      submitLabel: "Go",
    }],
  });
  assert.equal(formBoth.valid, false);

  const formNeither = validateUiSurface({
    schema: "portaless-ui/v1",
    surface: "admin",
    blocks: [{
      type: "form",
      formId: "f",
      fields: [{ name: "n", type: "text", label: "L" }],
      submitLabel: "Go",
    }],
  });
  assert.equal(formNeither.valid, false);
});

test("fail-closed F-19: action params enforce key count, key length and string length bounds", () => {
  const surfaceWithParams = (params) => ({
    schema: "portaless-ui/v1",
    surface: "admin",
    blocks: [{ type: "actions", items: [{ label: "Run", actionId: "run", params }] }],
  });

  // Valid: exactly maxActionParamKeys keys, mixed types, string at maxStringLength.
  const atLimit = {};
  for (let i = 0; i < UI_LIMITS.maxActionParamKeys - 4; i++) atLimit[`k${i}`] = "v";
  atLimit.note = "x".repeat(UI_LIMITS.maxStringLength);
  atLimit.count = 42;
  atLimit.ratio = 0.5;
  atLimit.flag = true;
  assert.equal(Object.keys(atLimit).length, UI_LIMITS.maxActionParamKeys);
  const valid = validateUiSurface(surfaceWithParams(atLimit));
  assert.deepEqual(valid, { valid: true, errors: [] });

  // Valid: non-identifier keys are tolerated up to maxActionParamKeyLength (compat valve).
  const compatKey = "K".repeat(UI_LIMITS.maxActionParamKeyLength);
  const compat = validateUiSurface(surfaceWithParams({ [compatKey]: "v", slug: "pro" }));
  assert.deepEqual(compat, { valid: true, errors: [] });

  // Invalid: one key over the count limit (33 > 32).
  const overByOne = { ...atLimit, extra: "v" };
  const tooMany = validateUiSurface(surfaceWithParams(overByOne));
  assert.equal(tooMany.valid, false);
  assert.ok(tooMany.errors.some((e) => e.includes(`max param keys ${UI_LIMITS.maxActionParamKeys}`)));

  // Invalid: 50 keys.
  const fifty = {};
  for (let i = 0; i < 50; i++) fifty[`k${i}`] = "v";
  const fiftyResult = validateUiSurface(surfaceWithParams(fifty));
  assert.equal(fiftyResult.valid, false);
  assert.ok(fiftyResult.errors.some((e) => e.includes("max param keys")));

  // Invalid: 5000 keys (~1 MB payload attempt) — fail-closed with a single
  // bounded error, no per-key error flooding.
  const fiveThousand = {};
  for (let i = 0; i < 5000; i++) fiveThousand[`k${i}`] = "x".repeat(200);
  const hugeResult = validateUiSurface(surfaceWithParams(fiveThousand));
  assert.equal(hugeResult.valid, false);
  assert.equal(hugeResult.errors.length, 1);
  assert.ok(hugeResult.errors[0].includes("max param keys"));

  // Invalid: string value over maxStringLength (1001 > 1000), incl. ~1 MB string.
  const longString = validateUiSurface(
    surfaceWithParams({ note: "x".repeat(UI_LIMITS.maxStringLength + 1) }),
  );
  assert.equal(longString.valid, false);
  assert.ok(longString.errors.some((e) => e.includes(`exceeds max length ${UI_LIMITS.maxStringLength}`)));

  const megabyteString = validateUiSurface(surfaceWithParams({ blob: "y".repeat(1024 * 1024) }));
  assert.equal(megabyteString.valid, false);
  assert.ok(megabyteString.errors.some((e) => e.includes("exceeds max length")));

  // Invalid: non-identifier key over maxActionParamKeyLength (65 > 64).
  const longKey = "K".repeat(UI_LIMITS.maxActionParamKeyLength + 1);
  const longKeyResult = validateUiSurface(surfaceWithParams({ [longKey]: "v" }));
  assert.equal(longKeyResult.valid, false);
  assert.ok(longKeyResult.errors.some((e) => e.includes("safe identifier")));
  // The error message itself stays bounded even for very long keys.
  const veryLongKey = "Z".repeat(100000);
  const veryLongKeyResult = validateUiSurface(surfaceWithParams({ [veryLongKey]: "v" }));
  assert.equal(veryLongKeyResult.valid, false);
  assert.ok(veryLongKeyResult.errors.every((e) => e.length < 256));

  // Invalid: same bounds apply to table rowActions params.
  const rowActionsTooMany = validateUiSurface({
    schema: "portaless-ui/v1",
    surface: "admin",
    blocks: [
      {
        type: "table",
        columns: [{ key: "slug", label: "Slug" }],
        rows: [{ slug: "a" }],
        rowActions: [{ label: "Inspect", actionId: "inspect", params: fifty }],
      },
    ],
  });
  assert.equal(rowActionsTooMany.valid, false);
  assert.ok(rowActionsTooMany.errors.some((e) => e.includes("max param keys")));
});

test("fail-closed: select without options, duplicate names/keys, bad heading level, bad tone, empty locale map", () => {
  const adminBase = { schema: "portaless-ui/v1", surface: "admin" };

  // select without options
  const noOptions = validateUiSurface({
    ...adminBase,
    blocks: [{
      type: "form",
      formId: "f",
      actionId: "a",
      fields: [{ name: "s", type: "select", label: "L" }],
      submitLabel: "Go",
    }],
  });
  assert.equal(noOptions.valid, false);
  assert.ok(noOptions.errors.some((e) => e.includes("options")));

  // select with empty options
  const emptyOptions = validateUiSurface({
    ...adminBase,
    blocks: [{
      type: "form",
      formId: "f",
      actionId: "a",
      fields: [{ name: "s", type: "select", label: "L", options: [] }],
      submitLabel: "Go",
    }],
  });
  assert.equal(emptyOptions.valid, false);

  // duplicate field.name
  const dupField = validateUiSurface({
    ...adminBase,
    blocks: [{
      type: "form",
      formId: "f",
      actionId: "a",
      fields: [
        { name: "n", type: "text", label: "L" },
        { name: "n", type: "email", label: "L2" },
      ],
      submitLabel: "Go",
    }],
  });
  assert.equal(dupField.valid, false);
  assert.ok(dupField.errors.some((e) => e.includes("duplicate field name")));

  // duplicate column.key
  const dupCol = validateUiSurface({
    ...adminBase,
    blocks: [{
      type: "table",
      columns: [
        { key: "k", label: "L" },
        { key: "k", label: "L2" },
      ],
      rows: [],
    }],
  });
  assert.equal(dupCol.valid, false);
  assert.ok(dupCol.errors.some((e) => e.includes("duplicate column key")));

  // row with unknown column key
  const unknownCol = validateUiSurface({
    ...adminBase,
    blocks: [{
      type: "table",
      columns: [{ key: "k", label: "L" }],
      rows: [{ other: "v" }],
    }],
  });
  assert.equal(unknownCol.valid, false);
  assert.ok(unknownCol.errors.some((e) => e.includes("unknown column key")));

  // heading.level 1
  const badLevel = validateUiSurface({
    ...adminBase,
    blocks: [{ type: "heading", level: 1, text: "T" }],
  });
  assert.equal(badLevel.valid, false);
  assert.ok(badLevel.errors.some((e) => e.includes("level")));

  // invalid tone
  const badTone = validateUiSurface({
    ...adminBase,
    blocks: [{ type: "callout", tone: "flashy", body: "B" }],
  });
  assert.equal(badTone.valid, false);
  assert.ok(badTone.errors.some((e) => e.includes("tone")));

  // empty localized map
  const emptyMap = validateUiSurface({
    ...adminBase,
    blocks: [{ type: "badge", label: {} }],
  });
  assert.equal(emptyMap.valid, false);
  assert.ok(emptyMap.errors.some((e) => e.includes("empty")));

  // unknown locale key
  const badLocale = validateUiSurface({
    ...adminBase,
    blocks: [{ type: "badge", label: { fr: "bonjour" } }],
  });
  assert.equal(badLocale.valid, false);
  assert.ok(badLocale.errors.some((e) => e.includes("locale")));

  // invalid block type
  const badType = validateUiSurface({
    ...adminBase,
    blocks: [{ type: "marquee", text: "x" }],
  });
  assert.equal(badType.valid, false);

  // invalid tier
  const badTier = validateUiSurface({
    ...adminBase,
    blocks: [{ type: "badge", label: "x", tier: "premium" }],
  });
  assert.equal(badTier.valid, false);

  // NUL byte in text
  const nulText = validateUiSurface({
    ...adminBase,
    blocks: [{ type: "badge", label: "bad\0byte" }],
  });
  assert.equal(nulText.valid, false);
  assert.ok(nulText.errors.some((e) => e.includes("NUL")));

  // over-long short text (161 chars in a label)
  const longLabel = validateUiSurface({
    ...adminBase,
    blocks: [{ type: "badge", label: "x".repeat(161) }],
  });
  assert.equal(longLabel.valid, false);

  // over-long body (1001 chars)
  const longBody = validateUiSurface({
    ...adminBase,
    blocks: [{ type: "callout", tone: "neutral", body: "x".repeat(1001) }],
  });
  assert.equal(longBody.valid, false);

  // array limits: metrics > 6, keyValue > 32, table columns > 6, rows > 100,
  // form fields > 20, select options > 50, actions > 4
  const tooManyMetrics = validateUiSurface({
    ...adminBase,
    blocks: [{ type: "metrics", items: Array.from({ length: 7 }, (_, i) => ({ label: `L${i}`, value: "1" })) }],
  });
  assert.equal(tooManyMetrics.valid, false);

  const tooManyKv = validateUiSurface({
    ...adminBase,
    blocks: [{ type: "keyValue", items: Array.from({ length: 33 }, (_, i) => ({ label: `L${i}`, value: "1" })) }],
  });
  assert.equal(tooManyKv.valid, false);

  const tooManyCols = validateUiSurface({
    ...adminBase,
    blocks: [{
      type: "table",
      columns: Array.from({ length: 7 }, (_, i) => ({ key: `k${i}`, label: "L" })),
      rows: [],
    }],
  });
  assert.equal(tooManyCols.valid, false);

  const tooManyRows = validateUiSurface({
    ...adminBase,
    blocks: [{
      type: "table",
      columns: [{ key: "k", label: "L" }],
      rows: Array.from({ length: 101 }, () => ({ k: "v" })),
    }],
  });
  assert.equal(tooManyRows.valid, false);

  const tooManyFields = validateUiSurface({
    ...adminBase,
    blocks: [{
      type: "form",
      formId: "f",
      actionId: "a",
      fields: Array.from({ length: 21 }, (_, i) => ({ name: `f${i}`, type: "text", label: "L" })),
      submitLabel: "Go",
    }],
  });
  assert.equal(tooManyFields.valid, false);

  const tooManyOptions = validateUiSurface({
    ...adminBase,
    blocks: [{
      type: "form",
      formId: "f",
      actionId: "a",
      fields: [{
        name: "s",
        type: "select",
        label: "L",
        options: Array.from({ length: 51 }, (_, i) => ({ value: `v${i}`, label: "L" })),
      }],
      submitLabel: "Go",
    }],
  });
  assert.equal(tooManyOptions.valid, false);

  const tooManyActions = validateUiSurface({
    ...adminBase,
    blocks: [{
      type: "actions",
      items: Array.from({ length: 5 }, (_, i) => ({ label: `A${i}`, href: "/x" })),
    }],
  });
  assert.equal(tooManyActions.valid, false);

  // unsafe identifiers
  const badPluginId = validateUiSurface({
    schema: "portaless-ui/v1",
    surface: "admin",
    pluginId: "Bad_ID!",
    blocks: [],
  });
  assert.equal(badPluginId.valid, false);

  const badActionId = validateUiSurface({
    ...adminBase,
    blocks: [{ type: "actions", items: [{ label: "A", actionId: "NOT SAFE" }] }],
  });
  assert.equal(badActionId.valid, false);

  // options on a non-select field
  const optionsOnText = validateUiSurface({
    ...adminBase,
    blocks: [{
      type: "form",
      formId: "f",
      actionId: "a",
      fields: [{ name: "t", type: "text", label: "L", options: [{ value: "v", label: "L" }] }],
      submitLabel: "Go",
    }],
  });
  assert.equal(optionsOnText.valid, false);
});

// ---------------------------------------------------------------------------
// resolveUiText
// ---------------------------------------------------------------------------

test("resolveUiText: plain strings pass through; locale fallback pt -> en -> es", () => {
  assert.equal(resolveUiText("plain"), "plain");
  assert.equal(resolveUiText({ en: "Hello", es: "Hola" }, "es"), "Hola");
  assert.equal(resolveUiText({ en: "Hello", es: "Hola" }, "pt"), "Hello");
  assert.equal(resolveUiText({ es: "Hola", zh: "你好" }, "pt"), "Hola");
  assert.equal(resolveUiText({ zh: "你好" }, "pt"), "你好");
  assert.equal(resolveUiText({ pt: "Olá" }), "Olá");
  assert.equal(resolveUiText({}), "");
  assert.equal(resolveUiText({ en: "Hello" }, "zh"), "Hello");
  assert.equal(resolveUiText({ en: "Hello", es: "Hola" }), "Hello");
});

// ---------------------------------------------------------------------------
// F-08: isSafeUiFormAction — fail-closed same-origin default + explicit host allowlist
// ---------------------------------------------------------------------------

test("F-08: isSafeUiFormAction accepts same-origin single-/ relative paths and rejects external URLs by default", () => {
  assert.equal(isSafeUiFormAction("/api/forms/submit"), true);
  assert.equal(isSafeUiFormAction("/api/forms/submit?formId=contact"), true);
  assert.equal(isSafeUiFormAction("/"), true);

  const rejectedByDefault = [
    "https://example.invalid/collect",
    "https://api.trusted.example/hook",
    "http://api.trusted.example/hook",
    "//evil.example/collect",
    "/\\evil.example",
    "javascript:alert(1)",
    "data:text/html,x",
    "/api/forms submit",
    "/api/forms\n/submit",
    "/api/forms\0/submit",
    "",
    "/" + "a".repeat(UI_LIMITS.maxStringLength),
    null,
    123,
  ];
  for (const candidate of rejectedByDefault) {
    assert.equal(
      isSafeUiFormAction(candidate),
      false,
      `expected rejection by default for ${JSON.stringify(candidate)}`,
    );
  }
});

test("F-08: isSafeUiFormAction allows exact allowlisted https host without credentials", () => {
  const allow = ["api.trusted.example"];
  assert.equal(isSafeUiFormAction("https://api.trusted.example/hook", allow), true);
  assert.equal(isSafeUiFormAction("https://API.TRUSTED.EXAMPLE/hook", allow), true);
  assert.equal(isSafeUiFormAction("/api/forms/submit", allow), true);

  // Adversarial bypasses even with allowlist
  assert.equal(isSafeUiFormAction("https://example.invalid/collect", allow), false);
  assert.equal(isSafeUiFormAction("https://evil.api.trusted.example/hook", allow), false);
  assert.equal(isSafeUiFormAction("https://api.trusted.example.evil.com/hook", allow), false);
  assert.equal(isSafeUiFormAction("https://user:pass@api.trusted.example/hook", allow), false);
  assert.equal(isSafeUiFormAction("http://api.trusted.example/hook", allow), false);
  assert.equal(isSafeUiFormAction("//api.trusted.example/hook", allow), false);
});

test("F-08: validateUiSurface enforces isSafeUiFormAction on UiFormBlock while preserving https on UiActionItem.href", () => {
  const makeFormSurface = (action) => ({
    schema: "portaless-ui/v1",
    surface: "slot",
    slot: "post.footer",
    pluginId: "portaless-plugin-forms",
    blocks: [
      {
        type: "form",
        formId: "contact",
        action,
        fields: [{ name: "email", type: "email", label: "Email", required: true }],
        submitLabel: "Send",
      },
    ],
  });

  // Positive: same-origin relative path
  const okRelative = validateUiSurface(makeFormSurface("/api/forms/submit"));
  assert.equal(okRelative.valid, true, JSON.stringify(okRelative.errors));

  // Adversarial: external URL without allowedFormActionHosts fails closed
  const badExternal = validateUiSurface(makeFormSurface("https://example.invalid/collect"));
  assert.equal(badExternal.valid, false);
  assert.ok(badExternal.errors.some((e) => e.includes(".action")));

  // Adversarial: protocol-relative, javascript:, backslash fail closed
  for (const evil of ["//evil.example/collect", "javascript:alert(1)", "/\\evil.example"]) {
    const res = validateUiSurface(makeFormSurface(evil));
    assert.equal(res.valid, false, `expected rejection of ${evil}`);
  }

  // Positive with explicit allowlist from network:fetch grant
  const okAllowed = validateUiSurface(makeFormSurface("https://api.trusted.example/hook"), {
    allowedFormActionHosts: ["api.trusted.example"],
  });
  assert.equal(okAllowed.valid, true, JSON.stringify(okAllowed.errors));

  // Adversarial: non-allowlisted host still fails when allowlist is provided
  const badOtherHost = validateUiSurface(makeFormSurface("https://example.invalid/collect"), {
    allowedFormActionHosts: ["api.trusted.example"],
  });
  assert.equal(badOtherHost.valid, false);

  // Control: navigation links (UiActionItem.href) still accept safe https://
  const okNav = validateUiSurface({
    schema: "portaless-ui/v1",
    surface: "slot",
    slot: "post.footer",
    pluginId: "portaless-ecom-offer",
    blocks: [
      {
        type: "actions",
        items: [{ label: "External link", href: "https://example.org/docs" }],
      },
    ],
  });
  assert.equal(okNav.valid, true, JSON.stringify(okNav.errors));
});
