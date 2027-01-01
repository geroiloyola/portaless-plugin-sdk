/**
 * `portaless-ui/v1` — declarative UI contract for Portaless plugins (Applins).
 *
 * Zero external dependencies, zero `node:*` imports, 100% pure: this module is
 * safe to load in the Portaless core, in Cloudflare Workers, browsers, Deno,
 * and Node.js, and it never pulls in `@noble/post-quantum` or any other
 * runtime dependency.
 *
 * A plugin declares its admin panels and public slots as plain JSON
 * (`UiSurface`); the host validates them fail-closed with `validateUiSurface`
 * before rendering anything. Unknown keys, prototype-pollution keys, unsafe
 * URLs, and over-limit structures are rejected.
 *
 * Licensed under MIT.
 */

// ---------------------------------------------------------------------------
// Constants and fail-closed limits
// ---------------------------------------------------------------------------

export const PORTALESS_UI_SCHEMA = "portaless-ui/v1";

export const UI_LOCALES = ["en", "es", "zh", "pt"] as const;
export const UI_TONES = ["neutral", "ok", "warn", "err", "trust"] as const;
export const UI_TIERS = ["both", "simple", "pro"] as const;
export const UI_SURFACES = ["admin", "slot"] as const;
export const UI_SLOT_IDS = ["post.meta", "post.footer", "site.trust-bar"] as const;
export const UI_BLOCK_TYPES = [
  "heading",
  "callout",
  "metrics",
  "badge",
  "keyValue",
  "table",
  "disclosure",
  "form",
  "actions",
  "empty",
] as const;
export const UI_FIELD_TYPES = [
  "text",
  "email",
  "textarea",
  "select",
  "checkbox",
  "number",
  "hidden",
] as const;
export const UI_ACTION_VARIANTS = ["primary", "ghost", "danger"] as const;

export const UI_LIMITS = {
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
} as const;

// ---------------------------------------------------------------------------
// Types (the 10 MVP blocks)
// ---------------------------------------------------------------------------

export type UiLocale = (typeof UI_LOCALES)[number];
export type UiTone = (typeof UI_TONES)[number];
export type UiTier = (typeof UI_TIERS)[number];
export type UiSurfaceKind = (typeof UI_SURFACES)[number];
export type UiSlotId = (typeof UI_SLOT_IDS)[number];
export type UiBlockType = (typeof UI_BLOCK_TYPES)[number];
export type UiFieldType = (typeof UI_FIELD_TYPES)[number];
export type UiActionVariant = (typeof UI_ACTION_VARIANTS)[number];

export type UiLocalizedText = string | Partial<Record<UiLocale, string>>;

export type UiActionParams = Record<string, string | number | boolean>;

export interface UiActionItem {
  label: UiLocalizedText;
  variant?: UiActionVariant;
  /** Admin-dispatched action identifier. Exactly one of `actionId` / `href`. */
  actionId?: string;
  params?: UiActionParams;
  /** Safe https:// URL or single-/ relative path. Exactly one of `actionId` / `href`. */
  href?: string;
}

export interface UiFieldOption {
  value: string;
  label: UiLocalizedText;
}

export interface UiFieldSchema {
  name: string;
  type: UiFieldType;
  label: UiLocalizedText;
  required?: boolean;
  maxLength?: number;
  placeholder?: UiLocalizedText;
  /** Required and non-empty when `type === "select"`; forbidden otherwise. */
  options?: UiFieldOption[];
  honeypot?: boolean;
}

export interface UiHeadingBlock {
  type: "heading";
  level: 2 | 3;
  text: UiLocalizedText;
  subtitle?: UiLocalizedText;
  tier?: UiTier;
}

export interface UiCalloutBlock {
  type: "callout";
  tone: UiTone;
  title?: UiLocalizedText;
  body: UiLocalizedText;
  tier?: UiTier;
}

export interface UiMetricsBlock {
  type: "metrics";
  items: Array<{
    label: UiLocalizedText;
    value: string;
    unit?: string;
    tone?: UiTone;
  }>;
  tier?: UiTier;
}

export interface UiBadgeBlock {
  type: "badge";
  label: UiLocalizedText;
  tone?: UiTone;
  mono?: boolean;
  tier?: UiTier;
}

export interface UiKeyValueBlock {
  type: "keyValue";
  items: Array<{
    label: UiLocalizedText;
    value: string;
    mono?: boolean;
  }>;
  tier?: UiTier;
}

export interface UiTableBlock {
  type: "table";
  caption?: UiLocalizedText;
  columns: Array<{
    key: string;
    label: UiLocalizedText;
    mono?: boolean;
    numeric?: boolean;
  }>;
  rows: Array<Record<string, string | number | boolean | null>>;
  rowActions?: UiActionItem[];
  tier?: UiTier;
}

export interface UiDisclosureBlock {
  type: "disclosure";
  summary: UiLocalizedText;
  blocks: UiBlock[];
  defaultOpen?: boolean;
  tier?: UiTier;
}

export interface UiFormBlock {
  type: "form";
  formId: string;
  /** Admin-dispatched form handler. Exactly one of `actionId` / `action`. */
  actionId?: string;
  /**
   * Same-origin single-`/` relative path (e.g. `/api/forms/submit`) by default.
   * Cross-origin `https://` targets are accepted only when the host explicitly
   * passes `allowedFormActionHosts`. Exactly one of `actionId` / `action`.
   */
  action?: string;
  fields: UiFieldSchema[];
  submitLabel: UiLocalizedText;
  honeypotField?: string;
  tier?: UiTier;
}

export interface UiActionsBlock {
  type: "actions";
  items: UiActionItem[];
  tier?: UiTier;
}

export interface UiEmptyBlock {
  type: "empty";
  title: UiLocalizedText;
  body: UiLocalizedText;
  action?: UiActionItem;
  tier?: UiTier;
}

export type UiBlock =
  | UiHeadingBlock
  | UiCalloutBlock
  | UiMetricsBlock
  | UiBadgeBlock
  | UiKeyValueBlock
  | UiTableBlock
  | UiDisclosureBlock
  | UiFormBlock
  | UiActionsBlock
  | UiEmptyBlock;

export interface UiSurface {
  schema: typeof PORTALESS_UI_SCHEMA;
  surface: UiSurfaceKind;
  slot?: UiSlotId;
  pluginId?: string;
  title?: UiLocalizedText;
  blocks: UiBlock[];
}

export interface UiValidationResult {
  valid: boolean;
  errors: string[];
}

// ---------------------------------------------------------------------------
// Pure helpers: safe hrefs and identifiers
// ---------------------------------------------------------------------------

const FORBIDDEN_HREF_SCHEMES = [
  "http:",
  "javascript:",
  "data:",
  "vbscript:",
  "file:",
  "blob:",
];

// eslint-disable-next-line no-control-regex
const CONTROL_OR_SPACE_RE = /[\0-\x20\x7f-\x9f]/;

/**
 * Accepts only well-formed `https://` URLs (no `user:pass@` credentials, no
 * spaces or control characters) or relative paths starting with a single `/`
 * (e.g. `/blog/nota`; never `//evil.com` nor `/\evil.com`).
 *
 * Explicitly rejects `http:`, `javascript:`, `data:`, `vbscript:`, `file:`,
 * `blob:` and any string containing `\0`, `\r`, `\n`.
 */
export function isSafeUiHref(value: unknown): value is string {
  if (typeof value !== "string") return false;
  if (value.length === 0) return false;
  if (value.includes("\0") || value.includes("\r") || value.includes("\n")) return false;
  if (CONTROL_OR_SPACE_RE.test(value)) return false;
  if (value.includes("\\")) return false;

  const lower = value.toLowerCase();
  for (const scheme of FORBIDDEN_HREF_SCHEMES) {
    if (lower.startsWith(scheme)) return false;
  }

  if (value.startsWith("/")) {
    // Single-/ relative path: reject protocol-relative `//evil.com` and
    // backslash tricks like `/\evil.com` (backslash already rejected above).
    if (value.startsWith("//")) return false;
    return true;
  }

  if (!lower.startsWith("https://")) return false;

  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if (url.protocol !== "https:") return false;
  if (url.username !== "" || url.password !== "") return false;
  if (url.hostname === "") return false;
  return true;
}

/**
 * Validates a `UiFormBlock.action` submission target (F-08).
 *
 * Fail-closed by default: accepts ONLY same-origin relative paths starting
 * with a single `/` (e.g. `/api/forms/submit`; never `//evil.com`, never
 * `/\evil.com`, no spaces or control characters, length bounded to
 * `UI_LIMITS.maxStringLength`).
 *
 * Cross-origin `https://` targets are allowed ONLY when the host explicitly
 * passes `allowedFormActionHosts` (derived from `allowedHosts` of an active
 * `network:fetch` grant) AND `url.hostname` matches an entry in that
 * allowlist exactly (case-insensitive, no credentials in URL).
 */
export function isSafeUiFormAction(
  value: unknown,
  allowedFormActionHosts?: readonly string[],
): value is string {
  if (typeof value !== "string") return false;
  if (value.length === 0 || value.length > UI_LIMITS.maxStringLength) return false;
  if (value.includes("\0") || value.includes("\r") || value.includes("\n")) return false;
  if (CONTROL_OR_SPACE_RE.test(value)) return false;
  if (value.includes("\\")) return false;

  const lower = value.toLowerCase();
  for (const scheme of FORBIDDEN_HREF_SCHEMES) {
    if (lower.startsWith(scheme)) return false;
  }

  if (value.startsWith("/")) {
    if (value.startsWith("//")) return false;
    return true;
  }

  if (!lower.startsWith("https://")) return false;
  if (!Array.isArray(allowedFormActionHosts) || allowedFormActionHosts.length === 0) {
    return false;
  }

  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if (url.protocol !== "https:") return false;
  if (url.username !== "" || url.password !== "") return false;
  if (url.hostname === "") return false;

  const host = url.hostname.toLowerCase();
  for (const rawAllowed of allowedFormActionHosts) {
    if (typeof rawAllowed !== "string") continue;
    const normalized = rawAllowed.trim().toLowerCase();
    if (normalized.length > 0 && normalized === host) {
      return true;
    }
  }
  return false;
}

const UI_IDENTIFIER_RE = /^[a-z0-9][a-z0-9._-]{0,63}$/;

/**
 * Kebab-case / safe identifier for `actionId`, `formId`, `pluginId`,
 * `field.name`, and `column.key`: `/^[a-z0-9][a-z0-9._-]{0,63}$/`.
 */
export function isSafeUiIdentifier(value: unknown): value is string {
  return typeof value === "string" && UI_IDENTIFIER_RE.test(value);
}

// ---------------------------------------------------------------------------
// Fail-closed validators
// ---------------------------------------------------------------------------

const PROTO_POLLUTION_KEYS = new Set(["__proto__", "constructor", "prototype"]);

interface UiValidationContext {
  errors: string[];
  surface: UiSurfaceKind;
  slot?: UiSlotId;
  maxBlocks: number;
  maxDepth: number;
  allowedFormActionHosts?: readonly string[];
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const proto = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function hasOwn(obj: Record<string, unknown>, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

/**
 * Rejects prototype-pollution keys explicitly (via `Object.keys` +
 * `hasOwnProperty`) and enforces a strict property whitelist: any extra or
 * unknown key produces an error.
 */
function checkKeys(
  obj: Record<string, unknown>,
  allowed: readonly string[],
  path: string,
  errors: string[],
): void {
  for (const key of Object.keys(obj)) {
    if (PROTO_POLLUTION_KEYS.has(key)) {
      errors.push(`${path}: forbidden prototype-pollution key "${key}".`);
    } else if (!allowed.includes(key)) {
      errors.push(`${path}: unknown key "${key}".`);
    }
  }
}

function checkNoNullBytes(value: string, path: string, ctx: UiValidationContext): boolean {
  if (value.includes("\0")) {
    ctx.errors.push(`${path}: text must not contain NUL bytes.`);
    return false;
  }
  return true;
}

function checkString(
  value: unknown,
  path: string,
  maxLength: number,
  ctx: UiValidationContext,
): value is string {
  if (typeof value !== "string") {
    ctx.errors.push(`${path}: expected a string.`);
    return false;
  }
  if (value.length === 0) {
    ctx.errors.push(`${path}: must not be empty.`);
    return false;
  }
  if (value.length > maxLength) {
    ctx.errors.push(`${path}: exceeds max length ${maxLength}.`);
    return false;
  }
  return checkNoNullBytes(value, path, ctx);
}

/** Validates a `UiLocalizedText`. `short` applies the 160-char label/title limit. */
function checkLocalizedText(
  value: unknown,
  path: string,
  ctx: UiValidationContext,
  short: boolean,
): void {
  const maxLength = short ? UI_LIMITS.maxShortTextLength : UI_LIMITS.maxStringLength;
  if (typeof value === "string") {
    checkString(value, path, maxLength, ctx);
    return;
  }
  if (!isPlainRecord(value)) {
    ctx.errors.push(`${path}: expected a string or a localized map.`);
    return;
  }
  const keys = Object.keys(value);
  if (keys.length === 0) {
    ctx.errors.push(`${path}: localized map must not be empty.`);
    return;
  }
  for (const key of keys) {
    if (PROTO_POLLUTION_KEYS.has(key)) {
      ctx.errors.push(`${path}: forbidden prototype-pollution key "${key}".`);
      continue;
    }
    if (!(UI_LOCALES as readonly string[]).includes(key)) {
      ctx.errors.push(`${path}: unknown locale "${key}".`);
      continue;
    }
    checkString(value[key], `${path}.${key}`, maxLength, ctx);
  }
}

function checkOptionalBoolean(
  obj: Record<string, unknown>,
  key: string,
  path: string,
  ctx: UiValidationContext,
): void {
  if (hasOwn(obj, key) && typeof obj[key] !== "boolean") {
    ctx.errors.push(`${path}.${key}: expected a boolean.`);
  }
}

function checkTone(value: unknown, path: string, ctx: UiValidationContext): void {
  if (typeof value !== "string" || !(UI_TONES as readonly string[]).includes(value)) {
    ctx.errors.push(`${path}: invalid tone ${JSON.stringify(value)}.`);
  }
}

function checkOptionalTone(
  obj: Record<string, unknown>,
  key: string,
  path: string,
  ctx: UiValidationContext,
): void {
  if (hasOwn(obj, key)) checkTone(obj[key], `${path}.${key}`, ctx);
}

function checkOptionalTier(
  obj: Record<string, unknown>,
  path: string,
  ctx: UiValidationContext,
): void {
  if (hasOwn(obj, "tier")) {
    const tier = obj.tier;
    if (typeof tier !== "string" || !(UI_TIERS as readonly string[]).includes(tier)) {
      ctx.errors.push(`${path}.tier: invalid tier ${JSON.stringify(tier)}.`);
    }
  }
}

function checkArrayLength(
  value: unknown,
  path: string,
  max: number,
  ctx: UiValidationContext,
  min = 0,
): value is unknown[] {
  if (!Array.isArray(value)) {
    ctx.errors.push(`${path}: expected an array.`);
    return false;
  }
  if (value.length < min) {
    ctx.errors.push(`${path}: must contain at least ${min} item(s).`);
    return false;
  }
  if (value.length > max) {
    ctx.errors.push(`${path}: exceeds max items ${max}.`);
    return false;
  }
  return true;
}

// ---------------------------------------------------------------------------
// Action items
// ---------------------------------------------------------------------------

function checkActionParams(value: unknown, path: string, ctx: UiValidationContext): void {
  if (!isPlainRecord(value)) {
    ctx.errors.push(`${path}: expected an object.`);
    return;
  }
  const keys = Object.keys(value);
  // F-19: fail-closed on key count before iterating (bounds ~1 MB payloads).
  if (keys.length > UI_LIMITS.maxActionParamKeys) {
    ctx.errors.push(
      `${path}: exceeds max param keys ${UI_LIMITS.maxActionParamKeys} (got ${keys.length}).`,
    );
    return;
  }
  for (const key of keys) {
    if (PROTO_POLLUTION_KEYS.has(key)) {
      ctx.errors.push(`${path}: forbidden prototype-pollution key "${key}".`);
      continue;
    }
    // F-19: keys must be safe identifiers or bounded to maxActionParamKeyLength.
    // (UI_IDENTIFIER_RE directly: isSafeUiIdentifier is a type guard and would
    // narrow the already-string key to `never` in the negated branch.)
    if (!UI_IDENTIFIER_RE.test(key) && key.length > UI_LIMITS.maxActionParamKeyLength) {
      const preview = key.length > 32 ? `${key.slice(0, 32)}…` : key;
      ctx.errors.push(
        `${path}: key ${JSON.stringify(preview)} must be a safe identifier or at most ${UI_LIMITS.maxActionParamKeyLength} characters.`,
      );
      continue;
    }
    const v = value[key];
    if (typeof v !== "string" && typeof v !== "number" && typeof v !== "boolean") {
      ctx.errors.push(`${path}.${key}: expected string | number | boolean.`);
    } else if (typeof v === "string") {
      // F-19: bound string values to maxStringLength (NUL check included).
      if (v.length > UI_LIMITS.maxStringLength) {
        ctx.errors.push(`${path}.${key}: exceeds max length ${UI_LIMITS.maxStringLength}.`);
        continue;
      }
      checkNoNullBytes(v, `${path}.${key}`, ctx);
    } else if (typeof v === "number" && !Number.isFinite(v)) {
      ctx.errors.push(`${path}.${key}: number must be finite.`);
    }
  }
}

function checkActionItem(
  value: unknown,
  path: string,
  ctx: UiValidationContext,
): void {
  if (!isPlainRecord(value)) {
    ctx.errors.push(`${path}: expected an object.`);
    return;
  }
  checkKeys(value, ["label", "variant", "actionId", "params", "href"], path, ctx.errors);

  if (!hasOwn(value, "label")) {
    ctx.errors.push(`${path}: missing required key "label".`);
  } else {
    checkLocalizedText(value.label, `${path}.label`, ctx, true);
  }

  if (hasOwn(value, "variant")) {
    const variant = value.variant;
    if (
      typeof variant !== "string" ||
      !(UI_ACTION_VARIANTS as readonly string[]).includes(variant)
    ) {
      ctx.errors.push(`${path}.variant: invalid variant ${JSON.stringify(variant)}.`);
    }
  }

  const hasActionId = hasOwn(value, "actionId");
  const hasHref = hasOwn(value, "href");
  if (hasActionId && hasHref) {
    ctx.errors.push(`${path}: exactly one of "actionId" or "href" is allowed, not both.`);
  } else if (!hasActionId && !hasHref) {
    ctx.errors.push(`${path}: one of "actionId" or "href" is required.`);
  }

  if (hasActionId) {
    if (!isSafeUiIdentifier(value.actionId)) {
      ctx.errors.push(`${path}.actionId: unsafe identifier.`);
    }
    if (ctx.surface === "slot") {
      ctx.errors.push(`${path}.actionId: admin actionId is forbidden in slot surfaces; use "href".`);
    }
  }
  if (hasHref && !isSafeUiHref(value.href)) {
    ctx.errors.push(`${path}.href: unsafe URL.`);
  }
  if (hasOwn(value, "params")) {
    checkActionParams(value.params, `${path}.params`, ctx);
  }
}

// ---------------------------------------------------------------------------
// Block validators
// ---------------------------------------------------------------------------

function checkHeadingBlock(obj: Record<string, unknown>, path: string, ctx: UiValidationContext): void {
  checkKeys(obj, ["type", "level", "text", "subtitle", "tier"], path, ctx.errors);
  if (obj.level !== 2 && obj.level !== 3) {
    ctx.errors.push(`${path}.level: must be 2 or 3.`);
  }
  if (!hasOwn(obj, "text")) {
    ctx.errors.push(`${path}: missing required key "text".`);
  } else {
    checkLocalizedText(obj.text, `${path}.text`, ctx, true);
  }
  if (hasOwn(obj, "subtitle")) {
    checkLocalizedText(obj.subtitle, `${path}.subtitle`, ctx, true);
  }
  checkOptionalTier(obj, path, ctx);
}

function checkCalloutBlock(obj: Record<string, unknown>, path: string, ctx: UiValidationContext): void {
  checkKeys(obj, ["type", "tone", "title", "body", "tier"], path, ctx.errors);
  if (!hasOwn(obj, "tone")) {
    ctx.errors.push(`${path}: missing required key "tone".`);
  } else {
    checkTone(obj.tone, `${path}.tone`, ctx);
  }
  if (hasOwn(obj, "title")) {
    checkLocalizedText(obj.title, `${path}.title`, ctx, true);
  }
  if (!hasOwn(obj, "body")) {
    ctx.errors.push(`${path}: missing required key "body".`);
  } else {
    checkLocalizedText(obj.body, `${path}.body`, ctx, false);
  }
  checkOptionalTier(obj, path, ctx);
}

function checkMetricsBlock(obj: Record<string, unknown>, path: string, ctx: UiValidationContext): void {
  checkKeys(obj, ["type", "items", "tier"], path, ctx.errors);
  if (!hasOwn(obj, "items")) {
    ctx.errors.push(`${path}: missing required key "items".`);
  } else if (checkArrayLength(obj.items, `${path}.items`, UI_LIMITS.maxMetricsItems, ctx, 1)) {
    for (let i = 0; i < obj.items.length; i++) {
      const itemPath = `${path}.items[${i}]`;
      const item = obj.items[i];
      if (!isPlainRecord(item)) {
        ctx.errors.push(`${itemPath}: expected an object.`);
        continue;
      }
      checkKeys(item, ["label", "value", "unit", "tone"], itemPath, ctx.errors);
      if (!hasOwn(item, "label")) {
        ctx.errors.push(`${itemPath}: missing required key "label".`);
      } else {
        checkLocalizedText(item.label, `${itemPath}.label`, ctx, true);
      }
      if (!hasOwn(item, "value")) {
        ctx.errors.push(`${itemPath}: missing required key "value".`);
      } else {
        checkString(item.value, `${itemPath}.value`, UI_LIMITS.maxStringLength, ctx);
      }
      if (hasOwn(item, "unit")) {
        checkString(item.unit, `${itemPath}.unit`, UI_LIMITS.maxShortTextLength, ctx);
      }
      checkOptionalTone(item, "tone", itemPath, ctx);
    }
  }
  checkOptionalTier(obj, path, ctx);
}

function checkBadgeBlock(obj: Record<string, unknown>, path: string, ctx: UiValidationContext): void {
  checkKeys(obj, ["type", "label", "tone", "mono", "tier"], path, ctx.errors);
  if (!hasOwn(obj, "label")) {
    ctx.errors.push(`${path}: missing required key "label".`);
  } else {
    checkLocalizedText(obj.label, `${path}.label`, ctx, true);
  }
  checkOptionalTone(obj, "tone", path, ctx);
  checkOptionalBoolean(obj, "mono", path, ctx);
  checkOptionalTier(obj, path, ctx);
}

function checkKeyValueBlock(obj: Record<string, unknown>, path: string, ctx: UiValidationContext): void {
  checkKeys(obj, ["type", "items", "tier"], path, ctx.errors);
  if (!hasOwn(obj, "items")) {
    ctx.errors.push(`${path}: missing required key "items".`);
  } else if (checkArrayLength(obj.items, `${path}.items`, UI_LIMITS.maxKeyValueItems, ctx, 1)) {
    for (let i = 0; i < obj.items.length; i++) {
      const itemPath = `${path}.items[${i}]`;
      const item = obj.items[i];
      if (!isPlainRecord(item)) {
        ctx.errors.push(`${itemPath}: expected an object.`);
        continue;
      }
      checkKeys(item, ["label", "value", "mono"], itemPath, ctx.errors);
      if (!hasOwn(item, "label")) {
        ctx.errors.push(`${itemPath}: missing required key "label".`);
      } else {
        checkLocalizedText(item.label, `${itemPath}.label`, ctx, true);
      }
      if (!hasOwn(item, "value")) {
        ctx.errors.push(`${itemPath}: missing required key "value".`);
      } else {
        checkString(item.value, `${itemPath}.value`, UI_LIMITS.maxStringLength, ctx);
      }
      checkOptionalBoolean(item, "mono", itemPath, ctx);
    }
  }
  checkOptionalTier(obj, path, ctx);
}

function checkTableBlock(obj: Record<string, unknown>, path: string, ctx: UiValidationContext): void {
  checkKeys(obj, ["type", "caption", "columns", "rows", "rowActions", "tier"], path, ctx.errors);

  if (ctx.surface === "slot" && ctx.slot === "post.meta") {
    ctx.errors.push(`${path}: "table" blocks are forbidden in slot "post.meta".`);
  }

  if (hasOwn(obj, "caption")) {
    checkLocalizedText(obj.caption, `${path}.caption`, ctx, true);
  }

  const columnKeys: string[] = [];
  if (!hasOwn(obj, "columns")) {
    ctx.errors.push(`${path}: missing required key "columns".`);
  } else if (checkArrayLength(obj.columns, `${path}.columns`, UI_LIMITS.maxTableColumns, ctx, 1)) {
    for (let i = 0; i < obj.columns.length; i++) {
      const colPath = `${path}.columns[${i}]`;
      const col = obj.columns[i];
      if (!isPlainRecord(col)) {
        ctx.errors.push(`${colPath}: expected an object.`);
        continue;
      }
      checkKeys(col, ["key", "label", "mono", "numeric"], colPath, ctx.errors);
      if (!hasOwn(col, "key")) {
        ctx.errors.push(`${colPath}: missing required key "key".`);
      } else if (!isSafeUiIdentifier(col.key)) {
        ctx.errors.push(`${colPath}.key: unsafe identifier.`);
      } else if (columnKeys.includes(col.key)) {
        ctx.errors.push(`${colPath}.key: duplicate column key "${col.key}".`);
      } else {
        columnKeys.push(col.key);
      }
      if (!hasOwn(col, "label")) {
        ctx.errors.push(`${colPath}: missing required key "label".`);
      } else {
        checkLocalizedText(col.label, `${colPath}.label`, ctx, true);
      }
      checkOptionalBoolean(col, "mono", colPath, ctx);
      checkOptionalBoolean(col, "numeric", colPath, ctx);
    }
  }

  if (!hasOwn(obj, "rows")) {
    ctx.errors.push(`${path}: missing required key "rows".`);
  } else if (checkArrayLength(obj.rows, `${path}.rows`, UI_LIMITS.maxTableRows, ctx)) {
    for (let i = 0; i < obj.rows.length; i++) {
      const rowPath = `${path}.rows[${i}]`;
      const row = obj.rows[i];
      if (!isPlainRecord(row)) {
        ctx.errors.push(`${rowPath}: expected an object.`);
        continue;
      }
      for (const key of Object.keys(row)) {
        if (PROTO_POLLUTION_KEYS.has(key)) {
          ctx.errors.push(`${rowPath}: forbidden prototype-pollution key "${key}".`);
          continue;
        }
        if (!columnKeys.includes(key)) {
          ctx.errors.push(`${rowPath}: unknown column key "${key}".`);
          continue;
        }
        const cell = row[key];
        if (cell === null) continue;
        if (typeof cell === "string") {
          checkNoNullBytes(cell, `${rowPath}.${key}`, ctx);
          if (cell.length > UI_LIMITS.maxStringLength) {
            ctx.errors.push(`${rowPath}.${key}: exceeds max length ${UI_LIMITS.maxStringLength}.`);
          }
        } else if (typeof cell === "number") {
          if (!Number.isFinite(cell)) {
            ctx.errors.push(`${rowPath}.${key}: number must be finite.`);
          }
        } else if (typeof cell !== "boolean") {
          ctx.errors.push(`${rowPath}.${key}: expected string | number | boolean | null.`);
        }
      }
    }
  }

  if (hasOwn(obj, "rowActions")) {
    if (checkArrayLength(obj.rowActions, `${path}.rowActions`, UI_LIMITS.maxActions, ctx, 1)) {
      for (let i = 0; i < obj.rowActions.length; i++) {
        checkActionItem(obj.rowActions[i], `${path}.rowActions[${i}]`, ctx);
      }
    }
  }
  checkOptionalTier(obj, path, ctx);
}

function checkDisclosureBlock(
  obj: Record<string, unknown>,
  path: string,
  ctx: UiValidationContext,
  depth: number,
): void {
  checkKeys(obj, ["type", "summary", "blocks", "defaultOpen", "tier"], path, ctx.errors);
  if (!hasOwn(obj, "summary")) {
    ctx.errors.push(`${path}: missing required key "summary".`);
  } else {
    checkLocalizedText(obj.summary, `${path}.summary`, ctx, true);
  }
  if (!hasOwn(obj, "blocks")) {
    ctx.errors.push(`${path}: missing required key "blocks".`);
  } else {
    checkBlocks(obj.blocks, `${path}.blocks`, ctx, depth + 1);
  }
  checkOptionalBoolean(obj, "defaultOpen", path, ctx);
  checkOptionalTier(obj, path, ctx);
}

function checkFieldSchema(
  value: unknown,
  path: string,
  ctx: UiValidationContext,
  seenNames: string[],
): void {
  if (!isPlainRecord(value)) {
    ctx.errors.push(`${path}: expected an object.`);
    return;
  }
  checkKeys(
    value,
    ["name", "type", "label", "required", "maxLength", "placeholder", "options", "honeypot"],
    path,
    ctx.errors,
  );

  if (!hasOwn(value, "name")) {
    ctx.errors.push(`${path}: missing required key "name".`);
  } else if (!isSafeUiIdentifier(value.name)) {
    ctx.errors.push(`${path}.name: unsafe identifier.`);
  } else if (seenNames.includes(value.name)) {
    ctx.errors.push(`${path}.name: duplicate field name "${value.name}".`);
  } else {
    seenNames.push(value.name);
  }

  let fieldType: string | undefined;
  if (!hasOwn(value, "type")) {
    ctx.errors.push(`${path}: missing required key "type".`);
  } else if (
    typeof value.type !== "string" ||
    !(UI_FIELD_TYPES as readonly string[]).includes(value.type)
  ) {
    ctx.errors.push(`${path}.type: invalid field type ${JSON.stringify(value.type)}.`);
  } else {
    fieldType = value.type;
  }

  if (!hasOwn(value, "label")) {
    ctx.errors.push(`${path}: missing required key "label".`);
  } else {
    checkLocalizedText(value.label, `${path}.label`, ctx, true);
  }

  checkOptionalBoolean(value, "required", path, ctx);
  checkOptionalBoolean(value, "honeypot", path, ctx);

  if (hasOwn(value, "maxLength")) {
    const ml = value.maxLength;
    if (
      typeof ml !== "number" ||
      !Number.isInteger(ml) ||
      ml < 1 ||
      ml > UI_LIMITS.maxStringLength
    ) {
      ctx.errors.push(
        `${path}.maxLength: must be an integer between 1 and ${UI_LIMITS.maxStringLength}.`,
      );
    }
  }

  if (hasOwn(value, "placeholder")) {
    checkLocalizedText(value.placeholder, `${path}.placeholder`, ctx, true);
  }

  if (fieldType === "select") {
    if (!hasOwn(value, "options")) {
      ctx.errors.push(`${path}.options: required and non-empty when type is "select".`);
    } else if (checkArrayLength(value.options, `${path}.options`, UI_LIMITS.maxSelectOptions, ctx, 1)) {
      for (let i = 0; i < value.options.length; i++) {
        const optPath = `${path}.options[${i}]`;
        const opt = value.options[i];
        if (!isPlainRecord(opt)) {
          ctx.errors.push(`${optPath}: expected an object.`);
          continue;
        }
        checkKeys(opt, ["value", "label"], optPath, ctx.errors);
        if (!hasOwn(opt, "value")) {
          ctx.errors.push(`${optPath}: missing required key "value".`);
        } else {
          checkString(opt.value, `${optPath}.value`, UI_LIMITS.maxShortTextLength, ctx);
        }
        if (!hasOwn(opt, "label")) {
          ctx.errors.push(`${optPath}: missing required key "label".`);
        } else {
          checkLocalizedText(opt.label, `${optPath}.label`, ctx, true);
        }
      }
    }
  } else if (hasOwn(value, "options")) {
    ctx.errors.push(`${path}.options: only allowed when type is "select".`);
  }
}

function checkFormBlock(obj: Record<string, unknown>, path: string, ctx: UiValidationContext): void {
  checkKeys(
    obj,
    ["type", "formId", "actionId", "action", "fields", "submitLabel", "honeypotField", "tier"],
    path,
    ctx.errors,
  );

  if (ctx.surface === "slot" && ctx.slot === "post.meta") {
    ctx.errors.push(`${path}: "form" blocks are forbidden in slot "post.meta".`);
  }

  if (!hasOwn(obj, "formId")) {
    ctx.errors.push(`${path}: missing required key "formId".`);
  } else if (!isSafeUiIdentifier(obj.formId)) {
    ctx.errors.push(`${path}.formId: unsafe identifier.`);
  }

  const hasActionId = hasOwn(obj, "actionId");
  const hasAction = hasOwn(obj, "action");
  if (hasActionId && hasAction) {
    ctx.errors.push(`${path}: exactly one of "actionId" or "action" is allowed, not both.`);
  } else if (!hasActionId && !hasAction) {
    ctx.errors.push(`${path}: one of "actionId" or "action" is required.`);
  }
  if (hasActionId) {
    if (!isSafeUiIdentifier(obj.actionId)) {
      ctx.errors.push(`${path}.actionId: unsafe identifier.`);
    }
    if (ctx.surface === "slot") {
      ctx.errors.push(`${path}.actionId: admin actionId is forbidden in slot surfaces; use "action".`);
    }
  }
  if (hasAction && !isSafeUiFormAction(obj.action, ctx.allowedFormActionHosts)) {
    ctx.errors.push(`${path}.action: unsafe form action URL.`);
  }

  if (!hasOwn(obj, "fields")) {
    ctx.errors.push(`${path}: missing required key "fields".`);
  } else if (checkArrayLength(obj.fields, `${path}.fields`, UI_LIMITS.maxFormFields, ctx, 1)) {
    const seenNames: string[] = [];
    for (let i = 0; i < obj.fields.length; i++) {
      checkFieldSchema(obj.fields[i], `${path}.fields[${i}]`, ctx, seenNames);
    }
  }

  if (!hasOwn(obj, "submitLabel")) {
    ctx.errors.push(`${path}: missing required key "submitLabel".`);
  } else {
    checkLocalizedText(obj.submitLabel, `${path}.submitLabel`, ctx, true);
  }

  if (hasOwn(obj, "honeypotField") && !isSafeUiIdentifier(obj.honeypotField)) {
    ctx.errors.push(`${path}.honeypotField: unsafe identifier.`);
  }
  checkOptionalTier(obj, path, ctx);
}

function checkActionsBlock(obj: Record<string, unknown>, path: string, ctx: UiValidationContext): void {
  checkKeys(obj, ["type", "items", "tier"], path, ctx.errors);
  if (!hasOwn(obj, "items")) {
    ctx.errors.push(`${path}: missing required key "items".`);
  } else if (checkArrayLength(obj.items, `${path}.items`, UI_LIMITS.maxActions, ctx, 1)) {
    for (let i = 0; i < obj.items.length; i++) {
      checkActionItem(obj.items[i], `${path}.items[${i}]`, ctx);
    }
  }
  checkOptionalTier(obj, path, ctx);
}

function checkEmptyBlock(obj: Record<string, unknown>, path: string, ctx: UiValidationContext): void {
  checkKeys(obj, ["type", "title", "body", "action", "tier"], path, ctx.errors);
  if (!hasOwn(obj, "title")) {
    ctx.errors.push(`${path}: missing required key "title".`);
  } else {
    checkLocalizedText(obj.title, `${path}.title`, ctx, true);
  }
  if (!hasOwn(obj, "body")) {
    ctx.errors.push(`${path}: missing required key "body".`);
  } else {
    checkLocalizedText(obj.body, `${path}.body`, ctx, false);
  }
  if (hasOwn(obj, "action")) {
    checkActionItem(obj.action, `${path}.action`, ctx);
  }
  checkOptionalTier(obj, path, ctx);
}

// ---------------------------------------------------------------------------
// Block list validation (recursive, depth-limited)
// ---------------------------------------------------------------------------

function checkBlock(value: unknown, path: string, ctx: UiValidationContext, depth: number): void {
  if (!isPlainRecord(value)) {
    ctx.errors.push(`${path}: expected a block object.`);
    return;
  }
  const type = value.type;
  if (typeof type !== "string" || !(UI_BLOCK_TYPES as readonly string[]).includes(type)) {
    ctx.errors.push(`${path}.type: invalid block type ${JSON.stringify(type)}.`);
    return;
  }
  // Depth counts disclosure nesting only: a disclosure nested deeper than
  // maxDepth is rejected; other blocks inherit their depth from ancestors.
  if (type === "disclosure" && depth > ctx.maxDepth) {
    ctx.errors.push(`${path}: exceeds max depth ${ctx.maxDepth}.`);
    return;
  }
  switch (type) {
    case "heading":
      checkHeadingBlock(value, path, ctx);
      break;
    case "callout":
      checkCalloutBlock(value, path, ctx);
      break;
    case "metrics":
      checkMetricsBlock(value, path, ctx);
      break;
    case "badge":
      checkBadgeBlock(value, path, ctx);
      break;
    case "keyValue":
      checkKeyValueBlock(value, path, ctx);
      break;
    case "table":
      checkTableBlock(value, path, ctx);
      break;
    case "disclosure":
      checkDisclosureBlock(value, path, ctx, depth);
      break;
    case "form":
      checkFormBlock(value, path, ctx);
      break;
    case "actions":
      checkActionsBlock(value, path, ctx);
      break;
    case "empty":
      checkEmptyBlock(value, path, ctx);
      break;
  }
}

function checkBlocks(
  value: unknown,
  path: string,
  ctx: UiValidationContext,
  depth: number,
): void {
  if (!checkArrayLength(value, path, ctx.maxBlocks, ctx)) return;
  for (let i = 0; i < value.length; i++) {
    checkBlock(value[i], `${path}[${i}]`, ctx, depth);
  }
}

export interface ValidateUiBlocksOptions {
  surface?: UiSurfaceKind;
  slot?: UiSlotId;
  maxBlocks?: number;
  maxDepth?: number;
  /**
   * Optional allowlist of external hostnames (derived from an active
   * `network:fetch` grant's `allowedHosts`) permitted as cross-origin `https://`
   * targets in `UiFormBlock.action`. Omit or leave empty to enforce same-origin
   * relative paths only (fail-closed default, F-08).
   */
  allowedFormActionHosts?: readonly string[];
}

export interface ValidateUiSurfaceOptions {
  /**
   * Optional allowlist of external hostnames (derived from an active
   * `network:fetch` grant's `allowedHosts`) permitted as cross-origin `https://`
   * targets in `UiFormBlock.action`. Omit or leave empty to enforce same-origin
   * relative paths only (fail-closed default, F-08).
   */
  allowedFormActionHosts?: readonly string[];
}

/**
 * Validates a raw array of `UiBlock`s fail-closed. Defaults to the `admin`
 * surface limits (64 blocks, depth 3); pass `surface: "slot"` (with its
 * `slot`) to enforce the slot rules (8 blocks, href-only actions, no
 * table/form in `post.meta`).
 */
export function validateUiBlocks(
  raw: unknown,
  options?: ValidateUiBlocksOptions,
): UiValidationResult {
  const surface: UiSurfaceKind = options?.surface ?? "admin";
  const ctx: UiValidationContext = {
    errors: [],
    surface,
    slot: options?.slot,
    maxBlocks:
      options?.maxBlocks ??
      (surface === "slot" ? UI_LIMITS.maxBlocksSlot : UI_LIMITS.maxBlocksAdmin),
    maxDepth: options?.maxDepth ?? UI_LIMITS.maxDepth,
    allowedFormActionHosts: options?.allowedFormActionHosts,
  };
  checkBlocks(raw, "blocks", ctx, 1);
  return { valid: ctx.errors.length === 0, errors: ctx.errors };
}

/**
 * Validates a raw `UiSurface` fail-closed: strict property whitelists,
 * prototype-pollution key rejection, per-surface rules, array limits, max
 * disclosure depth, key uniqueness, and safe URLs/identifiers.
 */
export function validateUiSurface(
  raw: unknown,
  options?: ValidateUiSurfaceOptions,
): UiValidationResult {
  const errors: string[] = [];
  if (!isPlainRecord(raw)) {
    return { valid: false, errors: ["surface: expected an object."] };
  }
  checkKeys(raw, ["schema", "surface", "slot", "pluginId", "title", "blocks"], "surface", errors);

  if (raw.schema !== PORTALESS_UI_SCHEMA) {
    errors.push(`surface.schema: must be exactly ${JSON.stringify(PORTALESS_UI_SCHEMA)}.`);
  }

  let surface: UiSurfaceKind = "admin";
  if (typeof raw.surface !== "string" || !(UI_SURFACES as readonly string[]).includes(raw.surface)) {
    errors.push(`surface.surface: invalid surface ${JSON.stringify(raw.surface)}.`);
  } else {
    surface = raw.surface as UiSurfaceKind;
  }

  let slot: UiSlotId | undefined;
  if (surface === "slot") {
    if (!hasOwn(raw, "slot")) {
      errors.push('surface.slot: required when surface is "slot".');
    } else if (
      typeof raw.slot !== "string" ||
      !(UI_SLOT_IDS as readonly string[]).includes(raw.slot)
    ) {
      errors.push(`surface.slot: invalid slot ${JSON.stringify(raw.slot)}.`);
    } else {
      slot = raw.slot as UiSlotId;
    }
  } else if (hasOwn(raw, "slot")) {
    errors.push('surface.slot: only allowed when surface is "slot".');
  }

  if (hasOwn(raw, "pluginId") && !isSafeUiIdentifier(raw.pluginId)) {
    errors.push("surface.pluginId: unsafe identifier.");
  }

  const ctx: UiValidationContext = {
    errors,
    surface,
    slot,
    maxBlocks: surface === "slot" ? UI_LIMITS.maxBlocksSlot : UI_LIMITS.maxBlocksAdmin,
    maxDepth: UI_LIMITS.maxDepth,
    allowedFormActionHosts: options?.allowedFormActionHosts,
  };

  if (hasOwn(raw, "title")) {
    checkLocalizedText(raw.title, "surface.title", ctx, true);
  }

  if (!hasOwn(raw, "blocks")) {
    errors.push('surface: missing required key "blocks".');
  } else {
    checkBlocks(raw.blocks, "surface.blocks", ctx, 1);
  }

  return { valid: errors.length === 0, errors };
}

// ---------------------------------------------------------------------------
// Localized text resolution
// ---------------------------------------------------------------------------

/**
 * Resolves a `UiLocalizedText` to a plain string. Plain strings are returned
 * as-is; localized maps try `locale` → `"en"` → `"es"` → the first available
 * key in `UI_LOCALES` order, or `""`.
 */
export function resolveUiText(text: UiLocalizedText, locale?: UiLocale): string {
  if (typeof text === "string") return text;
  if (typeof text !== "object" || text === null) return "";
  const pick = (key: string): string | undefined => {
    if (!Object.prototype.hasOwnProperty.call(text, key)) return undefined;
    const value = (text as Record<string, unknown>)[key];
    return typeof value === "string" ? value : undefined;
  };
  if (locale) {
    const localized = pick(locale);
    if (localized !== undefined) return localized;
  }
  const en = pick("en");
  if (en !== undefined) return en;
  const es = pick("es");
  if (es !== undefined) return es;
  for (const key of UI_LOCALES) {
    const value = pick(key);
    if (value !== undefined) return value;
  }
  return "";
}
