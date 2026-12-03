// The policy document model of the editor (IF-9, api/schema/policy.json,
// specification sections 7.2 and 7.3). The editor edits the JSON document
// itself, so loading and saving round-trip every document without loss;
// validateDocument mirrors the JSON Schema so invalid trees are blocked
// before save (WS7 acceptance criteria). Checks that need other documents
// (missing references, cycles, depth across references) stay with the
// server, which answers 422.

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
export type PolicyNode = { [key: string]: Json };
export interface PolicyDocument {
  schema: string;
  timezone?: string;
  root: PolicyNode;
  [key: string]: Json | undefined;
}

export const schemaId = "zeroray.policy/v1";

export const ruleTypes = ["group", "user", "ip_range", "country", "mfa", "time_period", "date_range", "browser", "browser_min_version", "os", "webhook", "temporary_access"] as const;
export type RuleType = (typeof ruleTypes)[number];

export const logicalKinds = ["all", "any", "not", "ref"] as const;
export type LogicalKind = (typeof logicalKinds)[number];
export type NodeType = LogicalKind | `rule:${RuleType}`;

export const browserFamilies = ["chrome", "firefox", "edge", "safari"] as const;
export const osFamilies = ["windows", "macos", "linux", "ios", "android", "chromeos"] as const;
export const weekdays = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"] as const;
export const onPendingValues = ["pending", "allow", "deny"] as const;
export const onErrorValues = ["allow", "deny"] as const;

/** Bounds of temporary_access max_hours (priority L, ADR-0069 decision 2). */
export const maxHoursMin = 1;
export const maxHoursMax = 720;
export const maxHoursDefault = 8;

/** Rules a user can forge (User-Agent, Client Hints): shown as hygiene signals only (section 7.3). */
export const hygieneRules: readonly RuleType[] = ["browser", "browser_min_version", "os"];

const resourceId = /^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const timezone = /^(UTC|[A-Za-z][A-Za-z0-9_+-]*(\/[A-Za-z0-9_+-]+){1,2})$/;
const timeFrom = /^([01][0-9]|2[0-3]):[0-5][0-9]$/;
const timeTo = /^(([01][0-9]|2[0-3]):[0-5][0-9]|24:00)$/;
const country = /^[A-Z]{2}$/;
const ipv4Cidr = /^((25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\/(3[0-2]|[12]?[0-9])$/;
const ipv6Cidr = /^[0-9a-fA-F:.]{2,45}\/(12[0-8]|1[01][0-9]|[1-9]?[0-9])$/;
const date = /^\d{4}-\d{2}-\d{2}$/;

export function isObject(v: unknown): v is { [key: string]: Json } {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** The node's type, or null when it is not exactly one kind of node. */
export function nodeType(node: unknown): NodeType | null {
  if (!isObject(node)) return null;
  const kinds = (["all", "any", "not", "ref", "rule"] as const).filter((k) => k in node);
  if (kinds.length !== 1) return null;
  const k = kinds[0];
  if (k === "rule") {
    const r = node.rule;
    return typeof r === "string" && (ruleTypes as readonly string[]).includes(r) ? (`rule:${r}` as NodeType) : null;
  }
  return k ?? null;
}

/** A new node of the given type with valid-looking defaults where possible. */
export function newNode(type: NodeType, label?: string): PolicyNode {
  const withLabel = (n: PolicyNode): PolicyNode => (label ? { ...n, label } : n);
  switch (type) {
    case "all":
      return withLabel({ all: [newNode("rule:group")] });
    case "any":
      return withLabel({ any: [newNode("rule:ip_range")] });
    case "not":
      return withLabel({ not: newNode("rule:country") });
    case "ref":
      return withLabel({ ref: "" });
    case "rule:user":
    case "rule:group":
      return withLabel({ rule: type.slice(5), idp: "", in: [] });
    case "rule:browser":
      return withLabel({ rule: "browser", in: ["chrome", "edge", "firefox", "safari"] });
    case "rule:browser_min_version":
      return withLabel({ rule: "browser_min_version", min: { chrome: 140 } });
    case "rule:os":
      return withLabel({ rule: "os", in: ["windows", "macos", "linux"] });
    case "rule:date_range":
      return withLabel({ rule: "date_range", from: "", to: "" });
    case "rule:time_period":
      return withLabel({ rule: "time_period", days: ["mon", "tue", "wed", "thu", "fri"], from: "08:00", to: "18:00" });
    case "rule:country":
      return withLabel({ rule: "country", in: [] });
    case "rule:ip_range":
      return withLabel({ rule: "ip_range", in: [] });
    case "rule:mfa":
      // Accept both TOTP and security-key logins by default (FR-IDN-04, issue #66).
      return withLabel({ rule: "mfa", methods: ["otp", "hwk"] });
    case "rule:webhook":
      return withLabel({ rule: "webhook", endpoint: "" });
    case "rule:temporary_access":
      // max_hours is optional (default 8); the editor leaves it out until set.
      return withLabel({ rule: "temporary_access" });
  }
}

export function emptyDocument(): PolicyDocument {
  return { schema: schemaId, timezone: "UTC", root: newNode("all") };
}

// --- paths ---------------------------------------------------------------

/** Reads a JSON pointer ("/root/all/0"). */
export function at(doc: unknown, pointer: string): unknown {
  if (pointer === "") return doc;
  let cur: unknown = doc;
  for (const raw of pointer.slice(1).split("/")) {
    const part = raw.replace(/~1/g, "/").replace(/~0/g, "~");
    if (Array.isArray(cur)) cur = cur[Number(part)];
    else if (isObject(cur)) cur = cur[part];
    else return undefined;
  }
  return cur;
}

/** Returns a copy with the value at the pointer replaced (undefined removes an object key). */
export function setAt<T>(doc: T, pointer: string, value: unknown): T {
  if (pointer === "") return value as T;
  const parts = pointer.slice(1).split("/");
  const rec = (cur: unknown, i: number): unknown => {
    const part = parts[i] ?? "";
    const last = i === parts.length - 1;
    if (Array.isArray(cur)) {
      const copy = [...cur];
      const idx = Number(part);
      copy[idx] = (last ? value : rec(copy[idx], i + 1)) as Json;
      return copy;
    }
    const obj: Record<string, unknown> = isObject(cur) ? { ...cur } : {};
    if (last) {
      if (value === undefined) delete obj[part];
      else obj[part] = value;
    } else obj[part] = rec(obj[part], i + 1);
    return obj;
  };
  return rec(doc, 0) as T;
}

/** The child pointers of a node. */
export function children(node: unknown, pointer: string): string[] {
  const t = nodeType(node);
  if (!isObject(node)) return [];
  if ((t === "all" || t === "any") && Array.isArray(node[t])) return (node[t] as Json[]).map((_, i) => `${pointer}/${t}/${i}`);
  if (t === "not") return [`${pointer}/not`];
  return [];
}

/** IDs referenced by a document, by kind. */
export function references(doc: unknown): { idps: string[]; subPolicies: string[]; webhooks: string[] } {
  const out = { idps: new Set<string>(), subPolicies: new Set<string>(), webhooks: new Set<string>() };
  const walk = (n: unknown) => {
    if (!isObject(n)) return;
    if (typeof n.ref === "string") out.subPolicies.add(n.ref);
    if ((n.rule === "user" || n.rule === "group") && typeof n.idp === "string") out.idps.add(n.idp);
    if (n.rule === "webhook" && typeof n.endpoint === "string") out.webhooks.add(n.endpoint);
    for (const k of ["all", "any"]) if (Array.isArray(n[k])) (n[k] as Json[]).forEach(walk);
    if ("not" in n) walk(n.not);
  };
  if (isObject(doc)) walk(doc.root);
  return { idps: [...out.idps], subPolicies: [...out.subPolicies], webhooks: [...out.webhooks] };
}

// --- validation ------------------------------------------------------------

export type IssueCode =
  | "notObject"
  | "schema"
  | "timezone"
  | "unknownKey"
  | "nodeKind"
  | "unknownRule"
  | "required"
  | "listEmpty"
  | "listTooLong"
  | "duplicate"
  | "resourceId"
  | "enum"
  | "string"
  | "label"
  | "time"
  | "date"
  | "dateOrder"
  | "country"
  | "cidr"
  | "minVersion"
  | "mfaList"
  | "maxHours";

export interface Issue {
  /** JSON pointer of the node (or "" for the document). */
  node: string;
  /** The parameter concerned, when there is one. */
  field?: string;
  code: IssueCode;
  params?: Record<string, string | number>;
}

const ruleKeys: Record<RuleType, readonly string[]> = {
  user: ["rule", "idp", "in", "label"],
  group: ["rule", "idp", "in", "label"],
  browser: ["rule", "in", "label"],
  browser_min_version: ["rule", "min", "label"],
  os: ["rule", "in", "label"],
  date_range: ["rule", "from", "to", "label"],
  time_period: ["rule", "days", "from", "to", "label"],
  country: ["rule", "in", "label"],
  ip_range: ["rule", "in", "label"],
  mfa: ["rule", "methods", "acr", "label"],
  webhook: ["rule", "endpoint", "on_pending", "on_error", "label"],
  temporary_access: ["rule", "max_hours", "label"],
};

function validDate(s: string): boolean {
  if (!date.test(s)) return false;
  const d = new Date(`${s}T00:00:00Z`);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === s;
}

function checkList(
  issues: Issue[],
  node: string,
  field: string,
  value: unknown,
  opts: { min?: number; max?: number; item: (v: unknown) => IssueCode | null },
): void {
  if (value === undefined) {
    issues.push({ node, field, code: "required" });
    return;
  }
  if (!Array.isArray(value)) {
    issues.push({ node, field, code: "string" });
    return;
  }
  if (value.length < (opts.min ?? 1)) issues.push({ node, field, code: "listEmpty" });
  if (opts.max !== undefined && value.length > opts.max) issues.push({ node, field, code: "listTooLong", params: { max: opts.max } });
  const seen = new Set<string>();
  for (const v of value) {
    const code = opts.item(v);
    if (code) {
      issues.push({ node, field, code, params: { value: String(v) } });
      return;
    }
    const key = JSON.stringify(v);
    if (seen.has(key)) {
      issues.push({ node, field, code: "duplicate", params: { value: String(v) } });
      return;
    }
    seen.add(key);
  }
}

const str = (min: number, max: number) => (v: unknown): IssueCode | null =>
  typeof v === "string" && v.length >= min && v.length <= max ? null : "string";
const oneOf = (values: readonly string[]) => (v: unknown): IssueCode | null =>
  typeof v === "string" && values.includes(v) ? null : "enum";

function validateNode(node: unknown, p: string, issues: Issue[]): void {
  if (!isObject(node)) {
    issues.push({ node: p, code: "notObject" });
    return;
  }
  const t = nodeType(node);
  if (t === null) {
    if ("rule" in node && ["all", "any", "not", "ref"].every((k) => !(k in node))) issues.push({ node: p, field: "rule", code: "unknownRule", params: { value: String(node.rule) } });
    else issues.push({ node: p, code: "nodeKind" });
    return;
  }
  if ("label" in node && (typeof node.label !== "string" || node.label.length > 200)) issues.push({ node: p, field: "label", code: "label" });
  const allowed = t.startsWith("rule:") ? ruleKeys[t.slice(5) as RuleType] : [t, "label"];
  for (const k of Object.keys(node)) {
    if (!allowed.includes(k)) issues.push({ node: p, field: k, code: "unknownKey", params: { key: k } });
  }
  switch (t) {
    case "all":
    case "any": {
      const list = node[t];
      if (!Array.isArray(list)) issues.push({ node: p, field: t, code: "notObject" });
      else {
        if (list.length === 0) issues.push({ node: p, field: t, code: "listEmpty" });
        if (list.length > 64) issues.push({ node: p, field: t, code: "listTooLong", params: { max: 64 } });
        list.forEach((c, i) => validateNode(c, `${p}/${t}/${i}`, issues));
      }
      return;
    }
    case "not":
      if (Array.isArray(node.not)) issues.push({ node: p, field: "not", code: "notObject" });
      else validateNode(node.not, `${p}/not`, issues);
      return;
    case "ref":
      if (typeof node.ref !== "string" || !resourceId.test(node.ref)) issues.push({ node: p, field: "ref", code: "resourceId" });
      return;
  }
  const rule = t.slice(5) as RuleType;
  switch (rule) {
    case "user":
    case "group":
      if (typeof node.idp !== "string" || !resourceId.test(node.idp)) issues.push({ node: p, field: "idp", code: node.idp === undefined ? "required" : "resourceId" });
      checkList(issues, p, "in", node.in, { max: 1000, item: str(1, 256) });
      break;
    case "browser":
      checkList(issues, p, "in", node.in, { item: oneOf(browserFamilies) });
      break;
    case "os":
      checkList(issues, p, "in", node.in, { item: oneOf(osFamilies) });
      break;
    case "browser_min_version": {
      const min = node.min;
      if (!isObject(min)) issues.push({ node: p, field: "min", code: min === undefined ? "required" : "minVersion" });
      else if (Object.keys(min).length === 0) issues.push({ node: p, field: "min", code: "listEmpty" });
      else {
        for (const [k, v] of Object.entries(min)) {
          if (!(browserFamilies as readonly string[]).includes(k)) issues.push({ node: p, field: "min", code: "enum", params: { value: k } });
          else if (typeof v !== "number" || !Number.isInteger(v) || v < 1 || v > 10000) issues.push({ node: p, field: `min.${k}`, code: "minVersion", params: { value: String(v) } });
        }
      }
      break;
    }
    case "date_range": {
      const okFrom = typeof node.from === "string" && validDate(node.from);
      const okTo = typeof node.to === "string" && validDate(node.to);
      if (!okFrom) issues.push({ node: p, field: "from", code: node.from === undefined ? "required" : "date" });
      if (!okTo) issues.push({ node: p, field: "to", code: node.to === undefined ? "required" : "date" });
      if (okFrom && okTo && String(node.from) > String(node.to)) issues.push({ node: p, field: "to", code: "dateOrder" });
      break;
    }
    case "time_period":
      checkList(issues, p, "days", node.days, { max: 7, item: oneOf(weekdays) });
      if (typeof node.from !== "string" || !timeFrom.test(node.from)) issues.push({ node: p, field: "from", code: node.from === undefined ? "required" : "time" });
      if (typeof node.to !== "string" || !timeTo.test(node.to)) issues.push({ node: p, field: "to", code: node.to === undefined ? "required" : "time" });
      break;
    case "country":
      checkList(issues, p, "in", node.in, { max: 300, item: (v) => (typeof v === "string" && country.test(v) ? null : "country") });
      break;
    case "ip_range":
      checkList(issues, p, "in", node.in, {
        max: 1000,
        item: (v) => (typeof v === "string" && (ipv4Cidr.test(v) || (ipv6Cidr.test(v) && !/^[0-9.]+\//.test(v))) ? null : "cidr"),
      });
      break;
    case "mfa":
      if (node.methods === undefined && node.acr === undefined) issues.push({ node: p, field: "methods", code: "mfaList" });
      if (node.methods !== undefined) checkList(issues, p, "methods", node.methods, { item: str(1, 64) });
      if (node.acr !== undefined) checkList(issues, p, "acr", node.acr, { item: str(1, 256) });
      break;
    case "webhook":
      if (typeof node.endpoint !== "string" || !resourceId.test(node.endpoint)) issues.push({ node: p, field: "endpoint", code: node.endpoint === undefined ? "required" : "resourceId" });
      if (node.on_pending !== undefined && oneOf(onPendingValues)(node.on_pending)) issues.push({ node: p, field: "on_pending", code: "enum", params: { value: String(node.on_pending) } });
      if (node.on_error !== undefined && oneOf(onErrorValues)(node.on_error)) issues.push({ node: p, field: "on_error", code: "enum", params: { value: String(node.on_error) } });
      break;
    case "temporary_access": {
      const h = node.max_hours;
      if (h !== undefined && (typeof h !== "number" || !Number.isInteger(h) || h < maxHoursMin || h > maxHoursMax)) {
        issues.push({ node: p, field: "max_hours", code: "maxHours", params: { min: maxHoursMin, max: maxHoursMax } });
      }
      break;
    }
  }
}

/** Every schema violation of a document; empty for a valid document. */
export function validateDocument(doc: unknown): Issue[] {
  const issues: Issue[] = [];
  if (!isObject(doc)) return [{ node: "", code: "notObject" }];
  for (const k of Object.keys(doc)) {
    if (!["schema", "timezone", "root"].includes(k)) issues.push({ node: "", field: k, code: "unknownKey", params: { key: k } });
  }
  if (doc.schema !== schemaId) issues.push({ node: "", field: "schema", code: "schema" });
  if (doc.timezone !== undefined && (typeof doc.timezone !== "string" || !timezone.test(doc.timezone))) issues.push({ node: "", field: "timezone", code: "timezone" });
  if (doc.root === undefined) issues.push({ node: "", field: "root", code: "required" });
  else validateNode(doc.root, "/root", issues);
  return issues;
}
