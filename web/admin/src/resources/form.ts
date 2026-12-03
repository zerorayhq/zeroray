// Pure form logic of the generic resource pages: projecting an API object
// onto form values, building create bodies and merge patches, client-side
// validation and mapping server validation errors to fields.
import { mergePatch, splitLines, type ProblemField } from "@zeroray/ui-kit";
import type { FieldDef, Values } from "./types.ts";

const { getPath, setPath, diff } = mergePatch;

export type Mode = "create" | "update";

export function activeFields(fields: readonly FieldDef[], mode: Mode, values: Values): FieldDef[] {
  return fields.filter(
    (f) => (mode === "create" ? f.onCreate !== false : f.onUpdate !== false) && (!f.when || f.when(values)),
  );
}

/** Form values for a new resource. */
export function initialValues(fields: readonly FieldDef[]): Values {
  const v: Values = {};
  for (const f of fields) v[f.path] = toFormValue(f, f.initial);
  return v;
}

function toFormValue(f: FieldDef, value: unknown): unknown {
  switch (f.kind) {
    case "checkbox":
      return value === true;
    case "number":
      return typeof value === "number" ? value : null;
    case "lines":
      return Array.isArray(value) ? value.join("\n") : "";
    case "checks":
      return Array.isArray(value) ? value.map(String) : [];
    case "secret":
      return "";
    case "datetime":
      return typeof value === "string" ? toLocalInput(value) : "";
    default:
      return value === null || value === undefined ? "" : String(value);
  }
}

/** "2026-11-23T18:00:00Z" as a datetime-local input value in local time. */
export function toLocalInput(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "";
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

/** A datetime-local input value as an RFC 3339 UTC timestamp. */
export function fromLocalInput(local: string): string | undefined {
  if (!local) return undefined;
  const d = new Date(local);
  return Number.isNaN(d.getTime()) ? undefined : d.toISOString().replace(/\.\d{3}Z$/, "Z");
}

/** Form values for an existing resource. */
export function project(fields: readonly FieldDef[], item: unknown): Values {
  const v: Values = {};
  for (const f of fields) v[f.path] = toFormValue(f, getPath(item, f.path));
  return v;
}

/** The API value of one field, or undefined to leave it out. */
function toApiValue(f: FieldDef, value: unknown): unknown {
  switch (f.kind) {
    case "checkbox":
      return value === true;
    case "number":
      return typeof value === "number" && !Number.isNaN(value) ? value : f.nullable ? null : undefined;
    case "lines":
      return splitLines(String(value ?? ""));
    case "checks":
      return Array.isArray(value) ? value : [];
    case "datetime":
      return fromLocalInput(String(value ?? "")) ?? (f.nullable ? null : undefined);
    default: {
      const s = String(value ?? "");
      if (f.kind !== "textarea" && f.kind !== "pem" && s.trim() === "") return f.nullable ? null : undefined;
      if (s === "") return f.nullable ? null : undefined;
      return f.kind === "textarea" || f.kind === "pem" ? s : s.trim();
    }
  }
}

/** The request body of a create. Empty optional values are left out. */
export function createBody(fields: readonly FieldDef[], values: Values): Record<string, unknown> {
  let body: Record<string, unknown> = {};
  for (const f of activeFields(fields, "create", values)) {
    const v = toApiValue(f, values[f.path]);
    if (v === undefined || v === null) continue;
    if (f.kind === "lines" && Array.isArray(v) && v.length === 0 && !f.required) continue;
    body = setPath(body, f.path, v);
  }
  return body;
}

/** The API view of the update-form fields, used to diff old against new. */
function apiView(fields: readonly FieldDef[], values: Values, includeSecrets: boolean): Record<string, unknown> {
  let out: Record<string, unknown> = {};
  for (const f of fields) {
    if (f.kind === "secret" && (!includeSecrets || String(values[f.path] ?? "") === "")) continue;
    const v = toApiValue(f, values[f.path]);
    if (v === undefined) continue;
    out = setPath(out, f.path, v);
  }
  return out;
}

/**
 * The merge patch (RFC 7396) of an update: only fields the administrator
 * changed. A secret is sent only when a new value was typed. Returns
 * undefined when nothing changed.
 */
export function updatePatch(fields: readonly FieldDef[], original: Values, values: Values): Record<string, unknown> | undefined {
  const active = activeFields(fields, "update", values);
  const before = apiView(active, original, false);
  const after = apiView(active, values, true);
  const p = diff(before, after);
  return p === undefined ? undefined : (p as Record<string, unknown>);
}

export type FieldErrors = Record<string, ValidationIssue>;

export type ValidationIssue =
  | { kind: "required" }
  | { kind: "pattern"; message?: string }
  | { kind: "min"; min: number }
  | { kind: "max"; max: number }
  | { kind: "minLength"; min: number }
  | { kind: "maxLength"; max: number }
  | { kind: "server"; message: string };

/** Client-side checks from the contract's constraints. */
export function validate(fields: readonly FieldDef[], mode: Mode, values: Values): FieldErrors {
  const errors: FieldErrors = {};
  for (const f of activeFields(fields, mode, values)) {
    const v = values[f.path];
    if (f.check && !f.check(values)) {
      errors[f.path] = { kind: "pattern" };
      continue;
    }
    const empty =
      v === null ||
      v === undefined ||
      (typeof v === "string" && v.trim() === "") ||
      (Array.isArray(v) && v.length === 0);
    const secretKept = f.kind === "secret" && mode === "update";
    if (empty) {
      if (f.required && !secretKept) errors[f.path] = { kind: "required" };
      continue;
    }
    if (f.kind === "number" && typeof v === "number") {
      if (f.min !== undefined && v < f.min) errors[f.path] = { kind: "min", min: f.min };
      else if (f.max !== undefined && v > f.max) errors[f.path] = { kind: "max", max: f.max };
      continue;
    }
    if (typeof v === "string") {
      if (f.minLength !== undefined && v.length < f.minLength) errors[f.path] = { kind: "minLength", min: f.minLength };
      else if (f.maxLength !== undefined && v.length > f.maxLength) errors[f.path] = { kind: "maxLength", max: f.maxLength };
      else if (f.pattern) {
        const parts = f.kind === "lines" ? splitLines(v) : [v.trim()];
        if (parts.some((p) => !f.pattern?.test(p))) errors[f.path] = { kind: "pattern" };
      }
    }
  }
  return errors;
}

/** Maps RFC 9457 `errors` (JSON pointer or field name) to field paths. */
export function serverErrors(fields: readonly FieldDef[], errors: readonly ProblemField[]): { byField: FieldErrors; other: string[] } {
  const byField: FieldErrors = {};
  const other: string[] = [];
  for (const e of errors) {
    const ref = (e.pointer ?? e.field ?? "").replace(/^#?\//, "").replace(/\//g, ".");
    const field = fields.find((f) => ref === f.path || ref.startsWith(`${f.path}.`));
    const message = e.message ?? e.code ?? "";
    if (field) byField[field.path] = { kind: "server", message };
    else if (message) other.push(ref ? `${ref}: ${message}` : message);
  }
  return { byField, other };
}

/** Field paths whose API values differ between two value sets. */
export function changedPaths(fields: readonly FieldDef[], a: Values, b: Values): string[] {
  const p = diff(apiView(fields, a, false), apiView(fields, b, false));
  if (p === undefined) return [];
  return fields.filter((f) => getPath(p, f.path) !== undefined || hasPrefix(p, f.path)).map((f) => f.path);
}

function hasPrefix(patch: unknown, path: string): boolean {
  return mergePatch.paths(patch).some((p) => p === path || p.startsWith(`${path}.`));
}
