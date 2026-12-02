// JSON merge patch (RFC 7396) helpers. The admin UI sends only what the
// administrator changed, so a concurrent change to another field is never
// overwritten, and the 412 merge prompt compares the same field paths.

export type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

function isObject(v: unknown): v is Record<string, Json> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

export function deepEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (Array.isArray(a) && Array.isArray(b)) {
    return a.length === b.length && a.every((v, i) => deepEqual(v, b[i]));
  }
  if (isObject(a) && isObject(b)) {
    const ka = Object.keys(a).filter((k) => a[k] !== undefined);
    const kb = Object.keys(b).filter((k) => b[k] !== undefined);
    return ka.length === kb.length && ka.every((k) => deepEqual(a[k], b[k]));
  }
  return false;
}

/**
 * The merge patch that turns `before` into `after`. Objects are diffed
 * recursively, arrays and scalars are replaced, removed keys become null.
 * Returns undefined when nothing changed.
 */
export function diff(before: unknown, after: unknown): Json | undefined {
  if (deepEqual(before, after)) return undefined;
  if (!isObject(before) || !isObject(after)) {
    return after === undefined ? null : (after as Json);
  }
  const patch: Record<string, Json> = {};
  for (const key of Object.keys(after)) {
    if (after[key] === undefined) continue;
    const d = diff(before[key], after[key]);
    if (d !== undefined) patch[key] = d;
  }
  for (const key of Object.keys(before)) {
    if (before[key] !== undefined && (!(key in after) || after[key] === undefined)) patch[key] = null;
  }
  return Object.keys(patch).length > 0 ? patch : undefined;
}

/** Applies a merge patch (RFC 7396 section 2). */
export function apply(target: unknown, patch: unknown): Json {
  if (!isObject(patch)) return patch as Json;
  const out: Record<string, Json> = isObject(target) ? { ...target } : {};
  for (const [key, value] of Object.entries(patch)) {
    if (value === null) delete out[key];
    else out[key] = apply(out[key], value);
  }
  return out;
}

/** The leaf paths ("a.b.c") a merge patch touches. */
export function paths(patch: unknown, prefix = ""): string[] {
  if (!isObject(patch)) return prefix ? [prefix] : [];
  const out: string[] = [];
  for (const [key, value] of Object.entries(patch)) {
    const p = prefix ? `${prefix}.${key}` : key;
    if (isObject(value) && Object.keys(value).length > 0) out.push(...paths(value, p));
    else out.push(p);
  }
  return out;
}

/** Reads a dotted path. */
export function getPath(obj: unknown, path: string): unknown {
  let cur: unknown = obj;
  for (const part of path.split(".")) {
    if (!isObject(cur)) return undefined;
    cur = cur[part];
  }
  return cur;
}

/** Returns a copy of obj with the dotted path set (undefined removes it). */
export function setPath<T>(obj: T, path: string, value: unknown): T {
  const [head, ...rest] = path.split(".");
  const base: Record<string, unknown> = isObject(obj) ? { ...(obj as Record<string, unknown>) } : {};
  if (head === undefined) return obj;
  if (rest.length === 0) {
    if (value === undefined) delete base[head];
    else base[head] = value;
  } else {
    const child = setPath(base[head], rest.join("."), value);
    if (isObject(child) && Object.keys(child).length === 0 && value === undefined) delete base[head];
    else base[head] = child;
  }
  return base as T;
}
