// Whether a merge patch (RFC 7396) clears a field: null at the field's path
// or at one of its parents removes it (issue #190).

/** True when patch sets the dotted path, or one of its parents, to null. */
export function clears(patch: unknown, path: string): boolean {
  let cur: unknown = patch;
  for (const key of path.split(".")) {
    if (cur === null || typeof cur !== "object" || Array.isArray(cur)) return false;
    const obj = cur as Record<string, unknown>;
    if (!(key in obj)) return false;
    cur = obj[key];
    if (cur === null) return true;
  }
  return false;
}

/**
 * True when patch sets the dotted path to a new non-null value while the
 * previous form value was not empty, that is when it replaces a value.
 */
export function replaces(patch: unknown, path: string, previous: unknown): boolean {
  if (previous === undefined || previous === null || previous === "") return false;
  let cur: unknown = patch;
  for (const key of path.split(".")) {
    if (cur === null || typeof cur !== "object" || Array.isArray(cur)) return false;
    const obj = cur as Record<string, unknown>;
    if (!(key in obj)) return false;
    cur = obj[key];
  }
  return cur !== null && cur !== undefined && cur !== previous;
}
