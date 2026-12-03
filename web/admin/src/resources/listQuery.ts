// List filters in the page URL (FR-REC-04, FR-ADM-01, issue #49): every list
// page keeps its filters in the query string, so a filtered list can be
// linked to (for example from an audit event to the recordings of its
// session), reloaded and navigated with the browser's back button.
//
// Filter values are kept in the form the Admin API takes (RFC 3339 for
// times); the date-time inputs convert for display only. A filter with an
// initial value that the user cleared is written as an empty parameter, so
// the URL can tell "cleared" from "default". Pure, so node --test checks it.
export type FilterValues = Record<string, string>;

/** The part of a FilterDef (types.ts) these functions need; kept local so node --test needs no app imports. */
interface Filter {
  param: string;
  kind: string;
  initial?: string | undefined;
}

const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/** Filter values from the URL query, falling back to each filter's initial value. */
export function filtersFromQuery(filters: readonly Filter[], query: URLSearchParams): FilterValues {
  const out: FilterValues = {};
  for (const f of filters) out[f.param] = query.has(f.param) ? (query.get(f.param) ?? "") : (f.initial ?? "");
  return out;
}

/** The URL query ("?a=b" or "") that represents the filter values. */
export function filterQueryString(filters: readonly Filter[], values: FilterValues): string {
  const q = new URLSearchParams();
  for (const f of filters) {
    const v = values[f.param] ?? "";
    if (v !== (f.initial ?? "")) q.set(f.param, v);
  }
  const s = q.toString();
  return s ? `?${s}` : "";
}

/** The Admin API query parameters of the filter values (empty values left out). */
export function apiQuery(filters: readonly Filter[] | undefined, values: FilterValues): Record<string, string> {
  const q: Record<string, string> = {};
  for (const f of filters ?? []) {
    const v = values[f.param];
    if (v) q[f.param] = v;
  }
  return q;
}

/** Values with every filter back at its initial value. */
export function clearedFilters(filters: readonly Filter[]): FilterValues {
  return Object.fromEntries(filters.map((f) => [f.param, f.initial ?? ""]));
}

/** True when any filter narrows the list. */
export function hasActiveFilters(filters: readonly Filter[] | undefined, values: FilterValues): boolean {
  return (filters ?? []).some((f) => (values[f.param] ?? "") !== "");
}

/** Params of ID filters whose value is not a UUID; the API would reject them with 400. */
export function invalidIdFilters(filters: readonly Filter[], values: FilterValues): string[] {
  return filters.filter((f) => f.kind === "id" && (values[f.param] ?? "") !== "" && !uuid.test((values[f.param] ?? "").trim())).map((f) => f.param);
}
