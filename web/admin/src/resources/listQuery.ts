// List filters in the page URL (FR-REC-04, FR-ADM-01, issue #49): every list
// page keeps its filters in the query string, so a filtered list can be
// linked to (for example from an audit event to the recordings of its
// session), reloaded and navigated with the browser's back button.
//
// Filter values are kept in the form the Admin API takes (RFC 3339 for
// times); the date-time inputs convert for display only. A filter with an
// initial value that the user cleared is written as an empty parameter, so
// the URL can tell "cleared" from "default". Values read from the URL are
// validated like typed ones before any request. Pure, so node --test checks it.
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

/** RFC 3339 date-time with seconds, as the Admin API's `format: date-time` takes it. */
const rfc3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/i;

/**
 * Params whose value the Admin API would reject with 400: ID filters that
 * are not a UUID and time filters that are not an RFC 3339 date-time. Used
 * on submit and on values read from the URL (a hand-edited or stale link),
 * so the page shows a validation message instead of running the query.
 */
export function invalidFilters(filters: readonly Filter[], values: FilterValues): string[] {
  return filters
    .filter((f) => {
      const v = (values[f.param] ?? "").trim();
      if (v === "") return false;
      if (f.kind === "id") return !uuid.test(v);
      if (f.kind === "datetime") return !rfc3339.test(v) || Number.isNaN(Date.parse(v));
      return false;
    })
    .map((f) => f.param);
}

/** One page as the loader needs it; `expected` is the total the server reports, when it reports one. */
export interface LoadedPage<T> {
  items: readonly T[];
  next_cursor?: string | null | undefined;
  expected?: number | undefined;
}

export interface LoadAllLimits {
  /** Most pages fetched. */
  maxPages: number;
  /** Most rows kept; each request asks for at most the rows still allowed. */
  maxRows: number;
  /** Rows asked for per page. */
  pageSize: number;
}

/**
 * Loads every page of a list up to the limits, for lists whose order the UI
 * sets itself and that would be wrong on a partial load (the pending access
 * request queue, oldest decision deadline first). It stops at the last page,
 * when the rows reach the total the server reported (`expected`), or at a
 * limit; `complete` is false when it stopped at a limit with more rows left.
 */
export async function loadAllPages<T>(fetchPage: (cursor: string | undefined, limit: number) => Promise<LoadedPage<T>>, limits: LoadAllLimits): Promise<{ items: T[]; complete: boolean }> {
  const items: T[] = [];
  let cursor: string | undefined;
  for (let pages = 0; ; ) {
    const page = await fetchPage(cursor, Math.min(limits.pageSize, limits.maxRows - items.length));
    pages++;
    items.push(...page.items.slice(0, limits.maxRows - items.length));
    const next = page.next_cursor ?? undefined;
    if (!next || (page.expected !== undefined && items.length >= page.expected)) return { items, complete: true };
    if (pages >= limits.maxPages || items.length >= limits.maxRows) return { items, complete: false };
    cursor = next;
  }
}
