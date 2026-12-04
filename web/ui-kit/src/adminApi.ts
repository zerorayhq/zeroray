// Admin API (IF-1) client of the admin UI. Paths are relative to
// /api/admin/v1. It adds the session-bound CSRF token to every non-GET
// call (section 8.3), turns RFC 9457 problems into ApiError, returns the
// ETag of every response and sends If-Match where the caller passes one.
//
// The generated types of @zeroray/api describe the bodies; this client
// stays untyped at the transport level so the generic resource pages can
// share it.

export const adminApiBase = "/api/admin/v1";

/**
 * One field-level validation error of a problem document: the contract's
 * Problem.errors[] item (IF-1), a JSON pointer into the request body and
 * the explanation in `detail`.
 */
export interface ProblemField {
  pointer?: string;
  detail?: string;
  code?: string;
}

/**
 * Reads Problem.errors[] defensively: items that are not objects are
 * dropped and only string members are kept, so a malformed problem
 * document never breaks the error display.
 */
export function problemErrors(raw: unknown): ProblemField[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const out: ProblemField[] = [];
  for (const item of raw) {
    if (typeof item !== "object" || item === null) continue;
    const r = item as Record<string, unknown>;
    const f: ProblemField = {};
    if (typeof r.pointer === "string") f.pointer = r.pointer;
    if (typeof r.detail === "string") f.detail = r.detail;
    if (typeof r.code === "string") f.code = r.code;
    if (f.pointer !== undefined || f.detail !== undefined || f.code !== undefined) out.push(f);
  }
  return out;
}

/** Turns a parsed error body (a problem document or anything else) into an ApiError. */
export function problemToError(status: number, parsed: unknown): ApiError {
  const p = typeof parsed === "object" && parsed !== null ? (parsed as Record<string, unknown>) : {};
  return new ApiError({
    status,
    code: typeof p.code === "string" ? p.code : undefined,
    title: typeof p.title === "string" ? p.title : undefined,
    detail: typeof p.detail === "string" ? p.detail : undefined,
    requestId: typeof p.request_id === "string" ? p.request_id : undefined,
    errors: problemErrors(p.errors),
  });
}

/** A failed Admin API call. status 0 means the server was not reached. */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string | undefined;
  readonly title: string | undefined;
  readonly detail: string | undefined;
  readonly requestId: string | undefined;
  readonly errors: readonly ProblemField[];

  constructor(init: {
    status: number;
    code?: string | undefined;
    title?: string | undefined;
    detail?: string | undefined;
    requestId?: string | undefined;
    errors?: readonly ProblemField[] | undefined;
  }) {
    super(`admin API error ${init.status}${init.code ? ` (${init.code})` : ""}`);
    this.name = "ApiError";
    this.status = init.status;
    this.code = init.code;
    this.title = init.title;
    this.detail = init.detail;
    this.requestId = init.requestId;
    this.errors = init.errors ?? [];
  }
}

export function isApiError(e: unknown, status?: number): e is ApiError {
  return e instanceof ApiError && (status === undefined || e.status === status);
}

export interface ApiResult<T> {
  data: T;
  etag: string | undefined;
  status: number;
}

export interface RequestOptions {
  query?: Record<string, string | number | boolean | undefined | null>;
  body?: unknown;
  /** Sent as If-Match. */
  ifMatch?: string | undefined;
  /** "merge" sends application/merge-patch+json (PATCH bodies, IF-1). */
  contentType?: "json" | "merge";
  signal?: AbortSignal;
}

let csrfToken: string | null = null;
let language = "en";

/** Set from GET /me after login; sent as X-Zeroray-CSRF. */
export function setCsrfToken(token: string | null | undefined): void {
  csrfToken = token ?? null;
}

/** Sent as Accept-Language. */
export function setApiLanguage(lang: string): void {
  language = lang;
}

export function buildUrl(path: string, query?: RequestOptions["query"]): string {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(query ?? {})) {
    if (v !== undefined && v !== null && v !== "") qs.set(k, String(v));
  }
  const s = qs.toString();
  return `${adminApiBase}${path}${s ? `?${s}` : ""}`;
}

/** Joins path segments, encoding each dynamic part. */
export function resourcePath(collection: string, id?: string, suffix = ""): string {
  return id === undefined ? collection : `${collection}/${encodeURIComponent(id)}${suffix}`;
}

export async function request<T = unknown>(method: string, path: string, options: RequestOptions = {}): Promise<ApiResult<T>> {
  const headers: Record<string, string> = { Accept: "application/json, application/problem+json", "Accept-Language": language };
  if (method !== "GET" && method !== "HEAD" && csrfToken) headers["X-Zeroray-CSRF"] = csrfToken;
  if (options.ifMatch) headers["If-Match"] = options.ifMatch;
  let body: string | undefined;
  if (options.body !== undefined) {
    headers["Content-Type"] = options.contentType === "merge" ? "application/merge-patch+json" : "application/json";
    body = JSON.stringify(options.body);
  }
  let response: Response;
  try {
    const init: RequestInit = { method, headers, credentials: "same-origin" };
    if (body !== undefined) init.body = body;
    if (options.signal) init.signal = options.signal;
    response = await fetch(buildUrl(path, options.query), init);
  } catch (e) {
    if (e instanceof DOMException && e.name === "AbortError") throw e;
    throw new ApiError({ status: 0 });
  }
  const etag = response.headers.get("ETag") ?? undefined;
  const text = response.status === 204 ? "" : await response.text();
  let parsed: unknown = undefined;
  if (text !== "") {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = text;
    }
  }
  if (!response.ok) throw problemToError(response.status, parsed);
  const objEtag =
    typeof parsed === "object" && parsed !== null && typeof (parsed as { etag?: unknown }).etag === "string"
      ? ((parsed as { etag: string }).etag)
      : undefined;
  return { data: parsed as T, etag: etag ?? objEtag, status: response.status };
}

export const api = {
  get: <T>(path: string, query?: RequestOptions["query"], signal?: AbortSignal) => {
    const options: RequestOptions = {};
    if (query) options.query = query;
    if (signal) options.signal = signal;
    return request<T>("GET", path, options);
  },
  post: <T>(path: string, body?: unknown, ifMatch?: string) =>
    request<T>("POST", path, body === undefined ? (ifMatch ? { ifMatch } : {}) : ifMatch ? { body, ifMatch } : { body }),
  put: <T>(path: string, body: unknown, ifMatch?: string) => request<T>("PUT", path, ifMatch ? { body, ifMatch } : { body }),
  patch: <T>(path: string, body: unknown, ifMatch: string | undefined) =>
    request<T>("PATCH", path, { body, ifMatch, contentType: "merge" }),
  del: (path: string, ifMatch?: string) => request<undefined>("DELETE", path, ifMatch ? { ifMatch } : {}),
};

/** A page of a collection (IF-1 cursor pagination). */
export interface Page<T> {
  items: T[];
  next_cursor: string | null;
}

/**
 * A call whose success body is not JSON (recording stream and export): the
 * same headers and problem handling as request, returning the raw response.
 */
export async function requestRaw(method: string, path: string, accept = "application/octet-stream", extraHeaders: Record<string, string> = {}): Promise<Response> {
  const headers: Record<string, string> = { ...extraHeaders, Accept: `${accept}, application/problem+json`, "Accept-Language": language };
  if (method !== "GET" && method !== "HEAD" && csrfToken) headers["X-Zeroray-CSRF"] = csrfToken;
  let response: Response;
  try {
    response = await fetch(buildUrl(path), { method, headers, credentials: "same-origin" });
  } catch {
    throw new ApiError({ status: 0 });
  }
  if (!response.ok) {
    let p: unknown = undefined;
    try {
      p = await response.json();
    } catch {
      // not a problem document
    }
    throw problemToError(response.status, p);
  }
  return response;
}
