// API clients on a signed-in browser context: the Admin API (IF-1) with the
// admin session of a System Administrator, Policy Administrator or Auditor,
// and the portal API (IF-6) with a user session. The UI acts, the API checks
// what it did ("oracle"), so a screen that looks right over a wrong backend
// state still fails.
import type { APIRequestContext, APIResponse } from '@playwright/test';

export class ApiError extends Error {
  constructor(
    readonly method: string,
    readonly path: string,
    readonly status: number,
    readonly body: string,
  ) {
    super(`${method} ${path}: HTTP ${status}${body ? `: ${body.slice(0, 300)}` : ''}`);
  }
}

abstract class Client {
  private csrf: string | undefined;

  constructor(
    protected readonly request: APIRequestContext,
    readonly base: string,
  ) {}

  protected abstract csrfFromMe(me: unknown): string | null | undefined;

  async me<T = Record<string, unknown>>(): Promise<T> {
    return this.json<T>('GET', '/me');
  }

  private async token(): Promise<string | undefined> {
    if (this.csrf === undefined) this.csrf = this.csrfFromMe(await this.me()) ?? '';
    return this.csrf || undefined;
  }

  /** Sends a request and returns the raw response (no status check). */
  async raw(method: string, path: string, opts: { body?: unknown; query?: Record<string, string>; headers?: Record<string, string> } = {}): Promise<APIResponse> {
    const headers: Record<string, string> = { Accept: 'application/json', ...opts.headers };
    if (method !== 'GET' && method !== 'HEAD') {
      const t = await this.token();
      if (t) headers['X-Zeroray-CSRF'] = t;
    }
    let url = this.base + path;
    if (opts.query && Object.keys(opts.query).length > 0) url += '?' + new URLSearchParams(opts.query).toString();
    return this.request.fetch(url, { method, headers, data: opts.body, failOnStatusCode: false, maxRedirects: 0 });
  }

  async json<T>(method: string, path: string, opts: { body?: unknown; query?: Record<string, string>; headers?: Record<string, string> } = {}): Promise<T> {
    const res = await this.raw(method, path, opts);
    if (res.status() >= 300) throw new ApiError(method, path, res.status(), await res.text());
    if (res.status() === 204) return undefined as T;
    return (await res.json()) as T;
  }
}

export interface Item {
  id: string;
  etag?: string;
  name?: string;
  [k: string]: unknown;
}

export class AdminApi extends Client {
  protected csrfFromMe(me: unknown): string | null | undefined {
    return (me as { csrf_token?: string | null }).csrf_token;
  }

  async get<T = Item>(path: string, query?: Record<string, string>): Promise<T> {
    return this.json<T>('GET', path, { query });
  }

  /** All items of a collection, following cursors (at most 2000). */
  async list<T = Item>(collection: string, query: Record<string, string> = {}): Promise<T[]> {
    const out: T[] = [];
    let cursor: string | undefined;
    do {
      const page = await this.get<{ items: T[]; next_cursor?: string | null }>(collection, { limit: '200', ...query, ...(cursor ? { cursor } : {}) });
      out.push(...page.items);
      cursor = page.next_cursor ?? undefined;
    } while (cursor && out.length < 2000);
    return out;
  }

  async create<T = Item>(collection: string, body: unknown): Promise<T> {
    return this.json<T>('POST', collection, { body });
  }

  /** JSON merge patch with the current ETag. */
  async patch<T = Item>(path: string, body: unknown): Promise<T> {
    const current = await this.raw('GET', path);
    if (current.status() !== 200) throw new ApiError('GET', path, current.status(), await current.text());
    const etag = current.headers().etag ?? '';
    return this.json<T>('PATCH', path, { body, headers: { 'If-Match': etag, 'Content-Type': 'application/merge-patch+json' } });
  }

  /** Deletes with the current ETag; a missing resource counts as deleted. */
  async remove(path: string): Promise<void> {
    const current = await this.raw('GET', path);
    if (current.status() === 404) return;
    const res = await this.raw('DELETE', path, { headers: { 'If-Match': current.headers().etag ?? '*' } });
    if (res.status() >= 300 && res.status() !== 404) throw new ApiError('DELETE', path, res.status(), await res.text());
  }

  /** Audit events of this run since an instant, newest first. */
  async auditSince(from: Date, query: Record<string, string> = {}): Promise<AuditEvent[]> {
    return this.list<AuditEvent>('/audit-events', { from: from.toISOString(), ...query });
  }
}

export interface AuditEvent {
  id: string;
  time: string;
  class: 'access' | 'auth' | 'admin' | 'system';
  action: string;
  outcome: string;
  actor?: Record<string, unknown>;
  target?: Record<string, unknown>;
  session_id?: string;
  details?: Record<string, unknown>;
}

export interface PortalMe {
  user: { id: string; display_name: string; email?: string | null; idp_id: string };
  session: { id: string; created_at: string; idle_expires_at: string; expires_at: string; amr?: string[] };
  csrf_token: string;
}

export interface PortalApp {
  id: string;
  name: string;
  kind: 'http' | 'remote';
  protocol?: 'rdp' | 'vnc' | 'ssh' | 'telnet';
  url: string | null;
  recording: { mode: 'on' | 'required' } | null;
  /** End of access from an approved access request (ADR-0069). */
  temporary_access_until?: string | null;
}

/** An application the user may request time-limited access to (IF-6, ADR-0069). */
export interface RequestableApp {
  id: string;
  name: string;
  kind: 'http' | 'remote';
  max_duration_seconds: number;
  min_duration_seconds: number;
}

/** The user's own access request as the portal API shows it (IF-6, ADR-0069). */
export interface PortalAccessRequest {
  id: string;
  application_id: string;
  application_name: string;
  status: 'pending' | 'approved' | 'rejected' | 'cancelled' | 'expired';
  duration_seconds: number;
  justification: string;
  decision_comment: string | null;
  decision_deadline: string;
  grant: { not_before: string; not_after: string; revoked_at: string | null; status: 'active' | 'expired' | 'revoked' } | null;
}

export class PortalApi extends Client {
  protected csrfFromMe(me: unknown): string | null | undefined {
    return (me as { csrf_token?: string }).csrf_token;
  }

  async applications(): Promise<PortalApp[]> {
    return (await this.json<{ items: PortalApp[] }>('GET', '/applications')).items;
  }

  async launch(id: string): Promise<APIResponse> {
    return this.raw('POST', `/applications/${encodeURIComponent(id)}:launch`, { body: {} });
  }

  async requestable(): Promise<RequestableApp[]> {
    return (await this.json<{ items: RequestableApp[] }>('GET', '/requestable-applications')).items;
  }

  async accessRequests(): Promise<PortalAccessRequest[]> {
    return (await this.json<{ items: PortalAccessRequest[] }>('GET', '/access-requests')).items;
  }

  async requestAccess(body: { application_id: string; duration_seconds: number; justification: string }): Promise<APIResponse> {
    return this.raw('POST', '/access-requests', { body });
  }

  async cancelRequest(id: string): Promise<APIResponse> {
    return this.raw('POST', `/access-requests/${encodeURIComponent(id)}:cancel`, { body: {} });
  }

  async logout(): Promise<APIResponse> {
    return this.raw('POST', '/logout', { body: {} });
  }
}
