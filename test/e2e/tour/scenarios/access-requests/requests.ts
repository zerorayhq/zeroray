// Helpers of the time-limited access features (FR-POL-08 to FR-POL-10,
// FR-ADM-05, ADR-0069): a run-scoped requestable application, requests in
// the portal, decisions in the admin UI, and the checks whether the user
// reaches the application.
import { expect } from '@playwright/test';
import type { AdminActor, TourContext, UserActor } from '../../framework';
import type { AuditEvent, PortalAccessRequest } from '../../framework/api';
import { application, assignPolicy, createLike, firstHttpApp } from '../http-publishing/apps';
import { doc } from '../policies/policy';
import { isPolicyRefusal } from './refusal';

export interface RequestableApp {
  id: string;
  name: string;
  hostname: string;
  policyId: string;
}

/** Plain text a feature uses as the justification; never a secret. */
export const justification = 'Feature tour: checking time-limited access (ADR-0069).';

/**
 * Publishes a run-scoped copy of the profile's HTTP application whose policy
 * holds only a temporary_access rule: nobody may open it without an approved
 * request, and every user with a person identifier may request it for at
 * most maxHours. The policy is removed after the application.
 */
export async function requestableApp(ctx: TourContext, sys: AdminActor, pa: AdminActor, maxHours = 4): Promise<RequestableApp> {
  const template = await application(sys.api, firstHttpApp(ctx.apps('http', 'https')).name);
  const policy = await pa.api.create<{ id: string }>('/policies', {
    name: ctx.name('ar-policy'),
    kind: 'policy',
    document: doc({ rule: 'temporary_access', max_hours: maxHours }),
  });
  ctx.cleanup('delete temporary access policy', () => pa.api.remove(`/policies/${policy.id}`));
  const name = ctx.name('ar');
  const id = await createLike(sys, template, name);
  ctx.cleanup('delete requestable application', () => sys.api.remove(`/applications/${id}`));
  await assignPolicy(pa, id, policy.id);
  const hostname = (await sys.api.get<{ hostname: string }>(`/applications/${id}`)).hostname;
  return { id, name, hostname, policyId: policy.id };
}

/**
 * Ends whatever a feature left open for user and application: cancels a
 * pending request in the portal and revokes an active grant as the Policy
 * Administrator, so that a failed feature leaves no access behind.
 */
export function endAccessAtCleanup(ctx: TourContext, u: UserActor, pa: AdminActor, appId: string): void {
  ctx.cleanup('end open requests and grants', async () => {
    for (const r of await u.api.accessRequests()) {
      if (r.application_id !== appId) continue;
      if (r.status === 'pending') await u.api.cancelRequest(r.id);
    }
    const grants = await pa.api.list<{ id: string; status: string }>('/temporary-grants', { application_id: appId, status: 'active' });
    for (const g of grants) {
      const res = await pa.api.raw('POST', `/temporary-grants/${g.id}:revoke`, { body: { reason: 'Feature tour cleanup.' } });
      if (res.status() >= 300 && res.status() !== 409) throw new Error(`revoke grant ${g.id}: HTTP ${res.status()}`);
    }
  });
}

/** The user's request for the application, newest first. */
export async function ownRequest(u: UserActor, appId: string): Promise<PortalAccessRequest | undefined> {
  return (await u.api.accessRequests()).find((r) => r.application_id === appId);
}

/**
 * Files a request in the portal's Request access page: the application, a
 * preset duration in seconds (one of 1, 2, 4 or 8 hours) or a custom number
 * of minutes, and the justification. Returns the request ID.
 */
export async function requestInPortal(u: UserActor, app: RequestableApp, duration: { seconds: number } | { minutes: number }): Promise<string> {
  await expect(async () => {
    await u.ui.launcher();
    await u.page.getByTestId('nav-request-access').click();
    await expect(u.page.getByTestId('request-form')).toBeVisible({ timeout: 15_000 });
    await expect(u.page.getByTestId('request-application').locator(`option[value="${app.id}"]`)).toBeAttached({ timeout: 5_000 });
  }).toPass({ timeout: 60_000 });
  await u.page.getByTestId('request-application').selectOption(app.id);
  // The page says not to enter secrets, because approvers and the SIEM see the text.
  await expect(u.page.getByTestId('request-secrets-hint')).toBeVisible();
  if ('seconds' in duration) {
    await u.page.locator(`[data-testid="request-preset"][value="${duration.seconds}"]`).check();
  } else {
    await u.page.getByTestId('request-custom').check();
    await u.page.getByTestId('request-minutes').fill(String(duration.minutes));
  }
  // Without a justification nothing is sent and focus moves to the first
  // invalid field (#142).
  await u.page.getByTestId('request-submit').click();
  await expect(u.page.getByTestId('request-justification-error')).toBeVisible();
  await expect(u.page.getByTestId('request-justification')).toBeFocused();
  await u.page.getByTestId('request-justification').fill(justification);
  await u.page.getByTestId('request-submit').click();
  await u.page.waitForURL((url) => url.pathname === '/requests' && url.searchParams.has('created'), { timeout: 30_000 });
  const id = new URL(u.page.url()).searchParams.get('created');
  if (!id) throw new Error('the portal did not name the created request');
  return id;
}

/** Files a request through the portal API (for features whose subject is the decision, not the request). */
export async function requestByApi(u: UserActor, app: RequestableApp, seconds: number): Promise<string> {
  let id = '';
  // A new application reaches the requestable list at once, but retry
  // briefly in case the policy assignment is still being applied.
  await expect(async () => {
    const res = await u.api.requestAccess({ application_id: app.id, duration_seconds: seconds, justification });
    expect(res.status(), `create access request: ${await res.text()}`).toBe(201);
    id = ((await res.json()) as { id: string }).id;
  }).toPass({ timeout: 30_000 });
  return id;
}

/** Approves a request in the admin UI with a duration (hours and minutes) and a comment. */
export async function approveInAdmin(a: AdminActor, requestId: string, opts: { hours?: number; minutes?: number; comment?: string } = {}): Promise<void> {
  await a.ui.goto(`/access-requests/${requestId}`);
  await a.page.getByTestId('approve').click();
  const dialog = a.page.getByTestId('approve-dialog');
  await expect(dialog).toBeVisible();
  if (opts.hours !== undefined) await dialog.getByTestId('approve-hours').fill(String(opts.hours));
  if (opts.minutes !== undefined) await dialog.getByTestId('approve-minutes').fill(String(opts.minutes));
  if (opts.comment) await dialog.getByTestId('approve-comment').fill(opts.comment);
  await dialog.getByTestId('approve-confirm').click();
  await expect(a.page.getByTestId('action-result')).toBeVisible({ timeout: 30_000 });
  await expect(dialog).toHaveCount(0);
}

/** Rejects a request in the admin UI with a comment. */
export async function rejectInAdmin(a: AdminActor, requestId: string, comment: string): Promise<void> {
  await a.ui.goto(`/access-requests/${requestId}`);
  await a.page.getByTestId('reject').click();
  const dialog = a.page.getByTestId('reject-dialog');
  await expect(dialog).toBeVisible();
  await dialog.getByTestId('reject-comment').fill(comment);
  await dialog.getByTestId('reject-confirm').click();
  await expect(a.page.getByTestId('action-result')).toBeVisible({ timeout: 30_000 });
}

/** Revokes a temporary grant in the admin UI with a reason. */
export async function revokeInAdmin(a: AdminActor, grantId: string, reason: string): Promise<void> {
  await a.ui.goto(`/temporary-grants/${grantId}`);
  await a.page.getByTestId('action-revoke').click();
  const dialog = a.page.getByTestId('action-dialog-revoke');
  await expect(dialog).toBeVisible();
  await dialog.getByTestId('action-reason').fill(reason);
  await dialog.getByTestId('action-confirm').click();
  await expect(a.page.getByTestId('action-result')).toBeVisible({ timeout: 30_000 });
}

/** Approves through the Admin API with the administrator's own session (a person, never an API token). */
export async function approveByApi(a: AdminActor, requestId: string, durationSeconds?: number): Promise<{ temporary_grant_id: string }> {
  return a.api.json<{ temporary_grant_id: string }>('POST', `/access-requests/${requestId}:approve`, {
    body: durationSeconds ? { duration_seconds: durationSeconds } : {},
  });
}

/**
 * Whether the data plane refuses the user on the application host by policy
 * (isPolicyRefusal). The redirects are followed as a browser would: without
 * a session cookie of the application host (the user never opened it) the
 * host first sends the browser to the portal's /auth/start, whose handoff
 * ends either at the denied page or with a ticket for the host (IF-6,
 * ADR-0043). A sign-in page of the identity provider, a 403 at another hop
 * or a denied page with another reason is neither refused nor served: the
 * check throws.
 */
export async function refused(u: UserActor, app: RequestableApp): Promise<boolean> {
  const original = '/';
  let url = `https://${app.hostname}${original}`;
  const hops: string[] = [];
  for (let i = 0; i < 10; i++) {
    const res = await u.page.request.get(url, { maxRedirects: 0, failOnStatusCode: false });
    const next = new URL(url);
    hops.push(`${res.status()} ${next.host}${next.pathname}${next.pathname === '/.zeroray/denied' ? next.search : ''}`);
    const body = res.status() === 403 ? await res.text().catch(() => '') : undefined;
    if (isPolicyRefusal({ status: res.status(), url: next, body }, app.hostname, original)) return true;
    if (res.status() === 403 || next.pathname.startsWith('/.zeroray/denied')) break;
    const location = res.headers().location;
    if (res.status() >= 300 && res.status() < 400 && location) {
      url = new URL(location, url).toString();
      continue;
    }
    if (res.status() < 300 && next.hostname === app.hostname && !next.pathname.startsWith('/.zeroray/')) return false;
    break;
  }
  throw new Error(`neither refused nor served on ${app.hostname}: ${hops.join(' > ')}`);
}

/** Opens the application in the user's page and waits until it is shown on its own host. */
export async function openApp(u: UserActor, app: RequestableApp): Promise<void> {
  await expect(async () => {
    await u.page.goto(`https://${app.hostname}/`, { waitUntil: 'domcontentloaded' });
    expect(new URL(u.page.url()).hostname).toBe(app.hostname);
    expect(u.page.url()).not.toContain('/.zeroray/');
  }).toPass({ timeout: 90_000 });
}

/** Waits until the audit log holds every action (class access) for the application since the feature started. */
export async function expectAudited(a: AdminActor, since: Date, appId: string, actions: string[]): Promise<AuditEvent[]> {
  let events: AuditEvent[] = [];
  await expect
    .poll(
      async () => {
        events = await a.api.auditSince(since, { class: 'access', target_id: appId });
        const seen = new Set(events.map((e) => e.action));
        return actions.filter((x) => !seen.has(x));
      },
      { timeout: 60_000, intervals: [2_000], message: `audit actions for application ${appId}` },
    )
    .toEqual([]);
  return events;
}
