// Rules of the sweepers (global setup: crashed runs; global teardown: this
// run's leftovers), kept free of I/O so that unit/sweep.test.ts covers them.
//
// Concurrent tour runs against one installation are not supported: the
// one-hour rule for enabled identity providers and the approver identity
// provider setting would remove or reset objects of a run that is still
// going, and several features change global settings for their duration.
import { isRunScoped, isStale } from './run';

/** A run-scoped object of a crashed run is removed after this long (24 hours). */
export const staleAfterMs = 24 * 3600 * 1000;

/**
 * An enabled run-scoped identity provider (login.provider-choice,
 * access-requests.approver-idp-ambiguous) is offered on the login pages and
 * makes the approver identity provider ambiguous, so a crashed run's is
 * removed after an hour; the same bound decides when a setting that names a
 * run-scoped provider is cleared.
 */
export const enabledProviderStaleMs = 3600 * 1000;

/** How old a run-scoped object of collection must be before the setup sweeper removes it. */
export function sweepAge(collection: string, item: object): number {
  return collection === '/identity-providers' && (item as { enabled?: unknown }).enabled === true ? enabledProviderStaleMs : staleAfterMs;
}

/**
 * Whether the setup sweeper removes item of collection, whose run-scoped name
 * is name. An object another tool manages (managed_by set, such as the
 * Kubernetes operator's applications) is left to that tool: deleting it
 * only makes the tool create it again; the kit hook's run-end removes the
 * tour's custom resources (issue #327).
 */
export function isSweepable(collection: string, item: object, name: string | undefined, now = Date.now()): boolean {
  // Admin API ManagedBy: {tool, id}.
  const managedBy = (item as { managed_by?: { tool?: unknown } | null }).managed_by;
  if (managedBy && typeof managedBy === 'object' && typeof managedBy.tool === 'string' && managedBy.tool !== '') return false;
  return isStale(name, now, sweepAge(collection, item));
}

export interface ProviderItem {
  id: string;
  display_name?: string;
  enabled?: boolean;
}

/** This run's enabled identity providers, which the teardown removes if a feature could not. */
export function ownEnabledProviders(items: ProviderItem[], runId: string): ProviderItem[] {
  return items.filter((p) => p.enabled === true && isRunScoped(p.display_name, runId));
}

/** Run-scoped Keycloak names (groups, user names) the sweepers remove: this run's, or stale ones. */
export function keycloakSweepable(name: string | undefined, runId: string | undefined, now = Date.now()): boolean {
  if (!name) return false;
  if (runId && isRunScoped(name, runId)) return true;
  return isStale(name, now, staleAfterMs);
}
