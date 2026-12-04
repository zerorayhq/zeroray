// Helpers of the HTTP publishing features: the profile's existing HTTP
// application as a template for run-scoped ones.
import { expect } from '@playwright/test';
import type { AdminApi, Item } from '../../framework/api';
import type { AdminActor, ExistingApp } from '../../framework';

export interface Application extends Item {
  name: string;
  slug: string;
  protocol: string;
  hostname: string;
  target: { host: string; port: number };
  ray_group_id: string;
  policy_id?: string | null;
  http?: { tls_verify?: boolean };
}

export async function application(api: AdminApi, name: string): Promise<Application> {
  const found = (await api.list<Application>('/applications')).find((a) => a.name === name);
  if (!found) throw new Error(`application "${name}" does not exist`);
  return api.get<Application>(`/applications/${found.id}`);
}

/** Creates an application in the admin UI like template, with overrides; returns its ID. */
export async function createLike(
  admin: AdminActor,
  template: Application,
  name: string,
  overrides: { protocol?: string; port?: number; tlsVerify?: boolean; identityHeaders?: boolean; caBundle?: string } = {},
): Promise<string> {
  const protocol = overrides.protocol ?? template.protocol;
  const values: Record<string, string | boolean> = {
    name,
    slug: name,
    protocol,
    'target.host': template.target.host,
    'target.port': String(overrides.port ?? template.target.port),
    ray_group_id: template.ray_group_id,
  };
  if (protocol === 'https') values['http.tls_verify'] = overrides.tlsVerify ?? template.http?.tls_verify ?? true;
  if (protocol === 'https' && overrides.caBundle !== undefined) values['http.ca_bundle_pem'] = overrides.caBundle;
  if (overrides.identityHeaders !== undefined) values['http.identity_headers'] = overrides.identityHeaders;
  return admin.ui.create('applications', values);
}

/** Assigns policyId to application id in the admin UI (Policy Administrator). */
export async function assignPolicy(admin: AdminActor, id: string, policyId: string): Promise<void> {
  await admin.ui.goto(`/applications/${id}`);
  const box = admin.page.getByTestId('policy-assignment');
  await expect(box).toBeVisible();
  await box.getByTestId('assignment-select').selectOption(policyId);
  await box.getByTestId('assignment-save').click();
  await expect(admin.page.getByTestId('assignment-saved')).toBeVisible({ timeout: 30_000 });
}

export function firstHttpApp(apps: ExistingApp[]): ExistingApp {
  const app = apps[0];
  if (!app) throw new Error('the profile names no existing HTTP application');
  return app;
}
