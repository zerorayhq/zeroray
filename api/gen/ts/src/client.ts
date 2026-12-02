// Typed fetch clients for the ZeroRay REST contracts (issue #9). The
// paths and types come from the generated files; openapi-fetch checks paths,
// parameters and bodies at compile time. Hand-written; not generated.
import createClient, { type ClientOptions } from "openapi-fetch";
import type { paths as AdminPaths } from "./admin.ts";
import type { paths as EnrollPaths } from "./enroll.ts";
import type { paths as PortalPaths } from "./portal.ts";
import type { paths as WebhookPaths } from "./webhook.ts";

/** Admin API (IF-1). baseUrl ends with /api/admin/v1. */
export const createAdminClient = (options: ClientOptions) => createClient<AdminPaths>(options);

/** Enrollment API (IF-4). baseUrl is the tunnel endpoint origin. */
export const createEnrollClient = (options: ClientOptions) => createClient<EnrollPaths>(options);

/** Portal API (IF-6). baseUrl ends with /api/portal/v1. */
export const createPortalClient = (options: ClientOptions) => createClient<PortalPaths>(options);

/** IF-9 verdict API of the control plane. */
export const createWebhookClient = (options: ClientOptions) => createClient<WebhookPaths>(options);
