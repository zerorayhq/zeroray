// Entry point of @zeroray/api. Each contract is a namespace because
// the generated `paths`, `components` and `operations` names repeat per file.
export type * as admin from "./admin.ts";
export type * as enroll from "./enroll.ts";
export type * as portal from "./portal.ts";
export type * as webhook from "./webhook.ts";
export { createAdminClient, createEnrollClient, createPortalClient, createWebhookClient } from "./client.ts";
