// Role-aware UI (section 5.9, FR-ADM-02). What a role may do comes from the
// contract's x-zeroray-roles lists (src/generated/operations.ts), the same
// lists the control plane's RBAC middleware is generated from, so the UI
// never offers a control the API would refuse.
import { operations, type OperationId } from "./generated/operations.ts";

export const roles = ["System Administrator", "Policy Administrator", "Auditor", "Access Approver"] as const;
export type Role = (typeof roles)[number];

export function isRole(v: string): v is Role {
  return (roles as readonly string[]).includes(v);
}

/** True when any of the principal's roles may call the operation. */
export function can(principalRoles: readonly string[], op: OperationId): boolean {
  const allowed: readonly string[] = operations[op].roles;
  return principalRoles.some((r) => allowed.includes(r));
}

/**
 * The landing page of a principal: the dashboard, or for a role that may
 * not open it (the Access Approver, priority L, ADR-0069) the access request
 * queue.
 */
export function homePath(principalRoles: readonly string[]): string {
  if (can(principalRoles, "getDashboard")) return "/";
  if (can(principalRoles, "listAccessRequests")) return "/access-requests";
  return "/";
}
