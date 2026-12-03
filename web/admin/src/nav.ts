// Navigation of the admin areas (section 5.8). An entry is shown only when
// one of the principal's roles may call its read operation (section 5.9).
import type { MessageKey } from "./i18n/catalog.ts";
import type { OperationId } from "./generated/operations.ts";

export interface NavItem {
  href: string;
  label: MessageKey;
  op: OperationId;
}

/**
 * The entry that shows the number of pending access requests to principals
 * who may decide them (ADR-0069 decision 8). Kept out of the entries, whose
 * one-line form the tour-coverage guard reads.
 */
export const pendingBadgeHref = "/access-requests";

export interface NavGroup {
  label: MessageKey;
  items: NavItem[];
}

export const navigation: NavGroup[] = [
  {
    label: "navGroup.overview",
    items: [
      { href: "/", label: "nav.dashboard", op: "getDashboard" },
      { href: "/issues", label: "nav.issues", op: "listIssues" },
    ],
  },
  {
    label: "navGroup.access",
    items: [
      { href: "/applications", label: "nav.applications", op: "listApplications" },
      { href: "/policies", label: "nav.policies", op: "listPolicies" },
      { href: "/webhook-endpoints", label: "nav.webhookEndpoints", op: "listWebhookEndpoints" },
    ],
  },
  {
    // Time-limited access (FR-ADM-05, priority L, ADR-0069): the only areas
    // an Access Approver sees.
    label: "navGroup.requests",
    items: [
      { href: "/access-requests", label: "nav.accessRequests", op: "listAccessRequests" },
      { href: "/temporary-grants", label: "nav.temporaryGrants", op: "listTemporaryGrants" },
    ],
  },
  {
    label: "navGroup.connectivity",
    items: [
      { href: "/ray-groups", label: "nav.rayGroups", op: "listRayGroups" },
      { href: "/rays", label: "nav.rays", op: "listRays" },
      { href: "/enrollment-tokens", label: "nav.enrollmentTokens", op: "listEnrollmentTokens" },
    ],
  },
  {
    label: "navGroup.identity",
    items: [
      { href: "/identity-providers", label: "nav.identityProviders", op: "listIdentityProviders" },
      { href: "/sessions", label: "nav.sessions", op: "listSessions" },
    ],
  },
  {
    label: "navGroup.security",
    items: [{ href: "/certificates", label: "nav.certificates", op: "listCertificates" }],
  },
  {
    label: "navGroup.audit",
    items: [
      { href: "/audit-events", label: "nav.auditEvents", op: "listAuditEvents" },
      { href: "/recordings", label: "nav.recordings", op: "listRecordings" },
      { href: "/siem-destinations", label: "nav.siemDestinations", op: "listSiemDestinations" },
    ],
  },
  {
    label: "navGroup.system",
    items: [
      { href: "/settings", label: "nav.settings", op: "getSettings" },
      { href: "/admin-role-mappings", label: "nav.adminRoleMappings", op: "listAdminRoleMappings" },
      { href: "/api-tokens", label: "nav.apiTokens", op: "listApiTokens" },
    ],
  },
];

/** True when `href` is the active entry for the current path. */
export function isActive(href: string, path: string): boolean {
  return href === "/" ? path === "/" : path === href || path.startsWith(`${href}/`);
}
