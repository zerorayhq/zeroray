// Context help (section 5.8, FR-ADM-01, FR-UI-01): one Markdown page per
// admin page and language under web/admin/help/<language>/<key>.md, shipped
// with the build. scripts/check-help.mjs fails the build when a page is
// missing or empty in any shipped language (ADR-0057).
import type { Language } from "@zeroray/ui-kit";

export const helpKeys = [
  "login",
  "dashboard",
  "issues",
  "applications",
  "policies",
  "webhook-endpoints",
  "access-requests",
  "temporary-grants",
  "ray-groups",
  "rays",
  "enrollment-tokens",
  "identity-providers",
  "sessions",
  "certificates",
  "audit-events",
  "recordings",
  "siem-destinations",
  "settings",
  "admin-role-mappings",
  "api-tokens",
] as const;

export type HelpKey = (typeof helpKeys)[number];

const files = import.meta.glob("../help/*/*.md", { query: "?raw", import: "default", eager: true }) as Record<string, string>;

export function helpSource(language: Language, key: HelpKey): string {
  return files[`../help/${language}/${key}.md`] ?? files[`../help/en/${key}.md`] ?? "";
}
