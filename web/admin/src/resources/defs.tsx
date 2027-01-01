// The Admin API resources (IF-1) as the admin UI shows them: one definition
// per area of section 5.8 that follows the plain CRUD pattern. Policies,
// audit events, recordings, settings and the dashboard have their own pages
// and reuse parts of these definitions.
import { api, resourcePath } from "@zeroray/ui-kit";
import type { MessageKey } from "../i18n/catalog.ts";
import { RefLabel } from "../components/refs.tsx";
import { ManagedCell } from "../components/Managed.tsx";
import { CaPinField, CaPinValue } from "../components/CaPin.tsx";
import { caPin } from "./caPin.ts";
import { StateBadge } from "./display.tsx";
import { entraScopesOk, personIdClaimApplies } from "./idpRules.ts";
import type { Option, RefSource, ResourceDef, Values } from "./types.ts";

type Item = Record<string, unknown>;

const s = (v: unknown): string => (v === null || v === undefined ? "" : String(v));
const get = (o: unknown, path: string): unknown =>
  path.split(".").reduce<unknown>((cur, p) => (typeof cur === "object" && cur !== null ? (cur as Item)[p] : undefined), o);

function opts(prefix: string, values: readonly string[]): Option[] {
  return values.map((v) => ({ value: v, label: `${prefix}.${v}` as MessageKey }));
}

export const roleOptions: Option[] = [
  { value: "System Administrator", label: "role.system" },
  { value: "Policy Administrator", label: "role.policy" },
  { value: "Auditor", label: "role.auditor" },
  // Decides access requests and nothing else (FR-ADM-05, priority L, ADR-0069).
  { value: "Access Approver", label: "role.approver" },
];

export const enumOptions = {
  protocol: opts("enum.protocol", ["http", "https", "rdp", "vnc", "ssh", "telnet"]),
  idpType: opts("enum.idpType", ["keycloak", "entra"]),
  credentialsMode: opts("enum.credentialsMode", ["prompt", "stored"]),
  rdpSecurity: opts("enum.rdpSecurity", ["nla", "tls", "rdp", "any"]),
  recordingMode: opts("enum.recordingMode", ["off", "on", "required"]),
  rayState: opts("enum.rayState", ["online", "offline", "draining", "revoked"]),
  tokenKind: opts("enum.tokenKind", ["ray", "dataplane"]),
  tokenState: opts("enum.tokenState", ["active", "used", "expired", "revoked"]),
  certSource: opts("enum.certSource", ["self_signed", "kubernetes_secret", "upload", "acme"]),
  certStatus: opts("enum.certStatus", ["pending", "valid", "expiring", "expired", "failed"]),
  acmeChallenge: opts("enum.acmeChallenge", ["dns-01", "http-01", "tls-alpn-01"]),
  transport: opts("enum.transport", ["tcp_tls", "udp"]),
  siemFormat: opts("enum.siemFormat", ["cef", "kv"]),
  auditClass: opts("enum.auditClass", ["access", "auth", "admin", "system"]),
  inboundAuth: opts("enum.inboundAuth", ["hmac", "mutual_tls"]),
  policyKind: opts("enum.policyKind", ["policy", "sub_policy"]),
  issueState: opts("enum.issueState", ["open", "resolved"]),
  severity: opts("enum.severity", ["critical", "warning", "info"]),
  active: [
    { value: "true", label: "enum.active.true" },
    { value: "false", label: "enum.active.false" },
  ] as Option[],
};

const enumLabel = (options: readonly Option[], v: unknown): MessageKey | undefined => options.find((o) => o.value === v)?.label;

export const refs = {
  rayGroups: { collection: "/ray-groups", op: "listRayGroups", label: (i) => s(i.name) } satisfies RefSource,
  identityProviders: { collection: "/identity-providers", op: "listIdentityProviders", label: (i) => s(i.display_name) } satisfies RefSource,
  policies: { collection: "/policies", op: "listPolicies", query: { kind: "policy" }, label: (i) => s(i.name) } satisfies RefSource,
  subPolicies: { collection: "/policies", op: "listPolicies", query: { kind: "sub_policy" }, label: (i) => s(i.name) } satisfies RefSource,
  allPolicies: { collection: "/policies", op: "listPolicies", label: (i) => s(i.name) } satisfies RefSource,
  webhookEndpoints: { collection: "/webhook-endpoints", op: "listWebhookEndpoints", label: (i) => s(i.name) } satisfies RefSource,
  applications: { collection: "/applications", op: "listApplications", label: (i) => s(i.name) } satisfies RefSource,
};

const isHttp = (v: Values) => v.protocol === "http" || v.protocol === "https";
const isRemote = (v: Values) => ["rdp", "vnc", "ssh", "telnet"].includes(String(v.protocol ?? ""));
const storedCreds = (v: Values) => isRemote(v) && v["remote.credentials.mode"] === "stored";

const created = { label: "field.createdAt", render: (i: Item, c: { dt: (v: string) => string }) => c.dt(s(i.created_at)) } as const;
/** "Managed by <tool>" with the tool's reference (ADR-0085 decision 8, FR-ADM-03). */
const managedColumn = { key: "managed", header: "field.managedBy", render: (i: Item) => <ManagedCell item={i} /> } as const;
const updated = { label: "field.updatedAt", render: (i: Item, c: { dt: (v: string) => string }) => c.dt(s(i.updated_at)) } as const;

export const identityProviders: ResourceDef<Item> = {
  key: "identity-providers",
  collection: "/identity-providers",
  title: "nav.identityProviders",
  singular: "resource.identityProvider",
  help: "identity-providers",
  ops: { list: "listIdentityProviders", get: "getIdentityProvider", create: "createIdentityProvider", update: "updateIdentityProvider", remove: "deleteIdentityProvider" },
  deleteIfMatch: true,
  name: (i) => s(i.display_name),
  columns: [
    { key: "name", header: "field.displayName", render: (i) => s(i.display_name), primary: true },
    { key: "type", header: "field.idpType", render: (i, c) => c.t(enumLabel(enumOptions.idpType, i.type) ?? "common.empty") },
    { key: "issuer", header: "field.issuer", render: (i) => s(i.issuer) },
    { key: "enabled", header: "field.enabled", render: (i, c) => (i.enabled ? c.t("common.yes") : c.t("common.no")) },
  ],
  fields: [
    { path: "display_name", label: "field.displayName", kind: "text", required: true, maxLength: 100 },
    { path: "type", label: "field.idpType", kind: "select", options: enumOptions.idpType, required: true, onUpdate: false, initial: "keycloak" },
    { path: "issuer", label: "field.issuer", hint: "hint.issuer", kind: "text", inputType: "url", required: true, pattern: /^https:\/\/\S+$/, patternMessage: "form.error.https" },
    { path: "client_id", label: "field.clientId", kind: "text", required: true },
    { path: "client_secret", label: "field.clientSecret", kind: "secret", required: true, secretSet: "client_secret_set" },
    {
      path: "scopes",
      label: "field.scopes",
      hint: "hint.scopes",
      kind: "lines",
      initial: ["openid", "profile", "email"],
      // An Entra ID token carries oid, the person identifier of access request
      // decisions, only with the profile scope; the API refuses it otherwise
      // (FR-ADM-05, ADR-0069 decision 5).
      check: entraScopesOk,
      patternMessage: "form.error.entraProfile",
    },
    { path: "claims.username", label: "field.claimUsername", kind: "text", initial: "preferred_username" },
    { path: "claims.email", label: "field.claimEmail", kind: "text", initial: "email" },
    { path: "claims.display_name", label: "field.claimDisplayName", kind: "text", initial: "name" },
    { path: "claims.groups", label: "field.claimGroups", hint: "hint.claimGroups", kind: "text", initial: "groups" },
    // Keycloak only: Entra ID always identifies a person by tid and oid, and
    // the API rejects the field there (FR-ADM-05, ADR-0069 decision 5).
    { path: "person_id_claim", label: "field.personIdClaim", hint: "hint.personIdClaim", kind: "text", maxLength: 100, when: personIdClaimApplies },
    { path: "entra.tenant_id", label: "field.tenantId", kind: "text", required: true, when: (v) => v.type === "entra", pattern: /^[0-9a-fA-F-]{36}$/ },
    { path: "entra.resolve_group_overage", label: "field.groupOverage", hint: "hint.groupOverage", kind: "checkbox", initial: true, when: (v) => v.type === "entra" },
    { path: "email_domains", label: "field.emailDomains", hint: "hint.emailDomains", kind: "lines" },
    { path: "admin_client.client_id", label: "field.adminClientId", hint: "hint.adminClient", kind: "text", confirmClear: "form.confirmAdminClientRemoval", confirmReplace: "form.confirmAdminClientReplace" },
    { path: "admin_client.client_secret", label: "field.adminClientSecret", kind: "secret", required: true, secretSet: "admin_client.client_secret_set", when: (v) => s(v["admin_client.client_id"]) !== "" },
    { path: "enabled", label: "field.enabled", kind: "checkbox", initial: true },
  ],
  details: [created, updated],
};

export const applications: ResourceDef<Item> = {
  key: "applications",
  collection: "/applications",
  title: "nav.applications",
  singular: "resource.application",
  help: "applications",
  ops: { list: "listApplications", get: "getApplication", create: "createApplication", update: "updateApplication", remove: "deleteApplication" },
  deleteIfMatch: true,
  name: (i) => s(i.name),
  columns: [
    { key: "name", header: "field.name", render: (i) => s(i.name), primary: true },
    { key: "protocol", header: "field.protocol", render: (i, c) => c.t(enumLabel(enumOptions.protocol, i.protocol) ?? "common.empty") },
    { key: "hostname", header: "field.hostname", render: (i) => s(i.hostname) },
    { key: "target", header: "field.target", render: (i) => `${s(get(i, "target.host"))}:${s(get(i, "target.port"))}` },
    { key: "group", header: "field.rayGroup", render: (i) => <RefLabel source={refs.rayGroups} id={s(i.ray_group_id)} /> },
    { key: "policy", header: "field.policy", render: (i, c) => (i.policy_id ? <RefLabel source={refs.allPolicies} id={s(i.policy_id)} /> : c.t("application.noPolicy")) },
    { key: "enabled", header: "field.enabled", render: (i, c) => (i.enabled ? c.t("common.yes") : c.t("common.no")) },
    managedColumn,
  ],
  filters: [
    { param: "q", label: "field.search", kind: "text" },
    { param: "protocol", label: "field.protocol", kind: "select", options: enumOptions.protocol },
    { param: "ray_group_id", label: "field.rayGroup", kind: "ref", ref: refs.rayGroups },
  ],
  fields: [
    { path: "name", label: "field.name", kind: "text", required: true, maxLength: 100 },
    { path: "description", label: "field.description", kind: "textarea", maxLength: 500 },
    { path: "slug", label: "field.slug", hint: "hint.slug", kind: "text", required: true, pattern: /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/, patternMessage: "form.error.slug" },
    { path: "protocol", label: "field.protocol", kind: "select", options: enumOptions.protocol, required: true, initial: "https" },
    { path: "target.host", label: "field.targetHost", hint: "hint.targetHost", kind: "text", required: true, maxLength: 253 },
    { path: "target.port", label: "field.targetPort", kind: "number", required: true, min: 1, max: 65535, initial: 443 },
    { path: "ray_group_id", label: "field.rayGroup", kind: "ref", ref: refs.rayGroups, required: true },
    { path: "enabled", label: "field.enabled", kind: "checkbox", initial: true },
    { path: "http.tls_verify", label: "field.tlsVerify", hint: "hint.tlsVerify", kind: "checkbox", initial: true, when: (v) => v.protocol === "https" },
    { path: "http.tls_server_name", label: "field.tlsServerName", kind: "text", when: (v) => v.protocol === "https" },
    { path: "http.ca_bundle_pem", label: "field.caBundle", hint: "hint.caBundle", kind: "pem", when: (v) => v.protocol === "https" },
    { path: "http.request_timeout_seconds", label: "field.requestTimeout", kind: "number", min: 1, max: 3600, initial: 60, when: isHttp },
    { path: "http.max_request_body_bytes", label: "field.maxBody", kind: "number", min: 0, initial: 104857600, when: isHttp },
    { path: "http.identity_headers", label: "field.identityHeaders", hint: "hint.identityHeaders", kind: "checkbox", when: isHttp },
    { path: "http.preserve_host", label: "field.preserveHost", kind: "checkbox", when: isHttp },
    { path: "remote.clipboard", label: "field.clipboard", kind: "checkbox", when: isRemote },
    { path: "remote.file_transfer", label: "field.fileTransfer", kind: "checkbox", when: isRemote },
    { path: "remote.credentials.mode", label: "field.credentialsMode", hint: "hint.credentialsMode", kind: "select", options: enumOptions.credentialsMode, required: true, initial: "prompt", when: isRemote },
    { path: "remote.credentials.username", label: "field.username", kind: "text", when: storedCreds },
    { path: "remote.credentials.password", label: "field.password", kind: "secret", secretSet: "remote.credentials.password_set", when: storedCreds },
    { path: "remote.credentials.private_key_pem", label: "field.privateKey", hint: "hint.writeOnlyPem", kind: "pem", when: (v) => storedCreds(v) && v.protocol === "ssh" },
    { path: "remote.credentials.private_key_passphrase", label: "field.privateKeyPassphrase", kind: "secret", when: (v) => storedCreds(v) && v.protocol === "ssh" },
    { path: "remote.rdp.security", label: "field.rdpSecurity", kind: "select", options: enumOptions.rdpSecurity, initial: "nla", when: (v) => v.protocol === "rdp" },
    { path: "remote.rdp.domain", label: "field.rdpDomain", kind: "text", when: (v) => v.protocol === "rdp" },
    { path: "remote.rdp.ignore_certificate", label: "field.rdpIgnoreCertificate", kind: "checkbox", when: (v) => v.protocol === "rdp" },
    { path: "remote.recording.mode", label: "field.recordingMode", hint: "hint.recordingMode", kind: "select", options: enumOptions.recordingMode, initial: "off", when: isRemote },
    { path: "remote.recording.retention_days", label: "field.recordingRetention", hint: "hint.recordingRetention", kind: "number", min: 1, max: 3650, nullable: true, when: isRemote },
  ],
  details: [
    { label: "field.hostname", render: (i) => s(i.hostname) },
    { label: "field.sshHostKey", render: (i) => s(get(i, "remote.ssh_host_key.fingerprint_sha256")), when: (i) => !!get(i, "remote.ssh_host_key") },
    created,
    updated,
  ],
};

export const rayGroups: ResourceDef<Item> = {
  key: "ray-groups",
  collection: "/ray-groups",
  title: "nav.rayGroups",
  singular: "resource.rayGroup",
  help: "ray-groups",
  ops: { list: "listRayGroups", get: "getRayGroup", create: "createRayGroup", update: "updateRayGroup", remove: "deleteRayGroup" },
  deleteIfMatch: true,
  name: (i) => s(i.name),
  columns: [
    { key: "name", header: "field.name", render: (i) => s(i.name), primary: true },
    { key: "rays", header: "field.rays", render: (i, c) => c.t("group.online", { online: s(i.online_count), total: s(i.ray_count) }) },
    { key: "apps", header: "field.applicationCount", render: (i) => s(i.application_count) },
    managedColumn,
  ],
  fields: [
    { path: "name", label: "field.name", kind: "text", required: true, maxLength: 100 },
    { path: "description", label: "field.description", kind: "textarea", maxLength: 500 },
  ],
  details: [
    { label: "field.rays", render: (i, c) => c.t("group.online", { online: s(i.online_count), total: s(i.ray_count) }) },
    { label: "field.applicationCount", render: (i) => s(i.application_count) },
    created,
    updated,
  ],
};

export const rays: ResourceDef<Item> = {
  key: "rays",
  collection: "/rays",
  title: "nav.rays",
  singular: "resource.ray",
  help: "rays",
  ops: { list: "listRays", get: "getRay", update: "updateRay", remove: "deleteRay" },
  deleteIfMatch: true,
  name: (i) => s(i.name),
  columns: [
    { key: "name", header: "field.name", render: (i) => s(i.name), primary: true },
    { key: "group", header: "field.rayGroup", render: (i) => <RefLabel source={refs.rayGroups} id={s(i.ray_group_id)} /> },
    { key: "state", header: "field.state", render: (i, c) => <StateBadge value={s(i.state)} label={c.t(enumLabel(enumOptions.rayState, i.state) ?? "common.empty")} /> },
    { key: "version", header: "field.version", render: (i) => s(i.version) },
    { key: "seen", header: "field.lastSeen", render: (i, c) => c.dt(s(i.last_seen_at)) },
  ],
  filters: [
    { param: "ray_group_id", label: "field.rayGroup", kind: "ref", ref: refs.rayGroups },
    { param: "state", label: "field.state", kind: "select", options: enumOptions.rayState },
  ],
  fields: [
    { path: "name", label: "field.name", kind: "text", required: true, maxLength: 100 },
    { path: "description", label: "field.description", kind: "textarea", maxLength: 500 },
  ],
  details: [
    { label: "field.rayGroup", render: (i) => <RefLabel source={refs.rayGroups} id={s(i.ray_group_id)} /> },
    { label: "field.state", render: (i, c) => <StateBadge value={s(i.state)} label={c.t(enumLabel(enumOptions.rayState, i.state) ?? "common.empty")} /> },
    { label: "field.hostname", render: (i) => s(i.hostname) },
    { label: "field.version", render: (i) => s(i.version) },
    { label: "field.lastSeen", render: (i, c) => c.dt(s(i.last_seen_at)) },
    { label: "field.enrolledAt", render: (i, c) => c.dt(s(i.enrolled_at)) },
    { label: "field.certificateSerial", render: (i) => s(get(i, "certificate.serial")) },
    { label: "field.certificateNotAfter", render: (i, c) => c.dt(s(get(i, "certificate.not_after"))) },
    { label: "field.openStreams", render: (i) => s(i.open_streams) },
    {
      label: "field.tunnels",
      render: (i, c) =>
        Array.isArray(i.tunnels) && i.tunnels.length > 0
          ? (i.tunnels as Item[]).map((tn) => c.t("ray.tunnel", { replica: s(tn.dataplane_replica), since: c.dt(s(tn.connected_since)) })).join("; ")
          : c.t("common.empty"),
    },
    { label: "field.revokedAt", render: (i, c) => `${c.dt(s(i.revoked_at))} ${s(i.revocation_reason)}`, when: (i) => !!i.revoked_at },
  ],
  actions: [
    {
      key: "revoke",
      label: "action.revoke",
      op: "revokeRay",
      variant: "danger",
      reason: { label: "field.reason", required: true },
      when: (i) => i.state !== "revoked",
      run: (i, reason) => api.post(resourcePath("/rays", s(i.id), ":revoke"), { reason }, s(i.etag) || undefined),
      done: "action.revoked",
    },
  ],
};

export const enrollmentTokens: ResourceDef<Item> = {
  key: "enrollment-tokens",
  collection: "/enrollment-tokens",
  title: "nav.enrollmentTokens",
  singular: "resource.enrollmentToken",
  help: "enrollment-tokens",
  ops: { list: "listEnrollmentTokens", get: "getEnrollmentToken", create: "createEnrollmentToken", remove: "deleteEnrollmentToken" },
  deleteIfMatch: false,
  deleteLabel: "action.revoke",
  issuesToken: true,
  // The CA pin for the ray or the data plane (ADR-0094, FR-CON-02).
  issuedExtra: (i) => <CaPinField token={i} />,
  name: (i) => s(i.description) || s(i.id),
  columns: [
    { key: "id", header: "field.description", render: (i) => s(i.description) || s(i.id), primary: true },
    { key: "kind", header: "field.tokenKind", render: (i, c) => c.t(enumLabel(enumOptions.tokenKind, i.kind) ?? "common.empty") },
    { key: "group", header: "field.rayGroup", render: (i) => (i.ray_group_id ? <RefLabel source={refs.rayGroups} id={s(i.ray_group_id)} /> : null) },
    { key: "state", header: "field.state", render: (i, c) => <StateBadge value={s(i.state)} label={c.t(enumLabel(enumOptions.tokenState, i.state) ?? "common.empty")} /> },
    { key: "expires", header: "field.expiresAt", render: (i, c) => c.dt(s(i.expires_at)) },
    { key: "by", header: "field.createdBy", render: (i) => s(i.created_by) },
  ],
  filters: [
    { param: "kind", label: "field.tokenKind", kind: "select", options: enumOptions.tokenKind },
    { param: "state", label: "field.state", kind: "select", options: enumOptions.tokenState },
  ],
  fields: [
    { path: "kind", label: "field.tokenKind", kind: "select", options: enumOptions.tokenKind, required: true, initial: "ray", onUpdate: false },
    { path: "ray_group_id", label: "field.rayGroup", kind: "ref", ref: refs.rayGroups, required: true, when: (v) => v.kind !== "dataplane", onUpdate: false },
    { path: "description", label: "field.description", kind: "textarea", maxLength: 500, onUpdate: false },
    { path: "expires_in_seconds", label: "field.expiresIn", hint: "hint.expiresIn", kind: "number", min: 300, max: 31536000, onUpdate: false },
  ],
  details: [
    { label: "field.tokenKind", render: (i, c) => c.t(enumLabel(enumOptions.tokenKind, i.kind) ?? "common.empty") },
    { label: "field.rayGroup", render: (i) => <RefLabel source={refs.rayGroups} id={s(i.ray_group_id)} />, when: (i) => !!i.ray_group_id },
    { label: "field.state", render: (i, c) => <StateBadge value={s(i.state)} label={c.t(enumLabel(enumOptions.tokenState, i.state) ?? "common.empty")} /> },
    { label: "field.expiresAt", render: (i, c) => c.dt(s(i.expires_at)) },
    { label: "field.useCount", render: (i) => s(i.use_count) },
    { label: "field.usedAt", render: (i, c) => c.dt(s(i.used_at)), when: (i) => !!i.used_at },
    { label: "field.createdBy", render: (i) => s(i.created_by) },
    { label: "caPin.ray.label", render: (i) => <CaPinValue token={i} />, when: (i) => caPin(i)?.kind === "ray" },
    { label: "caPin.dataplane.recorded", render: (i) => <CaPinValue token={i} />, when: (i) => caPin(i)?.kind === "dataplane" },
    created,
  ],
};

export const certificates: ResourceDef<Item> = {
  key: "certificates",
  collection: "/certificates",
  title: "nav.certificates",
  singular: "resource.certificate",
  help: "certificates",
  ops: { list: "listCertificates", get: "getCertificate", create: "createCertificate", update: "updateCertificate", remove: "deleteCertificate" },
  deleteIfMatch: true,
  name: (i) => s(i.name),
  columns: [
    { key: "name", header: "field.name", render: (i) => s(i.name), primary: true },
    { key: "source", header: "field.certSource", render: (i, c) => c.t(enumLabel(enumOptions.certSource, i.source) ?? "common.empty") },
    { key: "hostnames", header: "field.hostnames", render: (i) => (Array.isArray(i.hostnames) ? i.hostnames.join(", ") : "") },
    { key: "status", header: "field.status", render: (i, c) => <StateBadge value={s(i.status)} label={c.t(enumLabel(enumOptions.certStatus, i.status) ?? "common.empty")} /> },
    { key: "notAfter", header: "field.notAfter", render: (i, c) => c.dt(s(i.not_after)) },
  ],
  filters: [
    { param: "source", label: "field.certSource", kind: "select", options: enumOptions.certSource },
    { param: "status", label: "field.status", kind: "select", options: enumOptions.certStatus },
  ],
  fields: [
    { path: "name", label: "field.name", kind: "text", required: true, maxLength: 100 },
    { path: "source", label: "field.certSource", kind: "select", options: enumOptions.certSource, required: true, initial: "acme", onUpdate: false },
    { path: "hostnames", label: "field.hostnames", hint: "hint.hostnames", kind: "lines", required: true },
    { path: "acme.directory_url", label: "field.acmeDirectory", kind: "text", inputType: "url", required: true, when: (v) => v.source === "acme" },
    { path: "acme.challenge", label: "field.acmeChallenge", kind: "select", options: enumOptions.acmeChallenge, initial: "dns-01", when: (v) => v.source === "acme" },
    { path: "acme.dns_provider", label: "field.dnsProvider", hint: "hint.dnsProvider", kind: "text", when: (v) => v.source === "acme" && v["acme.challenge"] === "dns-01" },
    { path: "acme.account_email", label: "field.accountEmail", kind: "text", inputType: "email", when: (v) => v.source === "acme" },
    { path: "certificate_pem", label: "field.certificatePem", kind: "pem", required: true, when: (v) => v.source === "upload" },
    { path: "private_key_pem", label: "field.privateKeyPem", hint: "hint.writeOnlyPem", kind: "pem", when: (v) => v.source === "upload" },
  ],
  details: [
    { label: "field.status", render: (i, c) => <StateBadge value={s(i.status)} label={c.t(enumLabel(enumOptions.certStatus, i.status) ?? "common.empty")} /> },
    { label: "field.notBefore", render: (i, c) => c.dt(s(i.not_before)) },
    { label: "field.notAfter", render: (i, c) => c.dt(s(i.not_after)) },
    { label: "field.lastRenewed", render: (i, c) => c.dt(s(i.last_renewed_at)), when: (i) => !!i.last_renewed_at },
    { label: "field.lastError", render: (i) => s(i.last_error), when: (i) => !!i.last_error },
    { label: "field.secretRef", render: (i) => s(i.secret_ref), when: (i) => !!i.secret_ref },
    created,
    updated,
  ],
  actions: [
    {
      key: "renew",
      label: "action.renew",
      op: "renewCertificate",
      confirm: "action.renewConfirm",
      when: (i) => i.source === "acme" || i.source === "self_signed",
      run: (i) => api.post(resourcePath("/certificates", s(i.id), ":renew"), undefined, s(i.etag) || undefined),
      done: "action.renewed",
    },
  ],
};

export const sessions: ResourceDef<Item> = {
  key: "sessions",
  collection: "/sessions",
  title: "nav.sessions",
  singular: "resource.session",
  help: "sessions",
  ops: { list: "listSessions", get: "getSession" },
  name: (i) => s(get(i, "user.display_name")) || s(get(i, "user.subject")),
  columns: [
    { key: "user", header: "field.user", render: (i) => s(get(i, "user.display_name")) || s(get(i, "user.subject")), primary: true },
    { key: "email", header: "field.email", render: (i) => s(get(i, "user.email")) },
    { key: "idp", header: "field.identityProvider", render: (i) => <RefLabel source={refs.identityProviders} id={s(i.idp_id)} /> },
    { key: "ip", header: "field.clientIp", render: (i) => [s(i.client_ip), s(i.country)].filter(Boolean).join(" ") },
    { key: "created", header: "field.createdAt", render: (i, c) => c.dt(s(i.created_at)) },
    { key: "seen", header: "field.lastSeen", render: (i, c) => c.dt(s(i.last_seen_at)) },
    { key: "ended", header: "field.endedAt", render: (i, c) => (i.ended_at ? `${c.dt(s(i.ended_at))}` : c.t("session.active")) },
  ],
  filters: [
    { param: "active", label: "field.active", kind: "select", options: enumOptions.active, initial: "true" },
    { param: "idp_id", label: "field.identityProvider", kind: "ref", ref: refs.identityProviders },
  ],
  fields: [],
  details: [
    { label: "field.user", render: (i) => s(get(i, "user.display_name")) },
    { label: "field.subject", render: (i) => s(get(i, "user.subject")) },
    { label: "field.email", render: (i) => s(get(i, "user.email")) },
    { label: "field.identityProvider", render: (i) => <RefLabel source={refs.identityProviders} id={s(i.idp_id)} /> },
    { label: "field.amr", render: (i) => (Array.isArray(i.amr) ? i.amr.join(", ") : "") },
    { label: "field.clientIp", render: (i) => s(i.client_ip) },
    { label: "field.country", render: (i) => s(i.country) },
    { label: "field.userAgent", render: (i) => s(i.user_agent) },
    created,
    { label: "field.lastSeen", render: (i, c) => c.dt(s(i.last_seen_at)) },
    { label: "field.idleExpires", render: (i, c) => c.dt(s(i.idle_expires_at)) },
    { label: "field.expiresAt", render: (i, c) => c.dt(s(i.expires_at)) },
    { label: "field.endedAt", render: (i, c) => `${c.dt(s(i.ended_at))} ${i.ended_reason ? c.t(`enum.endedReason.${s(i.ended_reason)}` as MessageKey) : ""}`, when: (i) => !!i.ended_at },
    {
      label: "field.applications",
      render: (i) =>
        Array.isArray(i.applications) ? (i.applications as string[]).map((a) => <RefLabel key={a} source={refs.applications} id={a} />) : null,
    },
  ],
  actions: [
    {
      key: "terminate",
      label: "action.terminate",
      op: "terminateSession",
      variant: "danger",
      reason: { label: "field.reason", required: false },
      when: (i) => !i.ended_at,
      run: (i, reason) => api.post(resourcePath("/sessions", s(i.id), ":terminate"), reason ? { reason } : {}),
      done: "action.terminated",
    },
  ],
};

export const siemDestinations: ResourceDef<Item> = {
  key: "siem-destinations",
  collection: "/siem-destinations",
  title: "nav.siemDestinations",
  singular: "resource.siemDestination",
  help: "siem-destinations",
  ops: { list: "listSiemDestinations", get: "getSiemDestination", create: "createSiemDestination", update: "updateSiemDestination", remove: "deleteSiemDestination" },
  deleteIfMatch: true,
  name: (i) => s(i.name),
  columns: [
    { key: "name", header: "field.name", render: (i) => s(i.name), primary: true },
    { key: "host", header: "field.host", render: (i) => `${s(i.host)}:${s(i.port)}` },
    { key: "format", header: "field.siemFormat", render: (i, c) => c.t(enumLabel(enumOptions.siemFormat, i.format) ?? "common.empty") },
    { key: "lag", header: "field.lag", render: (i) => s(get(i, "delivery.lag_events")) },
    { key: "enabled", header: "field.enabled", render: (i, c) => (i.enabled ? c.t("common.yes") : c.t("common.no")) },
  ],
  fields: [
    { path: "name", label: "field.name", kind: "text", required: true, maxLength: 100 },
    { path: "enabled", label: "field.enabled", kind: "checkbox", initial: true },
    { path: "host", label: "field.host", kind: "text", required: true },
    { path: "port", label: "field.port", kind: "number", required: true, min: 1, max: 65535, initial: 6514 },
    { path: "transport", label: "field.transport", kind: "select", options: enumOptions.transport, required: true, initial: "tcp_tls" },
    { path: "format", label: "field.siemFormat", kind: "select", options: enumOptions.siemFormat, required: true, initial: "cef" },
    { path: "tls.server_name", label: "field.tlsServerName", kind: "text", when: (v) => v.transport === "tcp_tls" },
    { path: "tls.ca_bundle_pem", label: "field.caBundle", kind: "pem", when: (v) => v.transport === "tcp_tls" },
    { path: "classes", label: "field.auditClasses", hint: "hint.auditClasses", kind: "checks", options: enumOptions.auditClass, initial: ["access", "auth", "admin", "system"] },
  ],
  details: [
    { label: "field.lastSent", render: (i, c) => c.dt(s(get(i, "delivery.last_sent_at"))) },
    { label: "field.lag", render: (i) => s(get(i, "delivery.lag_events")) },
    { label: "field.lastError", render: (i) => s(get(i, "delivery.last_error")), when: (i) => !!get(i, "delivery.last_error") },
    created,
    updated,
  ],
};

export const webhookEndpoints: ResourceDef<Item> = {
  key: "webhook-endpoints",
  collection: "/webhook-endpoints",
  title: "nav.webhookEndpoints",
  singular: "resource.webhookEndpoint",
  help: "webhook-endpoints",
  ops: { list: "listWebhookEndpoints", get: "getWebhookEndpoint", create: "createWebhookEndpoint", update: "updateWebhookEndpoint", remove: "deleteWebhookEndpoint" },
  deleteIfMatch: true,
  name: (i) => s(i.name),
  columns: [
    { key: "name", header: "field.name", render: (i) => s(i.name), primary: true },
    { key: "url", header: "field.url", render: (i) => s(i.url) },
    { key: "auth", header: "field.inboundAuth", render: (i, c) => c.t(enumLabel(enumOptions.inboundAuth, i.inbound_auth) ?? "common.empty") },
    { key: "ok", header: "field.lastSuccess", render: (i, c) => c.dt(s(get(i, "health.last_success_at"))) },
  ],
  fields: [
    { path: "name", label: "field.name", kind: "text", required: true, maxLength: 100 },
    { path: "url", label: "field.url", kind: "text", inputType: "url", required: true, pattern: /^https?:\/\/\S+$/, patternMessage: "form.error.url" },
    { path: "hmac_secret", label: "field.hmacSecret", hint: "hint.hmacSecret", kind: "secret", required: true, minLength: 32, secretSet: "hmac_secret_set" },
    { path: "ca_bundle_pem", label: "field.caBundle", kind: "pem" },
    { path: "timeout_ms", label: "field.timeoutMs", kind: "number", min: 100, max: 30000, initial: 3000 },
    { path: "default_ttl_seconds", label: "field.defaultTtl", hint: "hint.defaultTtl", kind: "number", min: 1, max: 86400, initial: 300 },
    { path: "inbound_auth", label: "field.inboundAuth", hint: "hint.inboundAuth", kind: "select", options: enumOptions.inboundAuth, initial: "hmac", required: true },
    { path: "inbound_client_identity", label: "field.inboundIdentity", kind: "text", when: (v) => v.inbound_auth === "mutual_tls" },
  ],
  details: [
    { label: "field.lastSuccess", render: (i, c) => c.dt(s(get(i, "health.last_success_at"))) },
    { label: "field.lastErrorAt", render: (i, c) => `${c.dt(s(get(i, "health.last_error_at")))} ${s(get(i, "health.last_error"))}`, when: (i) => !!get(i, "health.last_error_at") },
    created,
    updated,
  ],
};

export const adminRoleMappings: ResourceDef<Item> = {
  key: "admin-role-mappings",
  collection: "/admin-role-mappings",
  title: "nav.adminRoleMappings",
  singular: "resource.adminRoleMapping",
  help: "admin-role-mappings",
  ops: { list: "listAdminRoleMappings", get: "getAdminRoleMapping", create: "createAdminRoleMapping", update: "updateAdminRoleMapping", remove: "deleteAdminRoleMapping" },
  deleteIfMatch: true,
  name: (i) => s(i.group_display_name) || s(i.group_id),
  columns: [
    { key: "group", header: "field.group", render: (i) => s(i.group_display_name) || s(i.group_id), primary: true },
    { key: "idp", header: "field.identityProvider", render: (i) => <RefLabel source={refs.identityProviders} id={s(i.idp_id)} /> },
    { key: "role", header: "field.role", render: (i, c) => c.t(enumLabel(roleOptions, i.role) ?? "common.empty") },
  ],
  filters: [{ param: "role", label: "field.role", kind: "select", options: roleOptions }],
  fields: [
    { path: "idp_id", label: "field.identityProvider", kind: "ref", ref: refs.identityProviders, required: true },
    { path: "group_id", label: "field.groupId", hint: "hint.groupId", kind: "text", required: true },
    { path: "group_display_name", label: "field.groupDisplayName", kind: "text" },
    { path: "role", label: "field.role", kind: "select", options: roleOptions, required: true },
  ],
  details: [created, updated],
};

export const apiTokens: ResourceDef<Item> = {
  key: "api-tokens",
  collection: "/api-tokens",
  title: "nav.apiTokens",
  singular: "resource.apiToken",
  help: "api-tokens",
  ops: { list: "listApiTokens", get: "getApiToken", create: "createApiToken", remove: "deleteApiToken" },
  deleteIfMatch: false,
  deleteLabel: "action.revoke",
  issuesToken: true,
  name: (i) => s(i.name),
  columns: [
    { key: "name", header: "field.name", render: (i) => s(i.name), primary: true },
    { key: "role", header: "field.role", render: (i, c) => c.t(enumLabel(roleOptions, i.role) ?? "common.empty") },
    { key: "expires", header: "field.expiresAt", render: (i, c) => c.dt(s(i.expires_at)) },
    { key: "used", header: "field.lastUsed", render: (i, c) => c.dt(s(i.last_used_at)) },
    { key: "by", header: "field.createdBy", render: (i) => s(i.created_by) },
  ],
  filters: [{ param: "role", label: "field.role", kind: "select", options: roleOptions }],
  fields: [
    { path: "name", label: "field.name", kind: "text", required: true, maxLength: 100, onUpdate: false },
    { path: "role", label: "field.role", hint: "hint.tokenRole", kind: "select", options: roleOptions, required: true, onUpdate: false },
    { path: "expires_at", label: "field.expiresAt", kind: "datetime", required: true, onUpdate: false },
  ],
  details: [
    { label: "field.role", render: (i, c) => c.t(enumLabel(roleOptions, i.role) ?? "common.empty") },
    { label: "field.expiresAt", render: (i, c) => c.dt(s(i.expires_at)) },
    { label: "field.lastUsed", render: (i, c) => c.dt(s(i.last_used_at)) },
    { label: "field.createdBy", render: (i) => s(i.created_by) },
    created,
  ],
};

export const issues: ResourceDef<Item> = {
  key: "issues",
  collection: "/issues",
  title: "nav.issues",
  singular: "resource.issue",
  help: "issues",
  ops: { list: "listIssues", get: "getIssue" },
  name: (i) => s(i.title),
  columns: [
    { key: "title", header: "field.title", render: (i) => s(i.title), primary: true },
    { key: "severity", header: "field.severity", render: (i, c) => <StateBadge value={s(i.severity)} label={c.t(enumLabel(enumOptions.severity, i.severity) ?? "common.empty")} /> },
    { key: "category", header: "field.category", render: (i) => s(i.category) },
    { key: "subject", header: "field.subject", render: (i) => s(get(i, "subject.name")) },
    { key: "opened", header: "field.openedAt", render: (i, c) => c.dt(s(i.opened_at)) },
    { key: "resolved", header: "field.resolvedAt", render: (i, c) => c.dt(s(i.resolved_at)) },
  ],
  filters: [
    { param: "state", label: "field.state", kind: "select", options: enumOptions.issueState, initial: "open" },
    { param: "severity", label: "field.severity", kind: "select", options: enumOptions.severity },
  ],
  fields: [],
  details: [
    { label: "field.severity", render: (i, c) => <StateBadge value={s(i.severity)} label={c.t(enumLabel(enumOptions.severity, i.severity) ?? "common.empty")} /> },
    { label: "field.category", render: (i) => s(i.category) },
    { label: "field.detail", render: (i) => s(i.detail) },
    { label: "field.subject", render: (i) => [s(get(i, "subject.type")), s(get(i, "subject.name")), s(get(i, "subject.id"))].filter(Boolean).join(" · "), when: (i) => !!i.subject },
    { label: "field.openedAt", render: (i, c) => c.dt(s(i.opened_at)) },
    { label: "field.lastSeen", render: (i, c) => c.dt(s(i.last_seen_at)) },
    { label: "field.resolvedAt", render: (i, c) => c.dt(s(i.resolved_at)), when: (i) => !!i.resolved_at },
  ],
};

export const policies: ResourceDef<Item> = {
  key: "policies",
  collection: "/policies",
  title: "nav.policies",
  singular: "resource.policy",
  help: "policies",
  ops: { list: "listPolicies", get: "getPolicy", create: "createPolicy", update: "updatePolicy", remove: "deletePolicy" },
  deleteIfMatch: true,
  name: (i) => s(i.name),
  columns: [
    { key: "name", header: "field.name", render: (i) => s(i.name), primary: true },
    { key: "kind", header: "field.policyKind", render: (i, c) => c.t(enumLabel(enumOptions.policyKind, i.kind) ?? "common.empty") },
    { key: "enabled", header: "field.enabled", render: (i, c) => (i.enabled ? c.t("common.yes") : c.t("common.no")) },
    { key: "version", header: "field.version", render: (i) => s(i.version) },
    { key: "updated", header: "field.updatedAt", render: (i, c) => c.dt(s(i.updated_at)) },
    managedColumn,
  ],
  filters: [
    { param: "q", label: "field.search", kind: "text" },
    { param: "kind", label: "field.policyKind", kind: "select", options: enumOptions.policyKind },
  ],
  fields: [
    { path: "name", label: "field.name", kind: "text", required: true, maxLength: 100 },
    { path: "description", label: "field.description", kind: "textarea", maxLength: 1000 },
    { path: "kind", label: "field.policyKind", kind: "select", options: enumOptions.policyKind, required: true, initial: "policy", onUpdate: false },
    { path: "enabled", label: "field.enabled", kind: "checkbox", initial: true },
  ],
};

/** The plain CRUD areas, by route segment. */
export const crudResources: Record<string, ResourceDef<Item>> = Object.fromEntries(
  [identityProviders, applications, rayGroups, rays, enrollmentTokens, certificates, sessions, siemDestinations, webhookEndpoints, adminRoleMappings, apiTokens, issues].map((d) => [d.key, d]),
);
