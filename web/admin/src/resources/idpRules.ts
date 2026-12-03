// Identity provider form rules for access request decisions (FR-ADM-05,
// priority L, ADR-0069 decision 5). Pure, so node --test checks it.

type Values = Record<string, unknown>;

const lines = (v: unknown): string[] =>
  String(v ?? "")
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter((l) => l !== "");

/**
 * An Entra ID token carries oid, the person identifier of access request
 * decisions, only with the profile scope; the API refuses such a provider
 * with 422. Other provider types pass. Scopes are the form value (one per line).
 */
export function entraScopesOk(v: Values): boolean {
  return v.type !== "entra" || lines(v.scopes).includes("profile");
}

/** person_id_claim applies to Keycloak only: Entra ID always uses tid and oid, and the API rejects it there. */
export function personIdClaimApplies(v: Values): boolean {
  return v.type === "keycloak";
}
