// Maps error codes from the Portal API and from redirects to the portal
// error page onto catalog keys.
import type { MessageKey } from "./i18n/i18n.ts";

const known: Record<string, MessageKey> = {
  network: "error.network",
  rate_limited: "error.rateLimited",
  not_found: "error.notFound",
  login_failed: "error.loginFailed",
  login_expired: "error.loginExpired",
  idp_error: "error.loginFailed",
  invalid_state: "error.loginFailed",
  ticket_expired: "error.ticketExpired",
  ticket_invalid: "error.ticketExpired",
  handoff_binding_mismatch: "error.handoffBindingMismatch",
  // FR-IDN-04: a prompt=login login came back without a new authentication.
  reauthentication_failed: "error.reauthenticationFailed",
  // FR-IDN-04: /.zeroray/login was called with a prompt other than login.
  prompt_invalid: "error.promptInvalid",
};

export function errorMessage(code: string | null | undefined): MessageKey {
  return (code && known[code]) || "error.body";
}

/** Codes are shown to the user only in their documented form. */
export function displayableCode(code: string | null | undefined): string | undefined {
  return code && /^[a-z][a-z0-9_]{0,63}$/.test(code) ? code : undefined;
}

/** Request IDs follow the RequestId pattern of the contracts (ADR-0005). */
export function displayableRequestId(id: string | null | undefined): string | undefined {
  return id && /^[A-Za-z0-9._:-]{1,128}$/.test(id) ? id : undefined;
}
