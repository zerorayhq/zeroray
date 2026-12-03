// Approver identity provider in the admin UI (FR-ADM-05, priority L,
// ADR-0069 decision 5, amendment #147): the warning under the setting on
// the settings page (UI flow 5) and the notice above the access request
// queue that explains decisions_blocked_reason (UI flow 2).
import { useQuery } from "@tanstack/react-query";
import { Alert, api, type Page } from "@zeroray/ui-kit";
import { useI18n } from "../i18n/I18nProvider.tsx";
import { useSession } from "../session.tsx";
import { Link } from "../components/Link.tsx";
import { loadAllPages } from "../resources/listQuery.ts";
import { approverIdpWarning, effectiveApproverIdp, type ApproverIdpCandidate } from "./model.ts";
import { useDecisionsBlocked } from "./pending.tsx";

type Idp = ApproverIdpCandidate & Record<string, unknown>;

const idpLimits = { maxPages: 20, maxRows: 2000, pageSize: 100 };

/**
 * Every identity provider, all pages: the approver rule depends on all of
 * them, so one page could hide a second provider that allows admin login.
 * Disabled without the permission to list identity providers, or when the
 * caller does not need it (wanted false).
 */
export function useAllIdentityProviders(wanted = true) {
  const { can } = useSession();
  return useQuery({
    queryKey: ["ref", "/identity-providers", "all"],
    enabled: wanted && can("listIdentityProviders"),
    staleTime: 30_000,
    queryFn: async () =>
      loadAllPages<Idp>(async (cursor, limit) => {
        const page = (await api.get<Page<Idp>>("/identity-providers", { limit, cursor })).data;
        return { items: page.items, next_cursor: page.next_cursor };
      }, idpLimits),
  });
}

/**
 * The warning under the approver identity provider setting, for the value
 * currently chosen in the form (or stored, when read-only).
 */
export function ApproverIdpWarningNote({ value }: { value: unknown }) {
  const { t } = useI18n();
  const q = useAllIdentityProviders();
  if (!q.data) return null;
  const { items, complete } = q.data;
  const configured = typeof value === "string" && value !== "" ? value : null;
  let warning = approverIdpWarning(configured, items);
  // With providers left unloaded, a chosen provider not found may be on a
  // later page. The other warnings stay true whatever the later pages hold
  // (a found provider's state; two providers that allow admin login).
  if (warning === "missing" && !complete) warning = null;
  if (!warning) {
    // Nothing found to warn about, but not every provider was checked.
    if (complete) return null;
    return (
      <div className="field-note" data-testid="approver-idp-warning" data-warning="incomplete">
        <div className="ok-alert ok-alert-info" role="status">
          <p>{t("approverIdp.incomplete")}</p>
        </div>
      </div>
    );
  }
  const chosen = configured ? items.find((p) => p.id === configured) : undefined;
  const name = chosen ? String(chosen.display_name ?? chosen.id) : "";
  // role="status", not "alert": the warning changes with the choice in the
  // select and is announced politely instead of interrupting.
  return (
    <div className="field-note" data-testid="approver-idp-warning" data-warning={warning}>
      <div className="ok-alert ok-alert-warning" role="status">
        <p className="ok-alert-title">{t("approverIdp.warning.title")}</p>
        <p>{t(`approverIdp.warning.${warning}.text`, { provider: name })}</p>
      </div>
    </div>
  );
}

/**
 * The name of the approver identity provider, when the caller may read
 * the settings and the identity providers (an Access Approver may not).
 */
function useApproverIdpName(wanted: boolean): string | null {
  const { can } = useSession();
  const readable = wanted && can("listIdentityProviders") && can("getSettings");
  const settings = useQuery({
    queryKey: ["item", "/settings"],
    enabled: readable,
    queryFn: async () => api.get<Record<string, unknown>>("/settings"),
  });
  const idps = useAllIdentityProviders(readable);
  if (!readable || !settings.data || !idps.data) return null;
  const policy = settings.data.data.policy;
  const raw = typeof policy === "object" && policy !== null ? (policy as Record<string, unknown>).access_approver_idp_id : null;
  const configured = typeof raw === "string" && raw !== "" ? raw : null;
  // While unset, the only provider seen on the loaded pages need not be the only one.
  if (!configured && !idps.data.complete) return null;
  const idp = effectiveApproverIdp(configured, idps.data.items);
  return idp ? String(idp.display_name ?? idp.id) : null;
}

/**
 * The notice above the access request queue when the caller can decide no
 * request (AccessRequestList.decisions_blocked_reason): no approver
 * provider, the wrong provider (named when the caller may read it), or no
 * person identifier.
 */
export function DecisionsBlockedNotice({ compact }: { compact?: boolean }) {
  const { t } = useI18n();
  const { can } = useSession();
  const blocked = useDecisionsBlocked().data ?? null;
  const name = useApproverIdpName(blocked === "approver_idp_mismatch");
  if (!blocked) return null;
  const text =
    blocked === "approver_idp_mismatch"
      ? name
        ? t("approverIdp.blocked.approver_idp_mismatch.named", { provider: name })
        : t("approverIdp.blocked.approver_idp_mismatch.text")
      : t(`approverIdp.blocked.${blocked}.text`);
  return (
    <Alert tone="warning" {...(compact ? {} : { title: t(`approverIdp.blocked.${blocked}.title`) })} testId="decisions-blocked">
      <p data-testid="decisions-blocked-text" data-reason={blocked}>
        {text}
      </p>
      {!compact && blocked === "approver_idp_not_configured" && can("getSettings") ? (
        <p>
          <Link href="/settings" data-testid="decisions-blocked-settings">
            {t("approverIdp.blocked.openSettings")}
          </Link>
        </p>
      ) : null}
    </Alert>
  );
}
