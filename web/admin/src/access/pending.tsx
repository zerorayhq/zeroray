// The pending-request badge of the navigation (FR-ADM-05, ADR-0069 decision
// 8): AccessRequestList.pending_count, polled every 30 seconds while the UI
// is open, for principals who may decide requests.
import { useQuery } from "@tanstack/react-query";
import { api } from "@zeroray/ui-kit";
import type { admin } from "@zeroray/api";
import { useI18n } from "../i18n/I18nProvider.tsx";
import { useSession } from "../session.tsx";

type AccessRequestList = admin.components["schemas"]["AccessRequestList"];

export const pendingCountKey = ["access-requests-pending"] as const;

export function usePendingCount() {
  const { can } = useSession();
  return useQuery({
    queryKey: pendingCountKey,
    enabled: can("listAccessRequests") && can("approveAccessRequest"),
    refetchInterval: 30_000,
    queryFn: async () => (await api.get<AccessRequestList>("/access-requests", { status: "pending", limit: 1 })).data.pending_count,
  });
}

export function PendingBadge() {
  const { t } = useI18n();
  const q = usePendingCount();
  const count = q.data ?? 0;
  if (count === 0) return null;
  return (
    <>
      <span className="nav-badge" aria-hidden="true" data-testid="pending-badge">
        {count > 99 ? t("nav.pendingMany") : String(count)}
      </span>
      <span className="ok-visually-hidden">{t("nav.pendingCount", { count })}</span>
    </>
  );
}
