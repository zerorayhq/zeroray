// The pending-request badge of the navigation (FR-ADM-05, ADR-0069 decision
// 8): AccessRequestList.pending_count, polled every 30 seconds while the UI
// is open, for principals who may decide requests. The same call carries
// decisions_blocked_reason (ADR-0069 decision 5, amendment #147), which the
// queue notice reads; it depends on the caller only, not on the filters.
import { useQuery } from "@tanstack/react-query";
import { api } from "@zeroray/ui-kit";
import type { admin } from "@zeroray/api";
import { useI18n } from "../i18n/I18nProvider.tsx";
import { useSession } from "../session.tsx";
import { decisionsBlocked, type DecisionsBlockedReason } from "./model.ts";

type AccessRequestList = admin.components["schemas"]["AccessRequestList"];

export const pendingCountKey = ["access-requests-pending"] as const;

export interface QueueSummary {
  pendingCount: number;
  blocked: DecisionsBlockedReason | null;
}

function useQueueSummary<R>(select: (s: QueueSummary) => R) {
  const { can } = useSession();
  return useQuery({
    queryKey: pendingCountKey,
    enabled: can("listAccessRequests") && (can("approveAccessRequest") || can("rejectAccessRequest")),
    refetchInterval: 30_000,
    queryFn: async (): Promise<QueueSummary> => {
      const page = (await api.get<AccessRequestList>("/access-requests", { status: "pending", limit: 1 })).data;
      return { pendingCount: page.pending_count, blocked: decisionsBlocked(page) };
    },
    select,
  });
}

export function usePendingCount() {
  return useQueueSummary((s) => s.pendingCount);
}

/** Why the caller can decide no request now (decisions_blocked_reason), or null. */
export function useDecisionsBlocked() {
  return useQueueSummary((s) => s.blocked);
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
