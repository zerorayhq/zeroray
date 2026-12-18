// "Managed by <tool>" on the list and detail pages of applications, policies
// and ray groups, and the confirmation before such a resource is changed
// (ADR-0085 decision 8, FR-ADM-03). The Admin API does not block writes to a
// managed resource; the admin UI warns that the tool's next sync overwrites
// the change and asks for an explicit confirmation.
import { useState, type ReactNode } from "react";
import { Alert, Badge, Button, Dialog } from "@zeroray/ui-kit";
import { useI18n } from "../i18n/I18nProvider.tsx";
import { managedBy, type ManagedBy } from "../resources/managed.ts";

/** List cell: the tool as a badge and the tool's reference under it. */
export function ManagedCell({ item }: { item: unknown }) {
  const { t } = useI18n();
  const m = managedBy(item);
  if (!m) return null;
  return (
    <span className="managed-cell" data-testid="managed-by">
      <Badge tone="info">{t("managed.by", { tool: m.tool })}</Badge>
      {m.id ? <code className="managed-id">{m.id}</code> : null}
    </span>
  );
}

/** Detail page notice of a managed resource; nothing for an unmanaged one. */
export function ManagedNotice({ item }: { item: unknown }) {
  const { t } = useI18n();
  const m = managedBy(item);
  if (!m) return null;
  return (
    <Alert tone="info" title={t("managed.by", { tool: m.tool })} testId="managed-notice">
      {m.id ? (
        <p>
          {t("managed.reference")} <code className="managed-id">{m.id}</code>
        </p>
      ) : null}
      <p>{t("managed.notice", { tool: m.tool })}</p>
    </Alert>
  );
}

/** The warning of a delete dialog for a managed resource. */
export function ManagedDeleteWarning({ marker }: { marker: ManagedBy }) {
  const { t } = useI18n();
  return (
    <Alert tone="warning" title={t("managed.by", { tool: marker.tool })} testId="managed-delete-warning">
      <p>{t("managed.confirmDelete", { tool: marker.tool })}</p>
    </Alert>
  );
}

/**
 * Wraps a write to a resource: with a marker, `guard(run)` first asks for
 * confirmation and runs `run` only after it; without one it runs at once.
 * `guard(run, current)` checks the marker of `current` instead of the
 * rendered item (an undefined `current` falls back to it): a re-save after
 * a 412 conflict passes the latest item,
 * because a tool may have claimed the resource while the admin was editing.
 * Render `dialog` once in the page.
 */
export function useManagedConfirm(item: unknown): { guard: (run: () => void, current?: unknown) => void; dialog: ReactNode } {
  const { t } = useI18n();
  const rendered = managedBy(item);
  const [pending, setPending] = useState<{ run: () => void; marker: ManagedBy } | null>(null);
  const guard = (run: () => void, ...current: unknown[]) => {
    const marker = current[0] === undefined ? rendered : managedBy(current[0]);
    if (marker) setPending({ run, marker });
    else run();
  };
  const dialog = (
    <Dialog
      open={pending !== null}
      title={t("managed.confirmTitle")}
      onClose={() => setPending(null)}
      testId="managed-confirm-dialog"
      actions={
        <>
          <Button
            variant="danger"
            onClick={() => {
              const p = pending;
              setPending(null);
              p?.run();
            }}
            data-testid="managed-confirm"
          >
            {t("managed.saveAnyway")}
          </Button>
          <Button onClick={() => setPending(null)} data-testid="managed-cancel">
            {t("common.cancel")}
          </Button>
        </>
      }
    >
      <p>{t("managed.confirmChange", { tool: pending?.marker.tool ?? "" })}</p>
    </Dialog>
  );
  return { guard, dialog };
}
