// Audit log search and chain verification (FR-AUD-01 to FR-AUD-03,
// section 5.10). Read only for every role: no API changes or deletes
// entries.
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Alert, Button, Spinner, TextField, api, resourcePath } from "@zeroray/ui-kit";
import type { admin } from "@zeroray/api";
import { useI18n } from "../i18n/I18nProvider.tsx";
import type { MessageKey } from "../i18n/catalog.ts";
import { useSession } from "../session.tsx";
import type { ResourceDef } from "../resources/types.ts";
import { enumOptions } from "../resources/defs.tsx";
import { fromLocalInput } from "../resources/form.ts";
import { ResourceListPage } from "./ResourcePages.tsx";
import { PageHeader } from "../components/PageHeader.tsx";
import { PermissionPage } from "../components/PermissionPage.tsx";
import { ErrorView } from "../components/ErrorView.tsx";
import { Link } from "../components/Link.tsx";
import { StateBadge } from "../resources/display.tsx";

type AuditEvent = admin.components["schemas"]["AuditEvent"];
type Verification = admin.components["schemas"]["ChainVerification"];
type Item = Record<string, unknown>;

const s = (v: unknown) => (v === null || v === undefined ? "" : String(v));
const ev = (i: Item) => i as unknown as AuditEvent;
const party = (p: unknown): string => {
  if (typeof p !== "object" || p === null) return "";
  const o = p as Record<string, unknown>;
  return s(o.name ?? o.display_name ?? o.id);
};

export const auditEvents: ResourceDef<Item> = {
  key: "audit-events",
  collection: "/audit-events",
  title: "nav.auditEvents",
  singular: "resource.auditEvent",
  help: "audit-events",
  ops: { list: "listAuditEvents", get: "getAuditEvent" },
  name: (i) => `${s(ev(i).class)}.${s(ev(i).action)}`,
  columns: [
    { key: "time", header: "field.time", render: (i, c) => c.dt(ev(i).time), primary: true },
    { key: "class", header: "field.auditClass", render: (i, c) => c.t(`enum.auditClass.${ev(i).class}` as MessageKey) },
    { key: "action", header: "field.action", render: (i) => <code>{`${ev(i).class}.${ev(i).action}`}</code> },
    { key: "outcome", header: "field.outcome", render: (i) => <StateBadge value={ev(i).outcome} label={ev(i).outcome} /> },
    { key: "actor", header: "field.actor", render: (i) => party(ev(i).actor) },
    { key: "target", header: "field.target", render: (i) => party(ev(i).target) },
  ],
  filters: [
    { param: "class", label: "field.auditClass", kind: "select", options: enumOptions.auditClass },
    { param: "action", label: "field.action", kind: "text" },
    { param: "outcome", label: "field.outcome", kind: "text" },
    { param: "actor_id", label: "field.actorId", kind: "text" },
    { param: "target_id", label: "field.targetId", kind: "text" },
    { param: "session_id", label: "field.session", kind: "text" },
    { param: "from", label: "field.from", kind: "datetime" },
    { param: "to", label: "field.to", kind: "datetime" },
  ],
  fields: [],
};

function VerifyChain() {
  const { t, dt } = useI18n();
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [result, setResult] = useState<Verification | null>(null);
  const run = async () => {
    setBusy(true);
    setError(null);
    try {
      const r = await api.get<Verification>("/audit-events:verify", { from: fromLocalInput(from), to: fromLocalInput(to) });
      setResult(r.data);
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <section className="panel" aria-labelledby="verify-title" data-testid="verify-chain">
      <h2 id="verify-title">{t("audit.verifyTitle")}</h2>
      <p className="muted">{t("audit.verifyLead")}</p>
      <div className="inline-fields">
        <TextField label={t("field.from")} type="datetime-local" value={from} onChange={setFrom} testId="verify-from" />
        <TextField label={t("field.to")} type="datetime-local" value={to} onChange={setTo} testId="verify-to" />
      </div>
      <Button variant="primary" busy={busy} onClick={() => void run()} data-testid="verify-run">
        {t("audit.verify")}
      </Button>
      {error ? <ErrorView error={error} /> : null}
      {result ? (
        <Alert tone={result.valid ? "success" : "danger"} title={result.valid ? t("audit.chainValid") : t("audit.chainBroken")} testId="verify-result">
          <p>{t("audit.checked", { count: result.checked_events, time: dt(result.verified_at) })}</p>
          {result.broken_at ? (
            <p>
              {t("audit.brokenAt", { reason: t(`audit.broken.${result.broken_at.reason}` as MessageKey) })}{" "}
              <Link href={`/audit-events/${encodeURIComponent(result.broken_at.event_id)}`}>{result.broken_at.event_id}</Link>
            </p>
          ) : null}
          {result.checkpoint ? <p>{t(result.checkpoint.signature_valid ? "audit.checkpointValid" : "audit.checkpointInvalid", { time: dt(result.checkpoint.time) })}</p> : null}
        </Alert>
      ) : null}
    </section>
  );
}

export function AuditLog() {
  const { can } = useSession();
  return <ResourceListPage def={auditEvents} intro={can("verifyAuditChain") ? <VerifyChain /> : null} />;
}

export function AuditEventPage({ id }: { id: string }) {
  const { t, dt } = useI18n();
  const { can } = useSession();
  const q = useQuery({ queryKey: ["item", "/audit-events", id], enabled: can("getAuditEvent"), queryFn: async () => (await api.get<AuditEvent>(resourcePath("/audit-events", id))).data });
  if (!can("getAuditEvent")) return <PermissionPage />;
  if (q.isPending) return <Spinner label={t("common.loading")} />;
  if (q.error) return <ErrorView error={q.error} />;
  const e = q.data;
  const row = (label: MessageKey, value: string) =>
    value ? (
      <div>
        <dt>{t(label)}</dt>
        <dd>{value}</dd>
      </div>
    ) : null;
  return (
    <section data-testid="detail-audit-events">
      <p className="breadcrumb">
        <Link href="/audit-events">{t("nav.auditEvents")}</Link>
      </p>
      <PageHeader title={`${e.class}.${e.action}`} />
      <dl className="details" data-testid="details">
        {row("field.time", dt(e.time))}
        {row("field.outcome", e.outcome)}
        {row("field.actor", party(e.actor))}
        {row("field.target", party(e.target))}
        {row("field.session", s(e.session_id))}
        {row("field.requestId", s(e.request_id))}
        {row("field.component", s(e.component))}
        {row("field.hash", e.hash)}
        {row("field.prevHash", s(e.prev_hash))}
      </dl>
      <h2>{t("audit.raw")}</h2>
      <pre className="json-view" tabIndex={0} data-testid="audit-json">
        {JSON.stringify(e, null, 2)}
      </pre>
    </section>
  );
}
