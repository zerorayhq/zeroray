// Policy dry-run (FR-POL-06, section 7.4 item 6): evaluates the saved policy
// or the unsaved draft against a described user and context, without side
// effects, and shows the decision and its trace.
import { useState, type FormEvent } from "react";
import { Alert, Badge, Button, DataTable, SelectField, TextAreaField, TextField, api, resourcePath, splitLines } from "@zeroray/ui-kit";
import type { admin } from "@zeroray/api";
import { useI18n } from "../i18n/I18nProvider.tsx";
import type { MessageKey } from "../i18n/catalog.ts";
import { refs } from "../resources/defs.tsx";
import { useRefItems } from "../components/refs.tsx";
import { ErrorView } from "../components/ErrorView.tsx";
import { fromLocalInput } from "../resources/form.ts";
import { references, type PolicyDocument } from "./model.ts";

type Result = admin.components["schemas"]["EvaluationResult"];

export function DryRun({ policyId, draft, draftValid, onResult }: { policyId: string; draft: PolicyDocument; draftValid: boolean; onResult: (r: Result | null) => void }) {
  const { t } = useI18n();
  const idps = useRefItems(refs.identityProviders);
  const webhooks = useRefItems(refs.webhookEndpoints);
  const [idp, setIdp] = useState("");
  const [subject, setSubject] = useState("");
  const [groups, setGroups] = useState("");
  const [amr, setAmr] = useState("");
  const [acr, setAcr] = useState("");
  const [ip, setIp] = useState("");
  const [country, setCountry] = useState("");
  const [ua, setUa] = useState("");
  const [time, setTime] = useState("");
  const [useDraft, setUseDraft] = useState(true);
  const [temporaryAccess, setTemporaryAccess] = useState(false);
  const [verdicts, setVerdicts] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [result, setResult] = useState<Result | null>(null);
  const endpointIds = references(draft).webhooks;

  const run = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const context: Record<string, string> = {};
      if (ip.trim()) context.client_ip = ip.trim();
      if (country.trim()) context.country = country.trim().toUpperCase();
      if (ua.trim()) context.user_agent = ua.trim();
      const when = fromLocalInput(time);
      if (when) context.time = when;
      const subj: Record<string, unknown> = { idp_id: idp, subject: subject.trim() };
      if (groups.trim()) subj.groups = splitLines(groups);
      if (amr.trim()) subj.amr = splitLines(amr);
      if (acr.trim()) subj.acr = acr.trim();
      const wv = Object.fromEntries(Object.entries(verdicts).filter(([, v]) => v));
      const body: Record<string, unknown> = { subject: subj, context };
      if (Object.keys(wv).length > 0) body.webhook_verdicts = wv;
      if (useDraft) body.document = draft;
      if (temporaryAccess) body.temporary_access_active = true;
      const r = await api.post<Result>(resourcePath("/policies", policyId, ":evaluate"), body);
      setResult(r.data);
      onResult(r.data);
    } catch (err) {
      setError(err);
      setResult(null);
      onResult(null);
    } finally {
      setBusy(false);
    }
  };

  const idpOptions = (idps.data ?? []).map((i) => ({ value: String(i.id), label: String(i.display_name ?? i.id) }));
  return (
    <section className="panel" aria-labelledby="dryrun-title" data-testid="dry-run">
      <h2 id="dryrun-title">{t("dryrun.title")}</h2>
      <p className="muted">{t("dryrun.lead")}</p>
      <form onSubmit={run}>
        <div className="form-grid">
          {idps.data ? (
            <SelectField label={t("dryrun.idp")} value={idp} onChange={setIdp} options={idpOptions} emptyLabel={t("form.choose")} required requiredMark={t("form.requiredMark")} testId="dry-idp" />
          ) : (
            <TextField label={t("dryrun.idp")} value={idp} onChange={setIdp} required requiredMark={t("form.requiredMark")} testId="dry-idp" />
          )}
          <TextField label={t("dryrun.subject")} value={subject} onChange={setSubject} required requiredMark={t("form.requiredMark")} testId="dry-subject" />
          <TextAreaField label={t("dryrun.groups")} hint={t("form.hint.lines")} value={groups} onChange={setGroups} rows={2} monospace testId="dry-groups" />
          <TextAreaField label={t("dryrun.amr")} hint={t("form.hint.lines")} value={amr} onChange={setAmr} rows={2} monospace testId="dry-amr" />
          <TextField label={t("dryrun.acr")} value={acr} onChange={setAcr} testId="dry-acr" />
          <TextField label={t("dryrun.ip")} value={ip} onChange={setIp} testId="dry-ip" />
          <TextField label={t("dryrun.country")} hint={t("dryrun.countryHint")} value={country} onChange={setCountry} testId="dry-country" />
          <TextField label={t("dryrun.userAgent")} value={ua} onChange={setUa} testId="dry-ua" />
          <TextField label={t("dryrun.time")} type="datetime-local" value={time} onChange={setTime} testId="dry-time" />
          {endpointIds.map((id) => {
            const name = webhooks.data?.find((w) => w.id === id)?.name;
            return (
              <SelectField
                key={id}
                label={t("dryrun.verdict", { endpoint: String(name ?? id) })}
                value={verdicts[id] ?? ""}
                onChange={(v) => setVerdicts((cur) => ({ ...cur, [id]: v }))}
                options={(["allow", "deny", "pending", "error"] as const).map((v) => ({ value: v, label: t(`dryrun.verdictValue.${v}`) }))}
                emptyLabel={t("dryrun.verdictNone")}
                testId={`dry-verdict-${id}`}
              />
            );
          })}
        </div>
        <label className="ok-check">
          <input type="checkbox" checked={useDraft} onChange={(e) => setUseDraft(e.target.checked)} data-testid="dry-use-draft" />
          {t("dryrun.useDraft")}
        </label>
        <label className="ok-check">
          <input type="checkbox" checked={temporaryAccess} onChange={(e) => setTemporaryAccess(e.target.checked)} data-testid="dry-temporary-access" />
          {t("dryrun.temporaryAccess")}
        </label>
        {useDraft && !draftValid ? (
          <Alert tone="warning">
            <p>{t("dryrun.draftInvalid")}</p>
          </Alert>
        ) : null}
        <p>
          <Button type="submit" variant="primary" busy={busy} disabled={!idp || !subject.trim() || (useDraft && !draftValid)} data-testid="dry-run-submit">
            {t("dryrun.run")}
          </Button>
        </p>
      </form>
      {error ? <ErrorView error={error} /> : null}
      {result ? (
        <div data-testid="dry-result">
          <p className="decision">
            {t("dryrun.decision")}{" "}
            <Badge tone={result.decision === "allow" ? "success" : "danger"}>{t(`dryrun.decisionValue.${result.decision}`)}</Badge>{" "}
            <span data-testid="dry-reason">{t(`reason.${result.reason}` as MessageKey)}</span>
            {result.deciding_path ? <span className="muted">{` · ${t("dryrun.decidingPath", { path: result.deciding_path })}`}</span> : null}
          </p>
          {result.requestable_by_policy !== undefined || result.depends_on_temporary_grant !== undefined ? (
            <dl className="details" data-testid="dry-temporary">
              {result.requestable_by_policy !== undefined ? (
                <div>
                  <dt>{t("dryrun.requestable")}</dt>
                  <dd data-testid="dry-requestable">{result.requestable_by_policy ? t("common.yes") : t("common.no")}</dd>
                </div>
              ) : null}
              {result.max_duration_hours !== undefined ? (
                <div>
                  <dt>{t("dryrun.maxDuration")}</dt>
                  <dd data-testid="dry-max-duration">{typeof result.max_duration_hours === "number" ? t("duration.hours", { count: result.max_duration_hours }) : t("common.empty")}</dd>
                </div>
              ) : null}
              {result.depends_on_temporary_grant !== undefined ? (
                <div>
                  <dt>{t("dryrun.dependsOnGrant")}</dt>
                  <dd data-testid="dry-depends">{result.depends_on_temporary_grant ? t("common.yes") : t("common.no")}</dd>
                </div>
              ) : null}
            </dl>
          ) : null}
          <DataTable
            caption={t("dryrun.trace")}
            columns={[
              { key: "path", header: t("dryrun.tracePath"), render: (s) => <code>{s.path}</code> },
              { key: "node", header: t("dryrun.traceNode"), render: (s) => s.node },
              { key: "outcome", header: t("dryrun.traceOutcome"), render: (s) => t(`policy.outcome.${s.outcome}`) },
              { key: "detail", header: t("dryrun.traceDetail"), render: (s) => s.detail ?? "" },
            ]}
            rows={result.trace}
            rowKey={(s) => `${s.path}-${s.node}`}
            empty={t("list.empty")}
            testId="dry-trace"
          />
        </div>
      ) : null}
    </section>
  );
}
