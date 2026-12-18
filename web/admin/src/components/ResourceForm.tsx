// Create and update form of a resource, with client-side validation, server
// validation errors per field and the 412 reload-and-merge prompt (IF-1
// optimistic concurrency, WS7 acceptance criteria).
import { Fragment, useMemo, useState, type FormEvent } from "react";
import { Alert, Button, Dialog, api, isApiError } from "@zeroray/ui-kit";
import { useI18n } from "../i18n/I18nProvider.tsx";
import type { FieldDef, Values } from "../resources/types.ts";
import { activeFields, changedPaths, createBody, initialValues, project, serverErrors, updatePatch, validate, type FieldErrors } from "../resources/form.ts";
import { clears, replaces } from "../resources/clears.ts";
import { managedBy } from "../resources/managed.ts";
import { FieldInput } from "./FieldInput.tsx";
import { ErrorView } from "./ErrorView.tsx";

export interface Saved<T> {
  item: T;
  etag: string | undefined;
}

interface Props<T> {
  fields: readonly FieldDef[];
  mode: "create" | "update";
  /** POST target (create) or resource path (update). */
  path: string;
  item?: T;
  etag?: string | undefined;
  onSaved: (saved: Saved<T>) => void;
  onCancel?: () => void;
  submitLabel?: string;
  testId?: string;
}

interface Conflict<T> {
  latest: T;
  etag: string | undefined;
  mine: string[];
  theirs: string[];
}

export function ResourceForm<T extends Record<string, unknown>>({ fields, mode, path, item, etag, onSaved, onCancel, submitLabel, testId }: Props<T>) {
  const { t } = useI18n();
  const [base, setBase] = useState<{ item: T | undefined; etag: string | undefined }>({ item, etag });
  const original = useMemo(() => (base.item ? project(fields, base.item) : initialValues(fields)), [fields, base.item]);
  const [values, setValues] = useState<Values>(original);
  const [errors, setErrors] = useState<FieldErrors>({});
  const [failure, setFailure] = useState<unknown>(null);
  const [other, setOther] = useState<string[]>([]);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [conflict, setConflict] = useState<Conflict<T> | null>(null);
  // An update that clears a field with side effects, or that changes a
  // resource an external tool manages (ADR-0085 decision 8), waits for
  // confirmation.
  const [pendingClear, setPendingClear] = useState<{ title: string; messages: string[]; confirmLabel: string; vals: Values; orig: Values; ifMatch: string | undefined; current: T | undefined } | null>(null);

  const visible = activeFields(fields, mode, values);

  const handleError = async (e: unknown) => {
    if (isApiError(e, 412) && mode === "update") {
      const latest = await api.get<T>(path);
      const latestValues = project(fields, latest.data);
      setConflict({
        latest: latest.data,
        etag: latest.etag,
        mine: changedPaths(visible, original, values).concat(visible.filter((f) => f.kind === "secret" && values[f.path]).map((f) => f.path)),
        theirs: changedPaths(visible, original, latestValues),
      });
      return;
    }
    if (isApiError(e) && (e.status === 400 || e.status === 422) && e.errors.length > 0) {
      const mapped = serverErrors(fields, e.errors);
      setErrors(mapped.byField);
      setOther(mapped.other);
      if (mapped.other.length === 0 && Object.keys(mapped.byField).length > 0) return;
    }
    setFailure(e);
  };

  // `current` is the item that `orig` was projected from. keepMine passes the
  // latest item of a 412 conflict, because setBase has not re-rendered yet
  // when it calls submit, so base.item would still be the stale one and miss
  // a marker that a tool set while the admin was editing.
  const submit = async (vals: Values, orig: Values, ifMatch: string | undefined, current: T | undefined, confirmed = false) => {
    setFailure(null);
    setOther([]);
    setNotice(null);
    const v = validate(fields, mode, vals);
    setErrors(v);
    if (Object.keys(v).length > 0) return;
    setBusy(true);
    try {
      if (mode === "create") {
        const r = await api.post<T>(path, createBody(fields, vals));
        onSaved({ item: r.data, etag: r.etag });
      } else {
        const patch = updatePatch(fields, orig, vals);
        if (!patch) {
          setNotice(t("form.noChanges"));
          return;
        }
        if (!confirmed) {
          const active = activeFields(fields, mode, orig);
          const cleared = active.find((f) => f.confirmClear && clears(patch, f.path));
          const replaced = cleared ? undefined : active.find((f) => f.confirmReplace && replaces(patch, f.path, orig[f.path]));
          const marker = managedBy(current);
          const messages: string[] = [];
          if (marker) messages.push(t("managed.confirmChange", { tool: marker.tool }));
          if (cleared?.confirmClear) messages.push(t(cleared.confirmClear));
          else if (replaced?.confirmReplace) messages.push(t(replaced.confirmReplace));
          if (messages.length > 0) {
            const title = marker ? t("managed.confirmTitle") : cleared ? t("form.confirmClearTitle") : t("form.confirmChangeTitle");
            setPendingClear({ title, messages, confirmLabel: marker ? t("managed.saveAnyway") : t("common.save"), vals, orig, ifMatch, current });
            return;
          }
        }
        const r = await api.patch<T>(path, patch, ifMatch);
        setBase({ item: r.data, etag: r.etag });
        setValues(project(fields, r.data));
        onSaved({ item: r.data, etag: r.etag });
      }
    } catch (e) {
      await handleError(e);
    } finally {
      setBusy(false);
    }
  };

  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    void submit(values, original, base.etag, base.item);
  };

  const keepMine = () => {
    if (!conflict) return;
    const latestValues = project(fields, conflict.latest);
    const merged: Values = { ...latestValues };
    for (const p of conflict.mine) merged[p] = values[p];
    setBase({ item: conflict.latest, etag: conflict.etag });
    setValues(merged);
    setConflict(null);
    void submit(merged, latestValues, conflict.etag, conflict.latest);
  };

  const discardMine = () => {
    if (!conflict) return;
    setBase({ item: conflict.latest, etag: conflict.etag });
    setValues(project(fields, conflict.latest));
    setConflict(null);
    setNotice(t("conflict.reloaded"));
  };

  const show = (f: FieldDef, vals: Values) => {
    const v = vals[f.path];
    if (f.kind === "secret") return v ? t("conflict.newSecret") : t("conflict.unchanged");
    if (typeof v === "boolean") return v ? t("common.yes") : t("common.no");
    if (Array.isArray(v)) return v.join(", ") || t("common.empty");
    if (v === null || v === undefined || v === "") return t(f.emptyLabel ?? "common.empty");
    const opt = f.options?.find((o) => o.value === v);
    return opt ? t(opt.label) : String(v);
  };

  return (
    <form className="resource-form" onSubmit={onSubmit} noValidate data-testid={testId ?? `form-${mode}`}>
      {failure ? <ErrorView error={failure} /> : null}
      {other.length > 0 ? (
        <Alert tone="danger" title={t("form.serverInvalid")} testId="server-invalid">
          {other.map((o) => (
            <p key={o}>{o}</p>
          ))}
        </Alert>
      ) : null}
      {notice ? <Alert tone="info">{notice}</Alert> : null}
      <div className="form-grid">
        {visible.map((f) => (
          <Fragment key={f.path}>
            <FieldInput
              field={f}
              mode={mode}
              value={values[f.path]}
              item={base.item}
              issue={errors[f.path]}
              onChange={(v) => setValues((cur) => ({ ...cur, [f.path]: v }))}
            />
            {f.note ? f.note(values) : null}
          </Fragment>
        ))}
      </div>
      <div className="form-actions">
        <Button type="submit" variant="primary" busy={busy} data-testid="save">
          {submitLabel ?? (mode === "create" ? t("common.create") : t("common.save"))}
        </Button>
        {onCancel ? (
          <Button onClick={onCancel} data-testid="cancel">
            {t("common.cancel")}
          </Button>
        ) : null}
      </div>
      <Dialog
        open={pendingClear !== null}
        title={pendingClear?.title ?? ""}
        onClose={() => setPendingClear(null)}
        testId="confirm-clear-dialog"
        actions={
          <>
            <Button
              variant="danger"
              onClick={() => {
                const p = pendingClear;
                setPendingClear(null);
                if (p) void submit(p.vals, p.orig, p.ifMatch, p.current, true);
              }}
              data-testid="confirm-clear"
            >
              {pendingClear?.confirmLabel ?? t("common.save")}
            </Button>
            <Button onClick={() => setPendingClear(null)} data-testid="confirm-clear-cancel">
              {t("common.cancel")}
            </Button>
          </>
        }
      >
        {pendingClear?.messages.map((m) => (
          <p key={m}>{m}</p>
        ))}
      </Dialog>
      <Dialog
        open={conflict !== null}
        title={t("conflict.title")}
        onClose={() => setConflict(null)}
        testId="conflict-dialog"
        wide
        actions={
          <>
            <Button variant="primary" onClick={keepMine} data-testid="conflict-keep-mine">
              {t("conflict.keepMine")}
            </Button>
            <Button onClick={discardMine} data-testid="conflict-discard">
              {t("conflict.discard")}
            </Button>
          </>
        }
      >
        <p>{t("conflict.intro")}</p>
        {conflict ? (
          <table className="ok-table">
            <caption className="ok-visually-hidden">{t("conflict.title")}</caption>
            <thead>
              <tr>
                <th scope="col">{t("conflict.field")}</th>
                <th scope="col">{t("conflict.mine")}</th>
                <th scope="col">{t("conflict.theirs")}</th>
              </tr>
            </thead>
            <tbody>
              {fields
                .filter((f) => conflict.mine.includes(f.path) || conflict.theirs.includes(f.path))
                .map((f) => {
                  const both = conflict.mine.includes(f.path) && conflict.theirs.includes(f.path);
                  const latestValues = project(fields, conflict.latest);
                  return (
                    <tr key={f.path} data-testid={`conflict-row-${f.path}`} className={both ? "conflict-both" : undefined}>
                      <th scope="row">
                        {t(f.label)}
                        {both ? <span className="conflict-mark">{` ${t("conflict.bothChanged")}`}</span> : null}
                      </th>
                      <td>{conflict.mine.includes(f.path) ? show(f, values) : t("conflict.unchanged")}</td>
                      <td>{conflict.theirs.includes(f.path) ? show(f, latestValues) : t("conflict.unchanged")}</td>
                    </tr>
                  );
                })}
            </tbody>
          </table>
        ) : null}
        <p className="muted">{t("conflict.explain")}</p>
      </Dialog>
    </form>
  );
}

