// Generic list, create and detail pages for every Admin API resource
// described in resources/defs.tsx (section 5.8 areas, FR-ADM-03).
import { useMemo, useState, type FormEvent, type ReactNode } from "react";
import { useInfiniteQuery, useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, Button, CopyField, DataTable, Dialog, SelectField, Spinner, TextAreaField, TextField, api, isApiError, navigate, resourcePath, useLocation, type Page } from "@zeroray/ui-kit";
import { useI18n } from "../i18n/I18nProvider.tsx";
import { useSession } from "../session.tsx";
import type { ActionDef, FilterDef, RenderContext, ResourceDef } from "../resources/types.ts";
import { fromLocalInput, toLocalInput } from "../resources/form.ts";
import { apiQuery, clearedFilters, filterQueryString, filtersFromQuery, hasActiveFilters, invalidFilters, loadAllPages, type FilterValues, type LoadAllLimits } from "../resources/listQuery.ts";
import { PageHeader } from "../components/PageHeader.tsx";
import { PermissionPage } from "../components/PermissionPage.tsx";
import { ResourceForm } from "../components/ResourceForm.tsx";
import { ErrorView } from "../components/ErrorView.tsx";
import { Link } from "../components/Link.tsx";
import { Flash, setFlash } from "../components/flash.tsx";
import { useRefItems } from "../components/refs.tsx";
import { displayValue } from "../resources/display.tsx";
import { managedBy } from "../resources/managed.ts";
import { ManagedDeleteWarning, ManagedNotice } from "../components/Managed.tsx";

type Item = Record<string, unknown>;
type AnyDef = ResourceDef<Item>;

/** Cap of a list loaded in full (ResourceDef.loadAll): 20 pages of 50, at most 1,000 rows. */
const loadAllLimits: LoadAllLimits = { maxPages: 20, maxRows: 1000, pageSize: 50 };

function useCtx(): RenderContext {
  const { t, dt } = useI18n();
  return { t, dt };
}

function Filters({ filters, values, initialInvalid, onApply }: { filters: readonly FilterDef[]; values: FilterValues; initialInvalid: readonly string[]; onApply: (v: FilterValues) => void }) {
  const { t } = useI18n();
  const [draft, setDraft] = useState(values);
  // Values from the URL are checked like typed ones (a hand-edited or stale link).
  const [invalid, setInvalid] = useState<readonly string[]>(initialInvalid);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const bad = invalidFilters(filters, draft);
    setInvalid(bad);
    if (bad.length > 0) return;
    onApply(Object.fromEntries(Object.entries(draft).map(([k, v]) => [k, v.trim()])));
  };
  return (
    <form className="filters" onSubmit={submit} role="search" aria-label={t("list.filters")} data-testid="filters">
      {filters.map((f) => (
        <FilterInput
          key={f.param}
          filter={f}
          value={draft[f.param] ?? ""}
          error={invalid.includes(f.param) ? t(f.kind === "datetime" ? "list.invalidDate" : "list.invalidId") : undefined}
          onChange={(v) => setDraft((d) => ({ ...d, [f.param]: v }))}
        />
      ))}
      <div className="filters-actions">
        <Button type="submit" variant="primary" data-testid="apply-filters">
          {t("list.apply")}
        </Button>
        <Button
          onClick={() => {
            const cleared = clearedFilters(filters);
            setDraft(cleared);
            setInvalid([]);
            onApply(cleared);
          }}
          data-testid="reset-filters"
        >
          {t("list.reset")}
        </Button>
      </div>
    </form>
  );
}

function FilterInput({ filter: f, value, error, onChange }: { filter: FilterDef; value: string; error?: string | undefined; onChange: (v: string) => void }) {
  const { t } = useI18n();
  const refs = useRefItems(f.kind === "ref" ? f.ref : undefined);
  if (f.kind === "select") {
    return <SelectField label={t(f.label)} value={value} onChange={onChange} options={(f.options ?? []).map((o) => ({ value: o.value, label: t(o.label) }))} emptyLabel={t("list.any")} testId={`filter-${f.param}`} />;
  }
  if (f.kind === "ref" && refs.data) {
    const options = refs.data.map((i) => ({ value: String(i.id), label: f.ref ? f.ref.label(i) : String(i.id) }));
    // A value from a link that is not in the reference list (for example a
    // deleted application) stays selectable, so the filter is not lost.
    if (value && !options.some((o) => o.value === value)) options.push({ value, label: value });
    return <SelectField label={t(f.label)} value={value} onChange={onChange} options={options} emptyLabel={t("list.any")} testId={`filter-${f.param}`} />;
  }
  if (f.kind === "datetime") {
    // The value is RFC 3339 (as in the URL and the API); the input shows local time.
    return <TextField label={t(f.label)} type="datetime-local" value={value ? toLocalInput(value) : ""} onChange={(v) => onChange(fromLocalInput(v) ?? "")} error={error} testId={`filter-${f.param}`} />;
  }
  return <TextField label={t(f.label)} value={value} onChange={onChange} error={error} hint={f.kind === "id" ? t("list.idHint") : undefined} testId={`filter-${f.param}`} />;
}

export function ResourceListPage({ def, intro }: { def: AnyDef; intro?: ReactNode }) {
  const { t } = useI18n();
  const ctx = useCtx();
  const { can } = useSession();
  const location = useLocation();
  const search = location.query.toString();
  // A reference filter whose collection the role may not list (for example
  // the application filter for an Access Approver) becomes an ID input that
  // is checked like any other ID filter.
  const filters = useMemo(
    () => (def.filters ?? []).map((f): FilterDef => (f.kind === "ref" && f.ref && !can(f.ref.op) ? { ...f, kind: "id" } : f)),
    [def.filters, can],
  );
  // The filters live in the URL, so a filtered list can be linked to.
  const filterValues = useMemo(() => filtersFromQuery(filters, new URLSearchParams(search)), [filters, search]);
  const applyFilters = (v: FilterValues) => {
    const target = `/${def.key}${filterQueryString(filters, v)}`;
    // Re-applying the same filters adds no history entry.
    if (target !== `${location.path}${search ? `?${search}` : ""}`) navigate(target);
  };
  const invalid = useMemo(() => invalidFilters(filters, filterValues), [filters, filterValues]);
  const query = apiQuery(filters, filterValues);
  const filtered = hasActiveFilters(filters, filterValues);
  // Invalid values from the URL would only earn a 400; the form says what is wrong.
  const enabled = can(def.ops.list) && invalid.length === 0;
  const loadAll = def.loadAll && def.loadAll.when(filterValues) ? def.loadAll : undefined;
  const list = useInfiniteQuery({
    queryKey: ["list", def.collection, query],
    enabled: enabled && !loadAll,
    initialPageParam: undefined as string | undefined,
    queryFn: async ({ pageParam }) => (await api.get<Page<Item>>(def.collection, { ...query, limit: 50, cursor: pageParam })).data,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
  });
  const all = useQuery({
    queryKey: ["list", def.collection, query, "all"],
    enabled: enabled && !!loadAll,
    queryFn: async () =>
      loadAllPages(
        async (cursor, limit) => {
          const page = (await api.get<Page<Item> & Item>(def.collection, { ...query, limit, cursor })).data;
          return { items: page.items, next_cursor: page.next_cursor, expected: loadAll?.expected?.(page, filterValues) };
        },
        loadAllLimits,
      ),
  });
  if (!can(def.ops.list)) return <PermissionPage />;
  const current = loadAll ? all : list;
  const paged = list.data?.pages.flatMap((p) => p.items) ?? [];
  const rows = loadAll ? loadAll.sort(all.data?.items ?? []) : def.sortRows ? def.sortRows(paged) : paged;
  const columns = def.columns.map((c) => ({
    key: c.key,
    header: t(c.header),
    render: (row: Item) =>
      c.primary ? (
        <Link href={`/${def.key}/${encodeURIComponent(String(row.id))}`} data-testid="row-link">
          {c.render(row, ctx) || String(row.id)}
        </Link>
      ) : (
        c.render(row, ctx)
      ),
  }));
  return (
    <section data-testid={`list-${def.key}`}>
      <PageHeader
        title={t(def.title)}
        actions={
          def.ops.create && can(def.ops.create) ? (
            <Link className="ok-btn ok-btn-primary" href={`/${def.key}/new`} data-testid="create">
              {t("list.create", { what: t(def.singular) })}
            </Link>
          ) : null
        }
      />
      <Flash />
      {intro}
      {def.filters ? <Filters key={search} filters={filters} values={filterValues} initialInvalid={invalid} onApply={applyFilters} /> : null}
      {current.error ? <ErrorView error={current.error} /> : null}
      {loadAll && all.data && !all.data.complete ? (
        <Alert tone="warning" title={t(loadAll.incomplete, { count: all.data.items.length })} testId="list-incomplete" />
      ) : null}
      {invalid.length > 0 ? (
        <Alert tone="warning" title={t("list.invalidLink")} testId="invalid-filters" />
      ) : current.isPending ? (
        <Spinner label={t("common.loading")} />
      ) : (
        <DataTable caption={t(def.title)} columns={columns} rows={rows} rowKey={(r) => String(r.id)} empty={filtered ? t("list.emptyFiltered") : t("list.empty")} testId="list-table" />
      )}
      {!loadAll && list.hasNextPage ? (
        <p>
          <Button onClick={() => void list.fetchNextPage()} busy={list.isFetchingNextPage} data-testid="load-more">
            {t("list.loadMore")}
          </Button>
        </p>
      ) : null}
    </section>
  );
}

export function ResourceCreatePage({ def }: { def: AnyDef }) {
  const { t } = useI18n();
  const { can } = useSession();
  const qc = useQueryClient();
  const [issued, setIssued] = useState<{ token: string; id: string; item: Item } | null>(null);
  if (!def.ops.create || !can(def.ops.create)) return <PermissionPage />;
  return (
    <section data-testid={`create-${def.key}`}>
      <PageHeader title={t("create.title", { what: t(def.singular) })} />
      <ResourceForm<Item>
        fields={def.fields}
        mode="create"
        path={def.collection}
        onCancel={() => navigate(`/${def.key}`)}
        onSaved={({ item }) => {
          void qc.invalidateQueries({ queryKey: ["list", def.collection] });
          void qc.invalidateQueries({ queryKey: ["ref", def.collection] });
          if (def.issuesToken && typeof item.token === "string") {
            setIssued({ token: item.token, id: String(item.id), item });
            return;
          }
          setFlash(t("flash.created", { what: t(def.singular) }));
          navigate(`/${def.key}/${encodeURIComponent(String(item.id))}`);
        }}
      />
      <Dialog
        open={issued !== null}
        title={t("token.title")}
        testId="token-dialog"
        onClose={() => issued && navigate(`/${def.key}/${encodeURIComponent(issued.id)}`)}
        actions={
          <Button variant="primary" onClick={() => issued && navigate(`/${def.key}/${encodeURIComponent(issued.id)}`)} data-testid="token-done">
            {t("token.done")}
          </Button>
        }
      >
        <Alert tone="warning">
          <p>{t("token.once")}</p>
        </Alert>
        <CopyField
          label={t("token.value")}
          value={issued?.token ?? ""}
          rows={3}
          copyLabel={t("copy.action")}
          name={t("token.copy")}
          copied={t("copy.done")}
          failed={t("copy.failed")}
          testId="issued-token"
        />
        {issued && def.issuedExtra ? def.issuedExtra(issued.item) : null}
      </Dialog>
    </section>
  );
}

function ActionButton({ action, item, onDone }: { action: ActionDef<Item>; item: Item; onDone: (message: string) => void }) {
  const { t } = useI18n();
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const run = async () => {
    if (action.reason?.required && reason.trim() === "") return;
    setBusy(true);
    setError(null);
    try {
      await action.run(item, reason.trim());
      setOpen(false);
      setReason("");
      onDone(t(action.done));
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <Button variant={action.variant ?? "secondary"} onClick={() => setOpen(true)} data-testid={`action-${action.key}`}>
        {t(action.label)}
      </Button>
      <Dialog
        open={open}
        title={t(action.label)}
        onClose={() => setOpen(false)}
        testId={`action-dialog-${action.key}`}
        actions={
          <>
            <Button variant={action.variant ?? "primary"} busy={busy} onClick={() => void run()} disabled={!!action.reason?.required && reason.trim() === ""} data-testid="action-confirm">
              {t(action.label)}
            </Button>
            <Button onClick={() => setOpen(false)}>{t("common.cancel")}</Button>
          </>
        }
      >
        {error ? <ErrorView error={error} /> : null}
        {action.confirm ? <p>{t(action.confirm)}</p> : null}
        {action.reason ? (
          <TextAreaField label={t(action.reason.label)} value={reason} onChange={setReason} required={action.reason.required} requiredMark={t("form.requiredMark")} testId="action-reason" />
        ) : null}
      </Dialog>
    </>
  );
}

export function ResourceDetailPage({ def, id }: { def: AnyDef; id: string }) {
  const { t } = useI18n();
  const ctx = useCtx();
  const { can } = useSession();
  const qc = useQueryClient();
  const path = resourcePath(def.collection, id);
  const [message, setMessage] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleteError, setDeleteError] = useState<unknown>(null);
  const [deleting, setDeleting] = useState(false);
  const allowed = can(def.ops.get);
  const q = useQuery({
    queryKey: ["item", def.collection, id],
    enabled: allowed,
    queryFn: async () => api.get<Item>(path),
  });
  if (!allowed) return <PermissionPage />;
  if (q.isPending) return <Spinner label={t("common.loading")} />;
  if (q.error) {
    return (
      <section>
        <PageHeader title={t(def.singular)} />
        <ErrorView error={q.error} />
        <Link href={`/${def.key}`}>{t("detail.back", { what: t(def.title) })}</Link>
      </section>
    );
  }
  const item = q.data.data;
  const etag = q.data.etag;
  const reload = () => {
    void qc.invalidateQueries({ queryKey: ["item", def.collection, id] });
    void qc.invalidateQueries({ queryKey: ["list", def.collection] });
  };
  const canUpdate = !!def.ops.update && can(def.ops.update);
  const canDelete = !!def.ops.remove && can(def.ops.remove);
  const actions = (def.actions ?? []).filter((a) => can(a.op) && (!a.when || a.when(item)));
  const marker = managedBy(item);
  const doDelete = async () => {
    setDeleting(true);
    setDeleteError(null);
    try {
      await api.del(path, def.deleteIfMatch === false ? undefined : etag);
      void qc.invalidateQueries({ queryKey: ["list", def.collection] });
      void qc.invalidateQueries({ queryKey: ["ref", def.collection] });
      setFlash(t("flash.deleted", { what: t(def.singular) }));
      navigate(`/${def.key}`);
    } catch (e) {
      setDeleteError(e);
    } finally {
      setDeleting(false);
    }
  };
  return (
    <section data-testid={`detail-${def.key}`}>
      <p className="breadcrumb">
        <Link href={`/${def.key}`}>{t(def.title)}</Link>
      </p>
      <PageHeader
        title={def.name(item) || t(def.singular)}
        actions={
          <>
            {def.headerExtra
              ? def.headerExtra(item, (m) => {
                  setMessage(m);
                  reload();
                })
              : null}
            {actions.map((a) => (
              <ActionButton
                key={a.key}
                action={a}
                item={item}
                onDone={(m) => {
                  setMessage(m);
                  reload();
                }}
              />
            ))}
            {canDelete ? (
              <Button variant="danger" onClick={() => setConfirmDelete(true)} data-testid="delete">
                {t(def.deleteLabel ?? "common.delete")}
              </Button>
            ) : null}
          </>
        }
      />
      <Flash />
      <ManagedNotice item={item} />
      {message ? (
        <Alert tone="success" testId="action-result">
          <p>{message}</p>
        </Alert>
      ) : null}
      {def.details && def.details.length > 0 ? (
        <dl className="details" data-testid="details">
          {def.details
            .filter((d) => !d.when || d.when(item))
            .map((d) => (
              <div key={d.label}>
                <dt>{t(d.label)}</dt>
                <dd>{d.render(item, ctx) ?? t("common.empty")}</dd>
              </div>
            ))}
        </dl>
      ) : null}
      {def.extra ? def.extra(item, reload) : null}
      {def.fields.length > 0 ? (
        <>
          <h2>{canUpdate ? t("detail.edit") : t("detail.settings")}</h2>
          {canUpdate ? (
            <ResourceForm<Item>
              key={etag ?? "none"}
              fields={def.fields}
              mode="update"
              path={path}
              item={item}
              etag={etag}
              onSaved={({ item: saved, etag: newEtag }) => {
                qc.setQueryData(["item", def.collection, id], { data: saved, etag: newEtag, status: 200 });
                void qc.invalidateQueries({ queryKey: ["list", def.collection] });
                setMessage(t("flash.saved"));
              }}
            />
          ) : (
            <dl className="details" data-testid="readonly-fields">
              {def.fields
                .filter((f) => f.onUpdate !== false && f.kind !== "secret" && (!f.when || f.when(item)))
                .map((f) => (
                  <div key={f.path}>
                    <dt>{t(f.label)}</dt>
                    <dd>{displayValue(f, item, ctx)}</dd>
                  </div>
                ))}
            </dl>
          )}
        </>
      ) : null}
      <Dialog
        open={confirmDelete}
        title={t("delete.title", { name: def.name(item) || t(def.singular) })}
        onClose={() => setConfirmDelete(false)}
        testId="delete-dialog"
        actions={
          <>
            {isApiError(deleteError, 412) ? (
              <Button
                variant="primary"
                onClick={() => {
                  setDeleteError(null);
                  setConfirmDelete(false);
                  reload();
                }}
                data-testid="delete-reload"
              >
                {t("conflict.reload")}
              </Button>
            ) : (
              <Button variant="danger" busy={deleting} onClick={() => void doDelete()} data-testid="delete-confirm">
                {marker ? t("managed.deleteAnyway") : t(def.deleteLabel ?? "common.delete")}
              </Button>
            )}
            <Button onClick={() => setConfirmDelete(false)}>{t("common.cancel")}</Button>
          </>
        }
      >
        {isApiError(deleteError, 412) ? (
          <Alert tone="warning" title={t("conflict.deleteTitle")} testId="delete-conflict">
            <p>{t("conflict.deleteText")}</p>
          </Alert>
        ) : deleteError ? (
          <ErrorView error={deleteError} />
        ) : (
          <>
            {marker ? <ManagedDeleteWarning marker={marker} /> : null}
            <p>{t("delete.text")}</p>
          </>
        )}
      </Dialog>
    </section>
  );
}
