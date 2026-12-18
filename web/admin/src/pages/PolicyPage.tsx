// Policy and sub-policy page (section 5.8, FR-POL-06): name and settings,
// the visual tree editor with a JSON view, inline validation that blocks
// invalid trees before save, version history, dry-run with trace display,
// and the 412 reload-and-merge prompt.
import { useMemo, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, Button, CheckboxField, DataTable, Dialog, SelectField, Spinner, TextAreaField, TextField, api, isApiError, mergePatch, navigate, resourcePath, type Page } from "@zeroray/ui-kit";
import type { admin } from "@zeroray/api";
import { useI18n } from "../i18n/I18nProvider.tsx";
import { useSession } from "../session.tsx";
import { enumOptions, refs } from "../resources/defs.tsx";
import { PageHeader } from "../components/PageHeader.tsx";
import { PermissionPage } from "../components/PermissionPage.tsx";
import { ErrorView } from "../components/ErrorView.tsx";
import { Link } from "../components/Link.tsx";
import { RefLabel } from "../components/refs.tsx";
import { Flash, setFlash } from "../components/flash.tsx";
import { ManagedDeleteWarning, ManagedNotice, useManagedConfirm } from "../components/Managed.tsx";
import { managedBy } from "../resources/managed.ts";
import { NodeEditor, useIssueMessage, type TraceOutcome } from "../policy/PolicyTree.tsx";
import { DryRun } from "../policy/DryRun.tsx";
import { emptyDocument, validateDocument, type PolicyDocument, type PolicyNode } from "../policy/model.ts";

type Policy = admin.components["schemas"]["Policy"];
type PolicyVersion = admin.components["schemas"]["PolicyVersion"];

interface Meta {
  name: string;
  description: string;
  kind: "policy" | "sub_policy";
  enabled: boolean;
}

const metaOf = (p: Policy): Meta => ({ name: p.name, description: p.description ?? "", kind: p.kind, enabled: p.enabled });

export function PolicyPage({ id }: { id?: string }) {
  const { t } = useI18n();
  const { can } = useSession();
  const q = useQuery({
    queryKey: ["item", "/policies", id],
    enabled: !!id && can("getPolicy"),
    queryFn: async () => api.get<Policy>(resourcePath("/policies", id ?? "")),
  });
  if (!id) {
    if (!can("createPolicy")) return <PermissionPage />;
    return <PolicyEditorView key="new" />;
  }
  if (!can("getPolicy")) return <PermissionPage />;
  if (q.isPending) return <Spinner label={t("common.loading")} />;
  if (q.error) return <ErrorView error={q.error} />;
  // Keyed by ID, not ETag: the editor keeps its own base after a save, and a
  // newer version on the server is handled by the merge prompt (412).
  return <PolicyEditorView key={q.data.data.id} policy={q.data.data} etag={q.data.etag} />;
}

function PolicyEditorView({ policy, etag }: { policy?: Policy; etag?: string | undefined }) {
  const { t } = useI18n();
  const { can } = useSession();
  const qc = useQueryClient();
  const message = useIssueMessage();
  const isNew = !policy;
  const writable = isNew ? can("createPolicy") : can("updatePolicy");
  const [base, setBase] = useState<{ policy: Policy | undefined; etag: string | undefined }>({ policy, etag });
  const [meta, setMeta] = useState<Meta>(policy ? metaOf(policy) : { name: "", description: "", kind: "policy", enabled: true });
  const [doc, setDoc] = useState<PolicyDocument>(() => (policy ? (structuredClone(policy.document) as PolicyDocument) : emptyDocument()));
  const [view, setView] = useState<"tree" | "json">("tree");
  const [jsonText, setJsonText] = useState<string>("");
  const [jsonError, setJsonError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<unknown>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [conflict, setConflict] = useState<{ latest: Policy; etag: string | undefined; mine: string[]; theirs: string[] } | null>(null);
  const [trace, setTrace] = useState<ReadonlyMap<string, TraceOutcome>>(new Map());
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [deleteError, setDeleteError] = useState<unknown>(null);
  const [showVersion, setShowVersion] = useState<PolicyVersion | null>(null);

  const issues = useMemo(() => validateDocument(doc), [doc]);
  const nameMissing = meta.name.trim() === "";
  const blocked = issues.length > 0 || jsonError !== null || nameMissing;

  const versions = useQuery({
    queryKey: ["versions", base.policy?.id],
    enabled: !!base.policy && can("listPolicyVersions"),
    queryFn: async () => (await api.get<Page<PolicyVersion>>(resourcePath("/policies", base.policy?.id ?? "", "/versions"), { limit: 20 })).data.items,
  });

  const switchView = (next: "tree" | "json") => {
    if (next === "json") {
      setJsonText(JSON.stringify(doc, null, 2));
      setJsonError(null);
    }
    if (next === "tree" && jsonError) return;
    setView(next);
  };

  const onJson = (text: string) => {
    setJsonText(text);
    try {
      const parsed: unknown = JSON.parse(text);
      setJsonError(null);
      setDoc(parsed as PolicyDocument);
    } catch (e) {
      setJsonError(e instanceof Error ? e.message : String(e));
    }
  };

  const metaPatch = (from: Meta, to: Meta) => {
    const p: Record<string, unknown> = {};
    if (from.name !== to.name) p.name = to.name.trim();
    if (from.description !== to.description) p.description = to.description;
    if (from.enabled !== to.enabled) p.enabled = to.enabled;
    return p;
  };

  const save = async (fromPolicy: Policy | undefined, ifMatch: string | undefined, nextMeta: Meta, nextDoc: PolicyDocument) => {
    setFailure(null);
    setNotice(null);
    if (blocked) return;
    setBusy(true);
    try {
      if (!fromPolicy) {
        const body: Record<string, unknown> = { name: nextMeta.name.trim(), kind: nextMeta.kind, enabled: nextMeta.enabled, document: nextDoc };
        if (nextMeta.description) body.description = nextMeta.description;
        const r = await api.post<Policy>("/policies", body);
        void qc.invalidateQueries({ queryKey: ["list", "/policies"] });
        void qc.invalidateQueries({ queryKey: ["ref", "/policies"] });
        setFlash(t("flash.created", { what: t("resource.policy") }));
        navigate(`/policies/${encodeURIComponent(r.data.id)}`);
        return;
      }
      const patch: Record<string, unknown> = metaPatch(metaOf(fromPolicy), nextMeta);
      // The document is replaced as a whole: PolicyUpdate validates it as a
      // complete PolicyDocument, and the control plane stores it unchanged.
      if (mergePatch.diff(fromPolicy.document, nextDoc) !== undefined) patch.document = nextDoc;
      if (Object.keys(patch).length === 0) {
        setNotice(t("form.noChanges"));
        return;
      }
      const r = await api.patch<Policy>(resourcePath("/policies", fromPolicy.id), patch, ifMatch);
      setBase({ policy: r.data, etag: r.etag });
      setMeta(metaOf(r.data));
      setDoc(structuredClone(r.data.document) as PolicyDocument);
      qc.setQueryData(["item", "/policies", r.data.id], { data: r.data, etag: r.etag, status: 200 });
      void qc.invalidateQueries({ queryKey: ["list", "/policies"] });
      void qc.invalidateQueries({ queryKey: ["versions", r.data.id] });
      setNotice(t("policy.saved", { version: r.data.version }));
    } catch (e) {
      if (isApiError(e, 412) && fromPolicy) {
        const latest = await api.get<Policy>(resourcePath("/policies", fromPolicy.id));
        const mine = mergePatch.paths({ ...metaPatch(metaOf(fromPolicy), nextMeta), document: mergePatch.diff(fromPolicy.document, nextDoc) ?? {} });
        const theirs = mergePatch.paths({ ...metaPatch(metaOf(fromPolicy), metaOf(latest.data)), document: mergePatch.diff(fromPolicy.document, latest.data.document) ?? {} });
        setConflict({ latest: latest.data, etag: latest.etag, mine, theirs });
      } else setFailure(e);
    } finally {
      setBusy(false);
    }
  };

  const keepMine = () => {
    if (!conflict || !base.policy) return;
    const from = base.policy;
    const latest = conflict.latest;
    const myDocPatch = mergePatch.diff(from.document, doc);
    const mergedDoc = (myDocPatch === undefined ? latest.document : mergePatch.apply(latest.document, myDocPatch)) as PolicyDocument;
    const mergedMeta: Meta = { ...metaOf(latest), ...metaPatch(metaOf(from), meta) } as Meta;
    setBase({ policy: latest, etag: conflict.etag });
    setDoc(mergedDoc);
    setMeta(mergedMeta);
    setConflict(null);
    // The re-save goes through the managed guard with the latest policy: a
    // tool may have claimed it while the admin was editing (ADR-0085).
    const etag = conflict.etag;
    managed.guard(() => void save(latest, etag, mergedMeta, mergedDoc), latest);
  };

  const discardMine = () => {
    if (!conflict) return;
    setBase({ policy: conflict.latest, etag: conflict.etag });
    setMeta(metaOf(conflict.latest));
    setDoc(structuredClone(conflict.latest.document) as PolicyDocument);
    setConflict(null);
    setNotice(t("conflict.reloaded"));
  };

  const doDelete = async () => {
    if (!base.policy) return;
    try {
      await api.del(resourcePath("/policies", base.policy.id), base.etag);
      void qc.invalidateQueries({ queryKey: ["list", "/policies"] });
      void qc.invalidateQueries({ queryKey: ["ref", "/policies"] });
      setFlash(t("flash.deleted", { what: t("resource.policy") }));
      navigate("/policies");
    } catch (e) {
      setDeleteError(e);
    }
  };

  const p = base.policy;
  const marker = managedBy(p);
  // A change of a policy that an external tool manages waits for an explicit
  // confirmation (ADR-0085 decision 8); a save without changes does not ask.
  const managed = useManagedConfirm(p);
  const dirty = !!p && (Object.keys(metaPatch(metaOf(p), meta)).length > 0 || mergePatch.diff(p.document, doc) !== undefined);
  const onSave = () => {
    if (dirty) managed.guard(() => void save(p, base.etag, meta, doc));
    else void save(p, base.etag, meta, doc);
  };
  return (
    <section data-testid={isNew ? "create-policies" : "detail-policies"}>
      <p className="breadcrumb">
        <Link href="/policies">{t("nav.policies")}</Link>
      </p>
      <PageHeader
        title={isNew ? t("create.title", { what: t("resource.policy") }) : p?.name ?? ""}
        actions={
          !isNew && can("deletePolicy") ? (
            <Button variant="danger" onClick={() => setConfirmDelete(true)} data-testid="delete">
              {t("common.delete")}
            </Button>
          ) : null
        }
      >
        {p ? <p className="muted">{t("policy.versionInfo", { version: p.version, by: p.updated_by ?? "" })}</p> : null}
      </PageHeader>
      <Flash />
      <ManagedNotice item={p} />
      {failure ? <ErrorView error={failure} /> : null}
      {notice ? (
        <Alert tone="info" testId="policy-notice">
          <p>{notice}</p>
        </Alert>
      ) : null}
      {!writable ? (
        <Alert tone="info" testId="policy-readonly">
          <p>{t("policy.readOnly")}</p>
        </Alert>
      ) : null}

      <div className="form-grid">
        <TextField label={t("field.name")} value={meta.name} onChange={(v) => setMeta({ ...meta, name: v })} required requiredMark={t("form.requiredMark")} maxLength={100} disabled={!writable} error={nameMissing && writable ? t("form.error.required") : undefined} testId="field-name" />
        <TextAreaField label={t("field.description")} value={meta.description} onChange={(v) => setMeta({ ...meta, description: v })} disabled={!writable} rows={2} testId="field-description" />
        <SelectField
          label={t("field.policyKind")}
          hint={t("hint.policyKind")}
          value={meta.kind}
          onChange={(v) => setMeta({ ...meta, kind: v === "sub_policy" ? "sub_policy" : "policy" })}
          options={enumOptions.policyKind.map((o) => ({ value: o.value, label: t(o.label) }))}
          disabled={!isNew || !writable}
          testId="field-kind"
        />
        <CheckboxField label={t("field.enabled")} checked={meta.enabled} onChange={(v) => setMeta({ ...meta, enabled: v })} disabled={!writable} testId="field-enabled" />
        <TextField label={t("policy.timezone")} hint={t("policy.timezoneHint")} value={typeof doc.timezone === "string" ? doc.timezone : ""} onChange={(v) => { const next = { ...doc }; if (v) next.timezone = v; else delete next.timezone; setDoc(next); }} disabled={!writable || view === "json"} testId="field-timezone" />
      </div>

      <div className="tabs" role="tablist" aria-label={t("policy.views")}>
        <button type="button" role="tab" aria-selected={view === "tree"} className="tab" onClick={() => switchView("tree")} data-testid="tab-tree" disabled={view === "json" && jsonError !== null}>
          {t("policy.viewTree")}
        </button>
        <button type="button" role="tab" aria-selected={view === "json"} className="tab" onClick={() => switchView("json")} data-testid="tab-json">
          {t("policy.viewJson")}
        </button>
      </div>
      <div role="tabpanel" className="tabpanel">
        {view === "tree" ? (
          <div className="policy-tree" data-testid="policy-tree">
            <NodeEditor node={doc.root} pointer="/root" depth={0} issues={issues} trace={trace} readOnly={!writable} onChange={(root: PolicyNode) => setDoc({ ...doc, root })} />
          </div>
        ) : (
          <TextAreaField label={t("policy.json")} hint={t("policy.jsonHint")} value={jsonText} onChange={onJson} rows={22} monospace disabled={!writable} error={jsonError ? t("policy.jsonInvalid", { error: jsonError }) : undefined} testId="policy-json" />
        )}
      </div>

      {issues.length > 0 ? (
        <Alert tone="danger" title={t("policy.issues", { count: issues.length })} testId="policy-issues">
          <ul>
            {issues.slice(0, 20).map((i, n) => (
              <li key={n}>
                <code>{i.node || "/"}</code> {message(i)}
              </li>
            ))}
          </ul>
        </Alert>
      ) : (
        <Alert tone="success" testId="policy-valid">
          <p>{t("policy.valid")}</p>
        </Alert>
      )}
      {writable ? (
        <div className="form-actions">
          <Button variant="primary" busy={busy} disabled={blocked} onClick={onSave} data-testid="save">
            {isNew ? t("common.create") : t("common.save")}
          </Button>
          {blocked ? <span className="muted" data-testid="save-blocked">{t("policy.saveBlocked")}</span> : null}
        </div>
      ) : null}

      {p ? (
        <>
          <DryRun
            policyId={p.id}
            draft={doc}
            draftValid={issues.length === 0 && jsonError === null}
            onResult={(r) => setTrace(new Map((r?.trace ?? []).map((s) => [s.path, s.outcome])))}
          />
          <section className="panel" aria-labelledby="usedby-title">
            <h2 id="usedby-title">{t("policy.usedBy")}</h2>
            {(p.used_by?.applications?.length ?? 0) + (p.used_by?.policies?.length ?? 0) === 0 ? (
              <p className="muted">{t("policy.unused")}</p>
            ) : (
              <ul>
                {(p.used_by?.applications ?? []).map((a) => (
                  <li key={a}>
                    <Link href={`/applications/${encodeURIComponent(a)}`}>
                      <RefLabel source={refs.applications} id={a} />
                    </Link>
                  </li>
                ))}
                {(p.used_by?.policies ?? []).map((x) => (
                  <li key={x}>
                    <Link href={`/policies/${encodeURIComponent(x)}`}>
                      <RefLabel source={refs.allPolicies} id={x} />
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </section>
          {versions.data ? (
            <section className="panel" aria-labelledby="versions-title" data-testid="versions">
              <h2 id="versions-title">{t("policy.versions")}</h2>
              <DataTable
                caption={t("policy.versions")}
                columns={[
                  { key: "v", header: t("field.version"), render: (v: PolicyVersion) => String(v.version) },
                  { key: "at", header: t("field.createdAt"), render: (v: PolicyVersion) => v.created_at },
                  { key: "by", header: t("field.createdBy"), render: (v: PolicyVersion) => v.created_by },
                  { key: "show", header: t("policy.versionShow"), render: (v: PolicyVersion) => <Button variant="ghost" onClick={() => setShowVersion(v)}>{t("policy.versionShowButton", { version: v.version })}</Button> },
                ]}
                rows={versions.data}
                rowKey={(v) => String(v.version)}
                empty={t("list.empty")}
              />
            </section>
          ) : null}
        </>
      ) : (
        <Alert tone="info">
          <p>{t("policy.dryRunAfterSave")}</p>
        </Alert>
      )}

      <Dialog
        open={showVersion !== null}
        title={t("policy.versionTitle", { version: showVersion?.version ?? "" })}
        onClose={() => setShowVersion(null)}
        wide
        testId="version-dialog"
        actions={
          <>
            {writable && showVersion ? (
              <Button
                variant="primary"
                onClick={() => {
                  setDoc(structuredClone(showVersion.document) as PolicyDocument);
                  setView("tree");
                  setShowVersion(null);
                  setNotice(t("policy.versionRestored", { version: showVersion.version }));
                }}
              >
                {t("policy.versionRestore")}
              </Button>
            ) : null}
            <Button onClick={() => setShowVersion(null)}>{t("common.close")}</Button>
          </>
        }
      >
        <pre className="json-view" tabIndex={0}>{showVersion ? JSON.stringify(showVersion.document, null, 2) : ""}</pre>
      </Dialog>

      <Dialog
        open={conflict !== null}
        title={t("conflict.title")}
        onClose={() => setConflict(null)}
        wide
        testId="conflict-dialog"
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
        <p>{t("conflict.policyIntro", { version: conflict?.latest.version ?? "", by: conflict?.latest.updated_by ?? "" })}</p>
        {conflict ? (
          <div className="conflict-columns">
            <div>
              <h3>{t("conflict.mine")}</h3>
              <ul data-testid="conflict-mine">
                {conflict.mine.map((m) => (
                  <li key={m} className={conflict.theirs.includes(m) ? "conflict-both" : undefined}>
                    <code>{m}</code>
                    {conflict.theirs.includes(m) ? <span className="conflict-mark">{` ${t("conflict.bothChanged")}`}</span> : null}
                  </li>
                ))}
              </ul>
            </div>
            <div>
              <h3>{t("conflict.theirs")}</h3>
              <ul data-testid="conflict-theirs">
                {conflict.theirs.map((m) => (
                  <li key={m}>
                    <code>{m}</code>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        ) : null}
        <p className="muted">{t("conflict.policyExplain")}</p>
      </Dialog>

      <Dialog
        open={confirmDelete}
        title={t("delete.title", { name: p?.name ?? "" })}
        onClose={() => setConfirmDelete(false)}
        testId="delete-dialog"
        actions={
          <>
            <Button variant="danger" onClick={() => void doDelete()} data-testid="delete-confirm">
              {marker ? t("managed.deleteAnyway") : t("common.delete")}
            </Button>
            <Button onClick={() => setConfirmDelete(false)}>{t("common.cancel")}</Button>
          </>
        }
      >
        {deleteError ? (
          <ErrorView error={deleteError} />
        ) : (
          <>
            {marker ? <ManagedDeleteWarning marker={marker} /> : null}
            <p>{t("delete.text")}</p>
          </>
        )}
      </Dialog>
      {managed.dialog}
    </section>
  );
}
