// Policy assignment on the application page. It is a separate operation
// (PUT /applications/{id}/policy) that only Policy Administrators may call:
// a System Administrator decides where an application points, a Policy
// Administrator who may reach it (section 5.9).
import { useState } from "react";
import { Alert, Button, SelectField, api, isApiError, resourcePath } from "@zeroray/ui-kit";
import { useI18n } from "../i18n/I18nProvider.tsx";
import { useSession } from "../session.tsx";
import { applications, refs } from "../resources/defs.tsx";
import { RefLabel, useRefItems } from "../components/refs.tsx";
import { ErrorView } from "../components/ErrorView.tsx";
import { useManagedConfirm } from "../components/Managed.tsx";

type Item = Record<string, unknown>;

function PolicyAssignment({ item, reload }: { item: Item; reload: () => void }) {
  const { t } = useI18n();
  const { can } = useSession();
  const policyList = useRefItems(refs.policies);
  const current = typeof item.policy_id === "string" ? item.policy_id : "";
  const [value, setValue] = useState(current);
  // Follow the stored assignment after a reload without losing the result
  // message of the last save.
  const [shown, setShown] = useState(current);
  if (shown !== current) {
    setShown(current);
    setValue(current);
  }
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [done, setDone] = useState(false);
  const allowed = can("assignApplicationPolicy");
  // The Kubernetes operator also assigns the policy of an application it
  // manages, so a change here asks first (ADR-0085 decisions 3.1 and 8).
  const managed = useManagedConfirm(item);

  const save = async () => {
    setBusy(true);
    setError(null);
    setDone(false);
    try {
      await api.put(resourcePath("/applications", String(item.id), "/policy"), { policy_id: value || null }, String(item.etag ?? "") || undefined);
      setDone(true);
      reload();
    } catch (e) {
      setError(e);
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="panel" aria-labelledby="assignment-title" data-testid="policy-assignment">
      <h2 id="assignment-title">{t("application.policyTitle")}</h2>
      {!current ? (
        <Alert tone="warning">
          <p>{t("application.noPolicyText")}</p>
        </Alert>
      ) : (
        <p>
          {t("application.currentPolicy")} <RefLabel source={refs.allPolicies} id={current} />
        </p>
      )}
      {allowed ? (
        <>
          {isApiError(error, 412) ? (
            <Alert tone="warning" title={t("conflict.title")} testId="assignment-conflict">
              <p>{t("conflict.assignmentText")}</p>
              <Button onClick={() => { setError(null); reload(); }} data-testid="assignment-reload">
                {t("conflict.reload")}
              </Button>
            </Alert>
          ) : error ? (
            <ErrorView error={error} />
          ) : null}
          {done ? (
            <Alert tone="success" testId="assignment-saved">
              <p>{t("application.assigned")}</p>
            </Alert>
          ) : null}
          <SelectField
            label={t("field.policy")}
            value={value}
            onChange={setValue}
            options={(policyList.data ?? []).map((p) => ({ value: String(p.id), label: String(p.name ?? p.id) }))}
            emptyLabel={t("application.noPolicy")}
            testId="assignment-select"
          />
          <Button variant="primary" busy={busy} disabled={value === current} onClick={() => managed.guard(() => void save())} data-testid="assignment-save">
            {t("application.assign")}
          </Button>
          {managed.dialog}
        </>
      ) : null}
    </section>
  );
}

applications.extra = (item, reload) => <PolicyAssignment key={String(item.id)} item={item} reload={reload} />;
