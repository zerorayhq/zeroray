import { Alert, isApiError } from "@zeroray/ui-kit";
import { useI18n } from "../i18n/I18nProvider.tsx";
import type { MessageKey } from "../i18n/catalog.ts";
import { decisionProblem } from "../access/model.ts";
import { problemFieldText } from "../resources/form.ts";

const known = [0, 400, 401, 403, 404, 409, 412, 422, 428, 429, 500, 502, 503] as const;

export function errorMessageKey(e: unknown): MessageKey {
  if (isApiError(e)) {
    const s = (known as readonly number[]).includes(e.status) ? e.status : e.status >= 500 ? 500 : 400;
    return `error.status.${s}` as MessageKey;
  }
  return "error.status.500";
}

/** An Admin API failure with its problem details and request ID. */
export function ErrorView({ error, testId }: { error: unknown; testId?: string }) {
  const { t } = useI18n();
  const api = isApiError(error) ? error : undefined;
  // Problem codes the UI can explain in the UI language (access request
  // decisions, ADR-0069); other details come from the server as they are.
  const code = decisionProblem(api?.code);
  return (
    <Alert tone="danger" title={t(errorMessageKey(error))} testId={testId ?? "api-error"}>
      {code ? (
        <p data-testid="error-code" data-code={code}>
          {t(`error.code.${code}`)}
        </p>
      ) : api?.detail ? (
        <p data-testid="error-detail" data-code={api.code ?? undefined}>
          {api.detail}
        </p>
      ) : null}
      {api?.errors.map((e, i) => (
        <p key={i} data-testid="error-field">
          {problemFieldText(e)}
        </p>
      ))}
      {api?.requestId ? <p className="muted">{t("error.requestId", { id: api.requestId })}</p> : null}
    </Alert>
  );
}
