// Admin login (section 5.2): OIDC through a provider's admin client, or the
// break-glass account when it is enabled.
import { useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Alert, Button, Markdown, Spinner, TextField, adminApiBase, api, isApiError, isLanguage, languageNames, languages, useLocation } from "@zeroray/ui-kit";
import type { admin } from "@zeroray/api";
import { useI18n } from "../i18n/I18nProvider.tsx";
import { helpSource } from "../help.ts";
import { ErrorView } from "../components/ErrorView.tsx";

type LoginOptions = admin.components["schemas"]["AdminLoginOptions"];

export function Login() {
  const { t, language, setLanguage } = useI18n();
  const { path, query } = useLocation();
  const qc = useQueryClient();
  const options = useQuery({ queryKey: ["login-options"], queryFn: async () => (await api.get<LoginOptions>("/auth/login-options")).data });
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  // The next attempt returns to the same page, without the failure's parameters.
  const kept = new URLSearchParams(query);
  kept.delete("login_error");
  kept.delete("request_id");
  const returnTo = path.startsWith("/") && !path.startsWith("//") ? `${path}${kept.toString() ? `?${kept.toString()}` : ""}` : "/";
  // Set by the admin login callback when a browser's login failed (#395).
  const loginError = query.get("login_error");
  // Only a value shaped like a request ID is shown (observability.md 4.1).
  const rawRequestId = query.get("request_id");
  const requestId = rawRequestId && /^[A-Za-z0-9._:-]{1,128}$/.test(rawRequestId) ? rawRequestId : null;

  const breakGlass = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.post("/auth/break-glass", { username, password, totp_code: totp });
      await qc.invalidateQueries({ queryKey: ["me"] });
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="login-page">
      <main id="main" className="login-card">
        <div className="login-lang">
          <label>
            <span className="ok-visually-hidden">{t("shell.language")}</span>
            <select value={language} onChange={(e) => setLanguage(isLanguage(e.target.value) ? e.target.value : "en")} data-testid="language">
              {languages.map((l) => (
                <option key={l} value={l} lang={l}>
                  {languageNames[l]}
                </option>
              ))}
            </select>
          </label>
        </div>
        <h1 id="page-title">
          <img src="/ui/favicon.svg" alt="" width="32" height="32" />
          {t("login.title")}
        </h1>
        <p>{t("login.lead")}</p>
        {loginError ? (
          <Alert tone="danger" title={t("login.failed")} testId="login-error">
            <p data-reason={loginError}>
              {loginError === "no_admin_role" ? t("login.failedNoRole") : loginError === "rate_limited" ? t("login.failedRateLimited") : t("login.failedText")}
            </p>
            {requestId ? <p data-testid="login-error-request-id">{t("login.requestId", { id: requestId })}</p> : null}
          </Alert>
        ) : null}
        {options.isPending ? <Spinner label={t("common.loading")} /> : null}
        {options.error ? <ErrorView error={options.error} /> : null}
        {options.data ? (
          <>
            {options.data.providers.length === 0 && !options.data.break_glass_enabled ? (
              <Alert tone="warning">
                <p>{t("login.noProviders")}</p>
              </Alert>
            ) : null}
            <ul className="login-providers">
              {options.data.providers.map((p) => (
                <li key={p.id}>
                  <a
                    className="ok-btn ok-btn-primary"
                    href={`${adminApiBase}/auth/start?idp=${encodeURIComponent(p.id)}&return_to=${encodeURIComponent(returnTo)}`}
                    data-testid="login-provider"
                  >
                    {t("login.with", { provider: p.display_name })}
                  </a>
                </li>
              ))}
            </ul>
            {options.data.break_glass_enabled ? (
              <details className="break-glass">
                <summary>{t("login.breakGlass")}</summary>
                <form onSubmit={breakGlass} data-testid="break-glass-form">
                  {error ? (
                    isApiError(error, 401) ? (
                      <Alert tone="danger">
                        <p>{t("login.breakGlassFailed")}</p>
                      </Alert>
                    ) : (
                      <ErrorView error={error} />
                    )
                  ) : null}
                  <TextField label={t("field.username")} value={username} onChange={setUsername} autoComplete="username" required requiredMark={t("form.requiredMark")} />
                  <TextField label={t("field.password")} type="password" value={password} onChange={setPassword} autoComplete="current-password" required requiredMark={t("form.requiredMark")} />
                  <TextField label={t("field.totp")} value={totp} onChange={setTotp} autoComplete="one-time-code" required requiredMark={t("form.requiredMark")} />
                  <Button type="submit" variant="primary" busy={busy}>
                    {t("login.signIn")}
                  </Button>
                </form>
              </details>
            ) : null}
          </>
        ) : null}
        <details className="login-help" data-testid="help-panel">
          <summary>{t("help.title")}</summary>
          <Markdown source={helpSource(language, "login")} headingOffset={1} />
        </details>
      </main>
    </div>
  );
}
