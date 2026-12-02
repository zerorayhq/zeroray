import { useEffect, useId, useRef, useState, type FormEvent } from "react";
import { useQuery } from "@tanstack/react-query";
import { getLoginOptions, startLoginURL } from "../api.ts";
import { claimAutoLogin } from "../autoLogin.ts";
import { loginParams } from "../returnTo.ts";
import { Card, Layout } from "../components/Layout.tsx";
import { Spinner } from "../components/Spinner.tsx";
import { useI18n } from "../i18n/I18nProvider.tsx";

function go(url: string) {
  window.location.assign(url);
}

/**
 * Login page with identity provider selection (flow A step 1, FR-IDN-01,
 * FR-IDN-02): one button per provider, and with several providers an email
 * field for home realm discovery. return_to, binding and login_hint from
 * the query go on to auth/start with the chosen provider (#146, #147).
 * With exactly one provider the page goes straight to it (FR-IDN-05, #146),
 * at most once per pause (autoLogin.ts), and otherwise shows its button.
 */
export function Login() {
  const { t } = useI18n();
  const options = useQuery({ queryKey: ["login-options"], queryFn: () => getLoginOptions() });
  const [noMatch, setNoMatch] = useState(false);
  const [redirecting, setRedirecting] = useState(false);
  const [checking, setChecking] = useState(false);
  const emailId = useId();
  const hintId = useId();

  // An unrouted login_hint from auth/start fills the email field.
  const [email, setEmail] = useState(() => loginParams().loginHint ?? "");

  const start = (idp: string, loginHint?: string) => {
    setRedirecting(true);
    const params = loginParams();
    go(startLoginURL({ ...params, idp, ...(loginHint ? { loginHint } : {}) }));
  };

  const only = options.data?.providers.length === 1 ? options.data.providers[0] : undefined;
  const autoTried = useRef(false);
  const [auto, setAuto] = useState(false);
  useEffect(() => {
    if (!only || autoTried.current) return;
    autoTried.current = true;
    if (claimAutoLogin()) {
      setAuto(true);
      start(only.id);
    }
  }, [only]);

  const discover = async (event: FormEvent) => {
    event.preventDefault();
    const hint = email.trim();
    if (!hint) return;
    setChecking(true);
    setNoMatch(false);
    try {
      const routed = await getLoginOptions(hint);
      if (routed.routed_idp) {
        start(routed.routed_idp, hint);
        return;
      }
      setNoMatch(true);
    } catch {
      setNoMatch(true);
    } finally {
      setChecking(false);
    }
  };

  let body;
  if (redirecting || auto) {
    body = <Spinner label={t("login.redirecting")} />;
  } else if (options.isPending) {
    body = <Spinner />;
  } else if (options.isError) {
    body = (
      <>
        <p className="inline-error" role="alert">
          {t("login.loadFailed")}
        </p>
        <button type="button" className="button button-secondary" onClick={() => void options.refetch()}>
          {t("common.retry")}
        </button>
      </>
    );
  } else if (options.data.providers.length === 0) {
    body = <p className="muted">{t("login.noProviders")}</p>;
  } else {
    const providers = options.data.providers;
    body = (
      <>
        {providers.length > 1 && (
          <>
            <form className="stack" onSubmit={(event) => void discover(event)} data-testid="hrd-form">
              <label htmlFor={emailId} className="field-label">
                {t("login.emailLabel")}
              </label>
              <input
                id={emailId}
                className="input"
                type="email"
                autoComplete="email"
                inputMode="email"
                maxLength={254}
                value={email}
                aria-describedby={hintId}
                onChange={(event) => setEmail(event.target.value)}
                data-testid="login-email"
              />
              <p id={hintId} className="field-hint">
                {t("login.emailHint")}
              </p>
              {noMatch && (
                <p className="inline-error" role="alert">
                  {t("login.emailNoMatch")}
                </p>
              )}
              <button type="submit" className="button button-primary button-block" disabled={checking}>
                {t("login.emailContinue")}
              </button>
            </form>
            <p className="divider">
              <span>{t("login.or")}</span>
            </p>
            <p className="muted">{t("login.chooseProvider")}</p>
          </>
        )}
        <ul className="provider-list">
          {providers.map((provider) => (
            <li key={provider.id}>
              <button
                type="button"
                className={providers.length > 1 ? "button button-secondary button-block" : "button button-primary button-block"}
                onClick={() => start(provider.id)}
                data-testid="provider"
              >
                {t("login.signInWith", { provider: provider.display_name })}
              </button>
            </li>
          ))}
        </ul>
      </>
    );
  }

  return (
    <Layout narrow>
      <Card testId="login">
        <h1>{t("login.title")}</h1>
        <p className="muted">{t("login.intro")}</p>
        {body}
      </Card>
    </Layout>
  );
}
