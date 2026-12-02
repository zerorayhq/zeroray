import type { ReactNode } from "react";
import type { Me } from "../api.ts";
import { useI18n } from "../i18n/I18nProvider.tsx";
import { navigate } from "../router.ts";
import { LanguageSwitch } from "./LanguageSwitch.tsx";
import { Logo } from "./Logo.tsx";
import { SessionPanel } from "./SessionPanel.tsx";

export function Layout({
  me,
  children,
  narrow,
  home = "/",
}: {
  me?: Me | null | undefined;
  children: ReactNode;
  narrow?: boolean;
  /** Where the brand link leads; application host pages pass the portal route. */
  home?: string;
}) {
  const { t } = useI18n();
  return (
    <>
      <a className="skip-link" href="#main">
        {t("nav.skip")}
      </a>
      <header className="topbar">
        <a
          className="brand"
          href={home}
          onClick={(event) => {
            if (!me) return;
            event.preventDefault();
            navigate("/");
          }}
        >
          <Logo />
          <span>{t("app.name")}</span>
        </a>
        <div className="topbar-actions">
          <LanguageSwitch />
          {me && <SessionPanel me={me} />}
        </div>
      </header>
      <main id="main" className={narrow ? "main main-narrow" : "main"} aria-label={t("nav.main")}>
        {children}
      </main>
    </>
  );
}

/** A centered card for login, status, denied and error pages. */
export function Card({ children, testId }: { children: ReactNode; testId?: string }) {
  return (
    <section className="card" data-testid={testId}>
      {children}
    </section>
  );
}
