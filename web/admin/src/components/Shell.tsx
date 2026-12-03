// The admin layout: skip link, header with the principal, roles, language
// and logout, role-aware navigation, the page and the help panel.
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Button, isLanguage, languageNames, languages, useLocation } from "@zeroray/ui-kit";
import { useI18n } from "../i18n/I18nProvider.tsx";
import { useSession } from "../session.tsx";
import { navigation, isActive, pendingBadgeHref } from "../nav.ts";
import type { HelpKey } from "../help.ts";
import { HelpPanel } from "./HelpPanel.tsx";
import { Link } from "./Link.tsx";
import { roleKey } from "./PermissionPage.tsx";
import { PendingBadge } from "../access/pending.tsx";

const helpStorageKey = "zeroray.admin.help";

function readHelpOpen(): boolean {
  try {
    return window.localStorage.getItem(helpStorageKey) !== "closed";
  } catch {
    return true;
  }
}

export function Shell({ help, children }: { help: HelpKey; children: ReactNode }) {
  const { t, language, setLanguage } = useI18n();
  const { principal, can, logout, home } = useSession();
  const { path } = useLocation();
  const [helpOpen, setHelpOpen] = useState(readHelpOpen);
  const [navOpen, setNavOpen] = useState(false);
  const main = useRef<HTMLElement>(null);
  const first = useRef(true);

  useEffect(() => {
    try {
      window.localStorage.setItem(helpStorageKey, helpOpen ? "open" : "closed");
    } catch {
      // ignore
    }
  }, [helpOpen]);

  // Move focus to the new page's heading after client-side navigation, so
  // screen reader and keyboard users land on the new content.
  useEffect(() => {
    setNavOpen(false);
    if (first.current) {
      first.current = false;
      return;
    }
    const h = document.getElementById("page-title");
    (h ?? main.current)?.focus();
  }, [path]);

  return (
    <div className={`shell${helpOpen ? " with-help" : ""}`}>
      <a className="skip-link" href="#main">
        {t("shell.skip")}
      </a>
      <header className="topbar">
        <Button variant="ghost" className="nav-toggle" aria-expanded={navOpen} aria-controls="main-nav" onClick={() => setNavOpen((o) => !o)}>
          {t("shell.menu")}
        </Button>
        <Link className="brand" href={home}>
          <img src="/ui/favicon.svg" alt="" width="24" height="24" />
          <span>{t("app.name")}</span>
        </Link>
        <div className="topbar-right">
          <span className="who" data-testid="principal">
            <span className="who-name">{principal.display_name ?? principal.email ?? principal.id}</span>
            <span className="who-roles" data-testid="principal-roles">
              {principal.roles.map((r) => t(`role.${roleKey(r)}`)).join(", ")}
            </span>
          </span>
          <label className="lang">
            <span className="ok-visually-hidden">{t("shell.language")}</span>
            <select value={language} onChange={(e) => setLanguage(isLanguage(e.target.value) ? e.target.value : "en")} data-testid="language">
              {languages.map((l) => (
                <option key={l} value={l} lang={l}>
                  {languageNames[l]}
                </option>
              ))}
            </select>
          </label>
          <Button onClick={() => setHelpOpen((o) => !o)} aria-pressed={helpOpen} data-testid="help-toggle">
            {t("help.toggle")}
          </Button>
          <Button onClick={() => void logout()} data-testid="logout">
            {t("shell.logout")}
          </Button>
        </div>
      </header>
      <nav id="main-nav" className={`sidenav${navOpen ? " open" : ""}`} aria-label={t("shell.navigation")} data-testid="nav">
        {navigation.map((g) => {
          const items = g.items.filter((i) => can(i.op));
          if (items.length === 0) return null;
          return (
            <div key={g.label} className="nav-group">
              <p className="nav-group-label">{t(g.label)}</p>
              <ul>
                {items.map((i) => (
                  <li key={i.href}>
                    <Link href={i.href} aria-current={isActive(i.href, path) ? "page" : undefined} data-testid={`nav-${i.href === "/" ? "dashboard" : i.href.slice(1)}`}>
                      {t(i.label)}
                      {i.href === pendingBadgeHref && can("approveAccessRequest") ? <PendingBadge /> : null}
                    </Link>
                  </li>
                ))}
              </ul>
            </div>
          );
        })}
      </nav>
      <main id="main" ref={main} tabIndex={-1}>
        {children}
      </main>
      {helpOpen ? <HelpPanel page={help} onClose={() => setHelpOpen(false)} /> : null}
    </div>
  );
}
