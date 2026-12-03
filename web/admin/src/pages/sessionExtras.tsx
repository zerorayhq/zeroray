// Links from a session record to its audit events and recordings (FR-REC-04,
// FR-AUD-01, issue #49). Each link shows only for roles that may open the
// target; the recordings list is for Auditors and System Administrators.
import { useI18n } from "../i18n/I18nProvider.tsx";
import { useSession } from "../session.tsx";
import { sessions } from "../resources/defs.tsx";
import { Link } from "../components/Link.tsx";
import { listHref } from "../recording/links.ts";

function SessionLinks({ id }: { id: string }) {
  const { t } = useI18n();
  const { can } = useSession();
  const audit = can("listAuditEvents");
  const recordings = can("listRecordings");
  if (!audit && !recordings) return null;
  return (
    <section className="panel" aria-labelledby="session-links-title" data-testid="session-links">
      <h2 id="session-links-title">{t("session.linksTitle")}</h2>
      <ul className="link-list">
        {audit ? (
          <li>
            <Link href={listHref("/audit-events", { session_id: id })} data-testid="session-audit">
              {t("audit.sessionEvents")}
            </Link>
          </li>
        ) : null}
        {recordings ? (
          <li>
            <Link href={listHref("/recordings", { session_id: id })} data-testid="session-recordings">
              {t("recording.ofSession")}
            </Link>
          </li>
        ) : null}
      </ul>
    </section>
  );
}

sessions.extra = (item) => <SessionLinks key={String(item.id)} id={String(item.id)} />;
