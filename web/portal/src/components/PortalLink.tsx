import type { ReactNode } from "react";
import { navigate } from "../router.ts";

/**
 * A link to a portal route: a real href, so it opens in a new tab as usual,
 * and in-page navigation on a plain click.
 */
export function PortalLink({
  to,
  className,
  children,
  testId,
}: {
  to: string;
  className?: string;
  children: ReactNode;
  testId?: string;
}) {
  return (
    <a
      className={className}
      href={to}
      data-testid={testId}
      onClick={(event) => {
        if (event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
        event.preventDefault();
        navigate(to);
      }}
    >
      {children}
    </a>
  );
}
