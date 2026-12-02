// Where the portal returns after login (flow A step 1, #146).
/**
 * Where to come back after login. A return_to query parameter wins: the data
 * plane sends a browser that opened an application without a session to
 * "/?return_to=<application URL>" (#146), and auth/start validates the value
 * again. Only https is accepted, like the edge does; http only while the
 * portal itself runs on http (development and the e2e server). Otherwise it
 * is the page the user asked for, if not the launcher.
 */
export function returnTo(location: Pick<Location, "pathname" | "search" | "origin"> = window.location): string | undefined {
  const { pathname, search, origin } = location;
  return askedReturnTo(location) ?? (pathname === "/" && search === "" ? undefined : `${origin}${pathname}${search}`);
}

/** The return_to query parameter, if it is an absolute https URL (http on an http portal). */
function askedReturnTo({ search, origin }: Pick<Location, "search" | "origin">): string | undefined {
  const asked = new URLSearchParams(search).get("return_to");
  if (!asked) return undefined;
  try {
    const url = new URL(asked);
    if (url.protocol === "https:" || (url.protocol === "http:" && origin.startsWith("http:"))) return url.href;
  } catch {
    // Not an absolute URL: ignore it and fall back to this page.
  }
  return undefined;
}

/** What the login page forwards to auth/start besides the chosen provider. */
export interface LoginParams {
  returnTo?: string;
  binding?: string;
  loginHint?: string;
}

/**
 * The parameters the login page passes on to auth/start (IF-6 startLogin,
 * #146, #147). The data plane and auth/start send a browser without a
 * session to "/?return_to=…&binding=…", and an unrouted login_hint lands
 * here too. The handoff binding belongs to that return_to, so it is passed
 * only together with it; auth/start validates both again.
 */
export function loginParams(location: Pick<Location, "pathname" | "search" | "origin"> = window.location): LoginParams {
  const query = new URLSearchParams(location.search);
  const back = returnTo(location);
  const binding = query.get("binding");
  const loginHint = query.get("login_hint")?.trim();
  return {
    ...(back ? { returnTo: back } : {}),
    ...(binding && askedReturnTo(location) ? { binding } : {}),
    ...(loginHint ? { loginHint } : {}),
  };
}
