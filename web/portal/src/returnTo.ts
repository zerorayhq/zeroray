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
  const { pathname, origin } = location;
  // prompt=login belongs to this login only (FR-IDN-04): coming back to a
  // page that carries it would start the login page again.
  let search = location.search;
  if (forcedLogin(location)) {
    const query = new URLSearchParams(search);
    query.delete("prompt");
    const rest = query.toString();
    search = rest ? `?${rest}` : "";
  }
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
  prompt?: "login";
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
    ...(forcedLogin(location) ? { prompt: "login" as const } : {}),
  };
}

/**
 * Whether this page asks for a new identity provider login (prompt=login,
 * FR-IDN-04): /auth/start sends the browser to the login page with it when
 * several providers are enabled, and the login page passes it back.
 */
export function forcedLogin(location: Pick<Location, "search"> = window.location): boolean {
  return new URLSearchParams(location.search).get("prompt") === "login";
}

/**
 * Where the second-factor denial's button goes on an application host
 * (IF-6 appHostLogin, FR-IDN-04, ADR-0065). The page cannot link to
 * /auth/start directly, because a return_to on an application host needs
 * the handoff binding only the data plane can create; /.zeroray/login
 * creates it and continues to /auth/start?prompt=login. returnTo is a path
 * on this host (the data plane replaces anything else by "/"); without it
 * the login returns to the application's "/".
 */
export function appHostLoginURL(returnTo?: string): string {
  const query = new URLSearchParams({ prompt: "login" });
  if (returnTo && returnTo !== "/") query.set("return_to", returnTo);
  return `/.zeroray/login?${query.toString()}`;
}
