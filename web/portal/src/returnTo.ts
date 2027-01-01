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

const reservedPrefix = "/.zeroray/";
const maxAppHostReturnTo = 2048;
const localBase = "https://app-host.invalid";

/**
 * The return_to query parameter of the denied page on an application host (IF-6
 * appHostDenied, ADR-0094 item 4): the path and query that was denied. The
 * waiting page of reason pending retries it, the second-factor denial
 * passes it to /.zeroray/login. It is validated like the data plane
 * validates return_to of /.zeroray/auth and /.zeroray/login: a path that
 * starts with a single "/", with no backslash, no control character, no
 * scheme or host, at most 2048 bytes. A path under the reserved prefix
 * /.zeroray/, also once percent-decoded and with dot segments removed, is
 * refused as well. Anything refused, and a missing value, is "/", so the
 * page never navigates to another host or loops through a reserved path.
 *
 * deniedReturnTo in internal/dataplane/edge/apphost.go applies the same
 * rules to the same value. The differences that remain only make one of
 * them refuse more (for example the data plane refuses an invalid escape
 * such as "%zz", which this function keeps as a harmless same-host path);
 * that is intentional, since a refused value only falls back to "/".
 */
export function appHostReturnTo(raw: string | null | undefined): string {
  if (!raw || new TextEncoder().encode(raw).length > maxAppHostReturnTo) return "/";
  if (!raw.startsWith("/") || raw.startsWith("//") || raw.includes("\\") || /[\u0000-\u001f\u007f]/.test(raw)) return "/";
  let url: URL;
  try {
    url = new URL(raw, localBase);
  } catch {
    return "/";
  }
  if (url.origin !== localBase || url.username || url.password || url.pathname.startsWith("//")) return "/";
  if (reserved(url.pathname)) return "/";
  const out = url.pathname + url.search;
  return new TextEncoder().encode(out).length > maxAppHostReturnTo ? "/" : out;
}

/** Whether path is under /.zeroray/, as sent or as the data plane decodes and a browser normalizes it. */
function reserved(path: string): boolean {
  if (path.startsWith(reservedPrefix)) return true;
  let decoded: string;
  try {
    decoded = decodeURIComponent(path);
  } catch {
    return false;
  }
  if (decoded.startsWith(reservedPrefix)) return true;
  try {
    // Remove dot segments of the decoded path the way a browser does.
    return new URL(decoded.replace(/[?#]/g, "_"), localBase).pathname.startsWith(reservedPrefix);
  } catch {
    return true;
  }
}
