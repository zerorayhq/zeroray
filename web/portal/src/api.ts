// IF-6 Portal API access through the generated client (@zeroray/api,
// ADR-0007). The portal talks to nothing else (section 5.7).
import { createPortalClient, type portal } from "@zeroray/api";
import { currentLanguage } from "./i18n/I18nProvider.tsx";

type Schemas = portal.components["schemas"];
export type LoginOptions = Schemas["LoginOptions"];
export type Me = Schemas["Me"];
export type PortalApplication = Schemas["PortalApplication"];
export type LaunchResult = Schemas["LaunchResult"];
export type RemoteLaunch = NonNullable<LaunchResult["remote"]>;
// second_factor_required (FR-IDN-04, #100) is a refinement of policy_denied;
// until the portal offers the fresh second-factor login (#90) it is shown as
// policy_denied, as the contract asks of consumers that do not handle it.
export type DenyReason = Exclude<NonNullable<Schemas["AccessProblem"]["reason"]>, "second_factor_required">;

export const apiBase = "/api/portal/v1";

export const denyReasons: readonly DenyReason[] = [
  "policy_denied",
  "pending",
  "no_policy",
  "policy_invalid",
  "application_disabled",
  "context_changed",
  "error",
];

export function isDenyReason(value: string | null | undefined): value is DenyReason {
  return denyReasons.includes(value as DenyReason);
}

/** Maps a contract deny reason to one the portal shows; unknown values are dropped. */
export function toDenyReason(value: string | null | undefined): DenyReason | undefined {
  if (value === "second_factor_required") return "policy_denied";
  return isDenyReason(value) ? value : undefined;
}

/** A failed Portal API call. status 0 means the server was not reached. */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string | undefined;
  readonly reason: DenyReason | undefined;
  readonly requestId: string | undefined;
  readonly retryAfterSeconds: number | undefined;

  constructor(init: {
    status: number;
    code?: string | undefined;
    reason?: DenyReason | undefined;
    requestId?: string | undefined;
    retryAfterSeconds?: number | undefined;
  }) {
    super(`portal API error ${init.status}${init.code ? ` (${init.code})` : ""}`);
    this.name = "ApiError";
    this.status = init.status;
    this.code = init.code;
    this.reason = init.reason;
    this.requestId = init.requestId;
    this.retryAfterSeconds = init.retryAfterSeconds;
  }
}

const client = createPortalClient({
  baseUrl: apiBase,
  credentials: "same-origin",
  headers: { Accept: "application/json" },
});

// The recording notice in a launch result follows Accept-Language (IF-6);
// send the language the user chose in the portal, not the browser default.
client.use({
  onRequest({ request }) {
    request.headers.set("Accept-Language", currentLanguage());
    return request;
  },
});

interface Problem {
  code?: string;
  reason?: string;
  request_id?: string;
  retry_after_seconds?: number;
}

function toError(response: Response, body: unknown): ApiError {
  const problem: Problem = typeof body === "object" && body !== null ? (body as Problem) : {};
  const header = Number.parseInt(response.headers.get("Retry-After") ?? "", 10);
  return new ApiError({
    status: response.status,
    code: problem.code,
    reason: toDenyReason(problem.reason),
    requestId: problem.request_id,
    retryAfterSeconds: problem.retry_after_seconds ?? (Number.isFinite(header) && header > 0 ? header : undefined),
  });
}

// openapi-fetch 0.17 with openapi-typescript-helpers 0.1.0 maps the
// generated readonly arrays to plain objects in `data` (its Readable<T> does
// not match `readonly E[]`). Paths, parameters and bodies stay checked; the
// response is typed with the contract schema instead.
type Result = { data?: unknown; error?: unknown; response: Response };

async function call<T>(run: () => Promise<Result>): Promise<T> {
  let result: Result;
  try {
    result = await run();
  } catch {
    throw new ApiError({ status: 0, code: "network" });
  }
  if (!result.response.ok || result.data === undefined) {
    throw toError(result.response, result.error);
  }
  return result.data as T;
}

export function getLoginOptions(loginHint?: string): Promise<LoginOptions> {
  return call<LoginOptions>(() =>
    client.GET("/login-options", { params: { query: loginHint ? { login_hint: loginHint } : {} } }),
  );
}

/** The current session, or null without one (401). */
export async function getMe(): Promise<Me | null> {
  try {
    return await call<Me>(() => client.GET("/me"));
  } catch (err) {
    if (err instanceof ApiError && err.status === 401) {
      return null;
    }
    throw err;
  }
}

export async function listApplications(): Promise<PortalApplication[]> {
  const list = await call<Schemas["ApplicationList"]>(() => client.GET("/applications"));
  return [...list.items];
}

export function launchApplication(id: string, csrfToken: string, recordingNoticeAcknowledged: boolean): Promise<LaunchResult> {
  return call<LaunchResult>(() =>
    client.POST("/applications/{id}:launch", {
      params: { path: { id } },
      headers: { "X-Zeroray-CSRF": csrfToken },
      body: { recording_notice_acknowledged: recordingNoticeAcknowledged },
    }),
  );
}

export async function logout(csrfToken: string): Promise<string | null> {
  const result = await call<Schemas["LogoutResult"]>(() => client.POST("/logout", { headers: { "X-Zeroray-CSRF": csrfToken } }));
  return result.redirect_url;
}

/**
 * The URL that starts the identity provider login (GET /auth/start). It is
 * a full-page navigation, not a fetch, because it ends at the provider.
 */
export function startLoginURL(options: { idp?: string; loginHint?: string; returnTo?: string; binding?: string }): string {
  const query = new URLSearchParams();
  if (options.idp) query.set("idp", options.idp);
  if (options.loginHint) query.set("login_hint", options.loginHint);
  if (options.returnTo) query.set("return_to", options.returnTo);
  if (options.binding) query.set("binding", options.binding);
  const qs = query.toString();
  return `${apiBase}/auth/start${qs ? `?${qs}` : ""}`;
}
