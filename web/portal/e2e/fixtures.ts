// Shared fixtures: every test checks that the page made no request to
// another origin, raised no CSP violation and that every Portal API call it
// made was valid against the contract (the fake records violations).
import AxeBuilder from "@axe-core/playwright";
import { errors, expect, test as base, type Page, type Request, type Response } from "@playwright/test";

type Fixtures = { scenario: string; guard: { violations: string[] } };

/**
 * How long one attempt of a navigation may take before the fixture checks
 * whether Playwright merely missed it. Three attempts plus the location
 * checks stay within the 120 s CI test timeout (playwright.config.ts).
 * E2E_NAV_ATTEMPT_MS shortens it to force the recovery path (for example
 * 1 ms, to check that the whole suite survives lost navigations).
 */
const navigationAttemptMs = Number(process.env.E2E_NAV_ATTEMPT_MS ?? 30_000);
const navigationAttempts = 3;

/** Name of the window property that marks the document a navigation leaves. */
const departureMarker = "__zerorayDeparted";

/** Runs a page evaluation with a short time limit; undefined on timeout or error. */
async function bounded<T>(work: Promise<T>, ms = 1_000): Promise<T | undefined> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<undefined>((resolve) => {
    timer = setTimeout(() => resolve(undefined), ms);
  });
  try {
    return await Promise.race([work.catch(() => undefined), timeout]);
  } finally {
    clearTimeout(timer);
  }
}

/** Marks the current document as the one a navigation leaves; false if that failed. */
async function markDeparture(page: Page): Promise<boolean> {
  const done = await bounded(
    page.evaluate((marker) => {
      Object.defineProperty(window, marker, { value: true, configurable: true });
      return true;
    }, departureMarker),
  );
  return done === true;
}

/**
 * Whether a new document arrived within a few seconds: any document on the
 * base origin without the departure marker. Like page.goto, this accepts
 * wherever the target redirected to (for example the login callback's 302
 * to /error). Each check is bounded, because a hung document can also stall
 * evaluations.
 */
async function arrived(page: Page, origin: string): Promise<boolean> {
  const until = Date.now() + 5_000;
  while (Date.now() < until) {
    // The context may be replaced mid-navigation; that only means "not yet".
    const state = await bounded(page.evaluate((marker) => ({ origin: location.origin, departed: marker in window }), departureMarker));
    if (state && state.origin === origin && !state.departed) return true;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  return false;
}

/**
 * leadsTo reports whether a main-frame document response answers a request
 * for target, directly or at the end of its HTTP redirect chain. The page
 * may have moved on since (a script redirect to the identity provider), so
 * callers check every navigation response of the attempt.
 */
function leadsTo(response: Response, target: string): boolean {
  const want = withoutHash(target);
  for (let req: Request | null = response.request(); req; req = req.redirectedFrom()) {
    if (withoutHash(req.url()) === want) return true;
  }
  return false;
}

/** withoutHash drops the fragment, which request URLs never carry. */
function withoutHash(url: string): string {
  const u = new URL(url);
  u.hash = "";
  return u.href;
}

export const test = base.extend<Fixtures>({
  scenario: ["one-idp", { option: true }],
  // Navigations wait only until the response commits, and a navigation
  // that Playwright loses track of is detected and retried (same approach
  // as the admin fixtures, !204). In CI, Firefox sometimes never reports a
  // navigation that has fully rendered: job 1179 hung "waiting until load"
  // (issue #84 saw the same on a 403 page), and job 3166 even "waiting
  // until commit", each time on the test's first navigation from
  // about:blank. So each attempt is bounded; on a timeout, or when the
  // lost navigation interrupts the next attempt, the page's own location
  // decides whether it arrived (continue) or not (navigate again). Every
  // test then waits for the elements it needs, so nothing depends on
  // lifecycle events. An explicit waitUntil or timeout still wins.
  //
  // The wrapper fails closed: a retry is accepted only when the old
  // document was marked, the page is on the expected origin and no
  // main-frame response of the attempt contradicts the target (when there
  // are responses, one must be for the target or its redirect chain). The
  // returned response is the attempt's last main-frame response, which can
  // be a later script redirect (for example to the identity provider). Every goto must still be followed by assertions specific to the
  // target page, because the wrapper cannot tell a right page from a wrong
  // one on the same origin.
  page: async ({ page, baseURL }, use, testInfo) => {
    const origin = new URL(baseURL ?? "").origin;
    const goto = page.goto.bind(page);
    const reload = page.reload.bind(page);
    page.goto = async (url, options) => {
      const target = new URL(url, baseURL).href;
      for (let attempt = 1; ; attempt++) {
        // Mark the document being left, so a lost navigation is never
        // mistaken for an arrival (also when the target is the current URL),
        // and remember the last main-frame document response, which is what
        // page.goto would have returned.
        const marked = await markDeparture(page);
        let response: Response | null = null;
        const seen: Response[] = [];
        const onResponse = (r: Response) => {
          if (r.request().isNavigationRequest() && r.frame() === page.mainFrame()) {
            response = r;
            seen.push(r);
          }
        };
        page.on("response", onResponse);
        try {
          return await goto(url, { waitUntil: "commit", timeout: navigationAttemptMs, ...options });
        } catch (err) {
          // An interrupted navigation is a lost one only on a retry, when the
          // previous attempt's lost navigation can interrupt it; on the first
          // attempt it is a real failure, as with plain page.goto.
          const interrupted = attempt > 1 && /interrupted by another navigation/.test(String(err));
          const lost = err instanceof errors.TimeoutError || interrupted;
          if (!lost || attempt >= navigationAttempts) throw err;
          // Annotated before the check, so a hang there still leaves a trace.
          const note = { type: "navigation-retry", description: `${target}: attempt ${attempt} lost, checking the page` };
          testInfo.annotations.push(note);
          // A response that is not for the target proves a wrong page; no
          // response at all (Firefox can lose the events together with the
          // navigation) leaves the decision to the marker and the origin.
          const ok = marked && (await arrived(page, origin)) && (seen.length === 0 || seen.some((r) => leadsTo(r, target)));
          note.description =
            `${target}: attempt ${attempt} lost, ${ok ? "page arrived" : "navigating again"}` +
            (marked ? "" : " (the old document could not be marked)");
          if (ok) return response;
        } finally {
          page.off("response", onResponse);
        }
      }
    };
    page.reload = (options) => reload({ waitUntil: "commit", ...options });
    await use(page);
  },
  guard: [
    async ({ page, context, baseURL, scenario }, use) => {
      const origin = new URL(baseURL ?? "").origin;
      await context.addCookies([{ name: "e2e-scenario", value: scenario, url: origin }]);
      const violations: string[] = [];
      page.on("request", (request) => {
        const url = request.url();
        if (!url.startsWith(origin) && !url.startsWith("data:") && !url.startsWith("about:")) {
          violations.push(`third-party request: ${url}`);
        }
      });
      page.on("console", (msg) => {
        const text = msg.text();
        if (/content security policy|trusted type|refused to/i.test(text)) violations.push(`CSP: ${text}`);
      });
      page.on("pageerror", (err) => violations.push(`page error: ${err.message}`));
      await page.addInitScript(() => {
        document.addEventListener("securitypolicyviolation", (event) => {
          console.error(`Refused to load: CSP violation ${event.violatedDirective} ${event.blockedURI}`);
        });
      });
      await use({ violations });
      expect(violations, "third-party requests, CSP violations or page errors").toEqual([]);
      const res = await page.request.get("/__e2e/violations");
      const body = (await res.json()) as { violations: unknown[] | null };
      expect(body.violations ?? [], "Portal API calls that violate IF-6").toEqual([]);
    },
    { auto: true },
  ],
});

export { expect };

/**
 * Waits until the login page has loaded its options. Navigating away while
 * the login-options fetch is in flight makes WebKit report the aborted fetch
 * as a page error, which the guard counts (issue #84).
 */
export async function loginReady(page: Page): Promise<void> {
  await expect(page.getByTestId("provider").first()).toBeVisible();
}

/**
 * Signs in through the login page and the test identity provider, and waits
 * until the launcher has loaded the applications, so a following navigation
 * aborts no fetch.
 */
export async function signIn(page: Page, provider = "Company login"): Promise<void> {
  await page.goto("/");
  // With one identity provider the login page goes straight to it (#146);
  // otherwise, or within the automatic attempt's pause, it shows the button.
  const button = page.getByRole("button", { name: `Sign in with ${provider}` });
  await expect(page.locator("#idp").or(button)).toBeVisible();
  if (await button.isVisible()) await button.click();
  await expect(page.locator("#idp")).toBeVisible();
  await page.locator("#continue").click();
  await expect(page.getByRole("heading", { name: "Applications" })).toBeVisible();
  await expect(page.getByTestId("app-list").or(page.getByTestId("launcher-empty"))).toBeVisible();
}

/** Runs axe on the page: WCAG 2.1 A and AA rules, including contrast (section 10, WS7 and WS8). */
export async function expectAccessible(page: Page): Promise<void> {
  const results = await new AxeBuilder({ page: page as unknown as ConstructorParameters<typeof AxeBuilder>[0]["page"] })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"])
    .analyze();
  expect(
    results.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`),
    "axe violations",
  ).toEqual([]);
}
