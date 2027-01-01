// Shared fixtures. Every test runs in its own world of the fake (e2e-world
// cookie), signed in with one admin role (e2e-role cookie, or none), and
// checks afterwards that the page made no request to another origin, raised
// no CSP violation or page error, and that every Admin API call was valid
// against the contract (the fake records violations).
import AxeBuilder from "@axe-core/playwright";
import { errors, expect, test as base, type Locator, type Page } from "@playwright/test";

export type Role = "System Administrator" | "Policy Administrator" | "Auditor" | "Access Approver";
/** The three roles of section 5.9; the fourth, Access Approver (priority L, ADR-0069), has its own spec. */
export const roles: Role[] = ["System Administrator", "Policy Administrator", "Auditor"];

type Fixtures = { role: Role | null; guard: { violations: string[] } };

/**
 * How long the first attempt of a navigation may take before the guard
 * checks whether Playwright merely missed it (see the guard fixture). A
 * normal navigation on the loaded runner commits within a few seconds;
 * three attempts plus the location checks stay within the 120 s CI test
 * timeout.
 */
const navigationAttemptMs = 30_000;
const navigationAttempts = 3;

/** Window property that marks the document a navigation starts from. */
const departedMarker = "__zerorayE2eDeparted";

/** Resolves to the promise's value, or to the fallback after ms (or on error). */
function bounded<T>(promise: Promise<T>, ms: number, fallback: T): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<T>((resolve) => {
    timer = setTimeout(() => resolve(fallback), ms);
  });
  return Promise.race([promise.catch(() => fallback), timeout]).finally(() => clearTimeout(timer));
}

/**
 * Marks the current document before a navigation, so that reached() can
 * tell the new document from the old one even when both have the same URL.
 * Best effort: a page that cannot be marked is mid-navigation already.
 */
async function markDeparture(page: Page): Promise<void> {
  await bounded(
    page.evaluate((key) => {
      (window as unknown as Record<string, boolean>)[key] = true;
    }, departedMarker),
    1_000,
    undefined,
  );
}

/**
 * Whether a new document at the target URL is showing within five seconds.
 * Each check is bounded, because evaluate itself may never settle while
 * the context is being replaced.
 */
async function reached(page: Page, target: string): Promise<boolean> {
  const until = Date.now() + 5_000;
  while (Date.now() < until) {
    const arrived = await bounded(
      page.evaluate((key) => !(key in window) && location.href, departedMarker),
      1_000,
      false as string | false,
    );
    if (arrived === target) return true;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  return false;
}

/** Admin API requests each page has started and not yet finished. */
const inFlight = new WeakMap<Page, Set<unknown>>();

export const test = base.extend<Fixtures>({
  role: ["System Administrator", { option: true }],
  guard: [
    async ({ page, context, baseURL, role }, use, testInfo) => {
      const origin = new URL(baseURL ?? "").origin;
      const world = `${testInfo.project.name}-${testInfo.testId}-${testInfo.retry}-${Date.now()}`;
      const cookies = [{ name: "e2e-world", value: encodeURIComponent(world), url: origin }];
      if (role) cookies.push({ name: "e2e-role", value: encodeURIComponent(role), url: origin });
      await context.addCookies(cookies);
      const violations: string[] = [];
      page.on("request", (request) => {
        const url = request.url();
        if (!url.startsWith(origin) && !url.startsWith("data:") && !url.startsWith("about:") && !url.startsWith("blob:")) {
          violations.push(`third-party request: ${url}`);
        }
      });
      page.on("console", (msg) => {
        const text = msg.text();
        if (/content security policy|trusted type|refused to/i.test(text)) violations.push(`CSP: ${text}`);
      });
      page.on("pageerror", (err) => violations.push(`page error: ${err.message}`));
      const pending = new Set<unknown>();
      inFlight.set(page, pending);
      const apiPrefix = `${origin}/api/`;
      page.on("request", (request) => {
        if (request.url().startsWith(apiPrefix)) pending.add(request);
      });
      page.on("requestfinished", (request) => pending.delete(request));
      page.on("requestfailed", (request) => pending.delete(request));
      // Navigations wait only until the response is committed, and a
      // navigation that Playwright loses track of is detected and retried.
      // On the general CI runners (two jobs per VM) Firefox sometimes never
      // reports the navigation to Playwright although the page has fully
      // rendered: jobs 1227 and 1295 hung "waiting until load", jobs 2650
      // and 4032 "until domcontentloaded", and portal job 3166 even "until
      // commit". In every case it was the test's first navigation (from
      // about:blank) and the snapshot showed the complete page. So the first
      // attempt is bounded; on timeout (or when the lost navigation then
      // interrupts the next attempt) the page itself decides whether the
      // navigation happened (continue) or not (navigate again): its location
      // must be the target and the marker set on the old document before the
      // attempt must be gone, so a navigation to the current URL counts too.
      // Every test then waits for the elements it needs (ready(), settled()
      // or a web-first assertion), so nothing depends on lifecycle events.
      const goto = page.goto.bind(page);
      page.goto = async (url, options) => {
        const target = new URL(url, baseURL).href;
        for (let attempt = 1; ; attempt++) {
          await markDeparture(page);
          try {
            return await goto(url, { waitUntil: "commit", timeout: navigationAttemptMs, ...options });
          } catch (err) {
            const lost = err instanceof errors.TimeoutError || /interrupted by another navigation/.test(String(err));
            if (!lost || attempt >= navigationAttempts) throw err;
            testInfo.annotations.push({ type: "navigation-retry", description: `${target}: attempt ${attempt} lost` });
            const arrived = await reached(page, target);
            testInfo.annotations.push({ type: "navigation-retry", description: `${target}: ${arrived ? "page arrived" : "navigating again"}` });
            if (arrived) return null;
          }
        }
      };
      const reload = page.reload.bind(page);
      page.reload = (options) => reload({ waitUntil: "commit", ...options });
      await page.addInitScript(() => {
        document.addEventListener("securitypolicyviolation", (event) => {
          console.error(`Refused to load: CSP violation ${event.violatedDirective} ${event.blockedURI}`);
        });
      });
      await use({ violations });
      expect(violations, "third-party requests, CSP violations or page errors").toEqual([]);
      const res = await page.request.get("/__e2e/violations");
      const body = (await res.json()) as { violations: unknown[] | null };
      expect(body.violations ?? [], "Admin API calls that violate IF-1").toEqual([]);
    },
    { auto: true },
  ],
});

export { expect };

export type Item = Record<string, unknown> & { id: string };

/** The fake's store of this test's world. */
export async function store(page: Page, collection: string): Promise<Item[]> {
  const res = await page.request.get(`/__e2e/store/${collection}`);
  expect(res.ok()).toBe(true);
  return ((await res.json()) as { items: Item[] }).items;
}

export async function storedSettings(page: Page): Promise<Record<string, unknown>> {
  return (await (await page.request.get("/__e2e/store/settings")).json()) as Record<string, unknown>;
}

export async function counters(page: Page): Promise<{ replays: number; exports: number }> {
  return (await (await page.request.get("/__e2e/store/counters")).json()) as { replays: number; exports: number };
}

/** The next call of an operation in this test's world answers with a problem (fake hook). */
export async function failNext(page: Page, operation: string, problem: { status: number; type: string; code: string; detail: string }): Promise<void> {
  const res = await page.request.post(`/__e2e/fail/${operation}`, { data: problem });
  expect(res.status()).toBe(204);
}

/** The CA fingerprints new enrollment tokens record in this test's world; [] for a control plane older than ADR-0094 (fake hook). */
export async function setCaFingerprints(page: Page, fingerprints: string[]): Promise<void> {
  const res = await page.request.post("/__e2e/ca-fingerprints", { data: { fingerprints } });
  expect(res.status()).toBe(204);
}

/** Another administrator changes the resource, so its ETag changes. */
export async function changeBehindTheScenes(page: Page, target: string, patch: Record<string, unknown>): Promise<void> {
  const res = await page.request.post(`/__e2e/change/${target}`, { data: patch });
  expect(res.status()).toBe(204);
}

/** Waits for the shell (signed in) and the page heading. */
export async function ready(page: Page): Promise<void> {
  await expect(page.getByTestId("principal")).toBeVisible();
  await expect(page.locator("#page-title")).toBeVisible();
}

export function field(scope: Page | Locator, path: string): Locator {
  return scope.locator(`[data-testid="field-${path}"]`);
}

/**
 * Fills a resource form field by its path. "@first" picks the first real
 * option of a select (a reference to another resource).
 */
export async function fill(scope: Page | Locator, path: string, value: string | boolean): Promise<void> {
  const el = field(scope, path);
  await expect(el).toBeVisible();
  const tag = await el.evaluate((n) => `${n.tagName.toLowerCase()}:${(n as HTMLInputElement).type ?? ""}`);
  if (typeof value === "boolean" || tag === "input:checkbox") {
    await el.setChecked(value === true || value === "true");
  } else if (tag.startsWith("select")) {
    if (value === "@first") {
      await expect(el.locator("option:not([value=''])").first()).toBeAttached();
      const v = await el.locator("option:not([value=''])").first().getAttribute("value");
      await el.selectOption(v ?? "");
    } else {
      await el.selectOption(value);
    }
  } else {
    await el.fill(value);
  }
}

/**
 * Waits until the page has loaded everything it asked for: no loading
 * indicator is left and no Admin API request has been in flight for a
 * quiet period. Secondary queries (reference lists, the policy versions
 * table, the dry-run provider select) render no spinner, so the request
 * count is what covers them; the quiet period covers queries that start
 * only after an earlier one has rendered. Used instead of "networkidle",
 * which waits on the same unreliable signals as the load event in Firefox
 * on CI, and which also counts requests that are not the Admin API's.
 */
export async function settled(page: Page, quietMs = 300): Promise<void> {
  await expect(page.locator(".ok-spinner")).toHaveCount(0);
  const pending = inFlight.get(page);
  if (!pending) return;
  let idleSince = 0;
  await expect
    .poll(
      () => {
        if (pending.size > 0) {
          idleSince = 0;
          return false;
        }
        if (idleSince === 0) idleSince = Date.now();
        return Date.now() - idleSince >= quietMs;
      },
      { message: "Admin API requests still in flight", intervals: [50] },
    )
    .toBe(true);
  await expect(page.locator(".ok-spinner")).toHaveCount(0);
}

/** Runs axe on the page; WCAG 2.1 A and AA rules, including contrast. */
export async function expectAccessible(page: Page): Promise<void> {
  const results = await new AxeBuilder({ page: page as unknown as ConstructorParameters<typeof AxeBuilder>[0]["page"] }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  expect(
    results.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`),
    "axe violations",
  ).toEqual([]);
}
