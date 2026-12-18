// Page objects for the admin UI and the portal on a live installation. They
// use the data-testid hooks the products' own suites use (web/admin/e2e,
// web/portal/e2e), so a markup change breaks those suites first.
import { expect, type Locator, type Page } from '@playwright/test';

/**
 * Opens url. Chromium aborts a navigation with net::ERR_NETWORK_CHANGED when
 * a network interface of the runner appears or goes, which happens when the
 * kit hook starts or removes ray containers (a Docker bridge interface); the
 * navigation is then repeated once.
 */
export async function navigate(page: Page, url: string): Promise<void> {
  try {
    await page.goto(url, { waitUntil: 'commit' });
  } catch (e) {
    if (!String(e).includes('net::ERR_NETWORK_CHANGED')) throw e;
    await page.goto(url, { waitUntil: 'commit' });
  }
}

export class AdminUi {
  constructor(
    readonly page: Page,
    readonly base: string,
  ) {}

  async goto(path: string): Promise<void> {
    await navigate(this.page, this.base + path);
    await this.ready();
  }

  /** The shell (signed in) and the page heading are shown and nothing is loading. */
  async ready(): Promise<void> {
    await expect(this.page.getByTestId('principal')).toBeVisible({ timeout: 30_000 });
    await expect(this.page.locator('#page-title, [data-testid="permission-page"]').first()).toBeVisible({ timeout: 30_000 });
    await this.settled();
  }

  async settled(): Promise<void> {
    await expect(this.page.locator('.ok-spinner')).toHaveCount(0, { timeout: 30_000 });
  }

  field(path: string, scope: Page | Locator = this.page): Locator {
    return scope.locator(`[data-testid="field-${path}"]`);
  }

  /** Fills a resource form field by its path; "@first" picks the first real option of a select. */
  async fill(path: string, value: string | boolean, scope: Page | Locator = this.page): Promise<void> {
    const el = this.field(path, scope);
    await expect(el).toBeVisible();
    // A reference field is a text input until its options load and then
    // becomes a select, so decide per attempt and check the value stuck.
    await expect(async () => {
      const tag = await el.evaluate((n) => `${n.tagName.toLowerCase()}:${(n as HTMLInputElement).type ?? ''}`);
      if (typeof value === 'boolean' || tag === 'input:checkbox') {
        await el.setChecked(value === true || value === 'true', { timeout: 5_000 });
        return;
      }
      let want = value;
      if (tag.startsWith('select')) {
        if (value === '@first') want = (await el.locator("option:not([value=''])").first().getAttribute('value', { timeout: 5_000 })) ?? '';
        await el.selectOption(want, { timeout: 5_000 });
      } else {
        await el.fill(value, { timeout: 5_000 });
      }
      expect(await el.inputValue({ timeout: 5_000 })).toBe(want);
    }).toPass({ timeout: 30_000 });
  }

  /** Visible navigation entries (hrefs relative to the admin UI). */
  async navHrefs(): Promise<string[]> {
    const nav = this.page.getByTestId('nav');
    await expect(nav).toBeVisible();
    const hrefs = await nav.locator('a[href]').evaluateAll((as) => as.map((a) => new URL((a as HTMLAnchorElement).href).pathname));
    return [...new Set(hrefs)];
  }

  /** Opens the create form of a resource page, fills it and saves; returns the new ID from the URL. */
  async create(resource: string, values: Record<string, string | boolean>, opts: { token?: boolean } = {}): Promise<string> {
    await this.goto(`/${resource}`);
    await this.page.getByTestId('create').click();
    await expect(this.page.getByTestId(`create-${resource}`)).toBeVisible();
    for (const [path, value] of Object.entries(values)) await this.fill(path, value);
    await this.page.getByTestId('save').click();
    if (opts.token) {
      await expect(this.page.getByTestId('token-dialog')).toBeVisible();
      await expect(this.page.getByTestId('issued-token')).not.toHaveValue('');
    }
    return this.createdId(resource, opts.token);
  }

  private async createdId(resource: string, token?: boolean): Promise<string> {
    if (token) {
      // The token is shown once; the dialog is closed by the caller after reading it.
      return '';
    }
    await expect(this.page.getByTestId(`detail-${resource}`)).toBeVisible({ timeout: 30_000 });
    return this.idFromUrl(resource);
  }

  idFromUrl(resource: string): string {
    const m = new RegExp(`/${resource}/([0-9a-f-]{36})`).exec(this.page.url());
    if (!m) throw new Error(`no ${resource} ID in ${new URL(this.page.url()).pathname}`);
    return m[1]!;
  }

  /** Reads the one-time token from the dialog and closes it. */
  async takeIssuedToken(): Promise<string> {
    const value = await this.page.getByTestId('issued-token').inputValue();
    await this.page.getByTestId('token-done').click();
    return value;
  }

  async save(): Promise<void> {
    await this.page.getByTestId('save').click();
    await expect(this.page.getByTestId('action-result')).toBeVisible({ timeout: 30_000 });
  }

  /** Deletes the open resource after the dialog; returns the dialog's text (a warning for a managed resource, ADR-0085). */
  async deleteCurrent(resource: string): Promise<string> {
    await this.page.getByTestId('delete').click();
    const dialog = this.page.getByTestId('delete-dialog');
    await expect(dialog).toBeVisible();
    const text = await dialog.innerText();
    await this.page.getByTestId('delete-confirm').click();
    await expect(this.page.getByTestId(`list-${resource}`)).toBeVisible({ timeout: 30_000 });
    return text;
  }

  /**
   * The open warning a write waits for: the resource form's confirmation
   * (confirm-clear-dialog) or the managed-resource confirmation of the policy
   * editor and the policy assignment (managed-confirm-dialog).
   */
  warning(): Locator {
    return this.page.locator('dialog[open][data-testid="confirm-clear-dialog"], dialog[open][data-testid="managed-confirm-dialog"]');
  }

  /** Clicks save and waits for the warning instead of a write; returns the warning's text. */
  async saveToWarning(): Promise<string> {
    await this.page.getByTestId('save').click();
    await expect(this.warning()).toBeVisible({ timeout: 30_000 });
    return this.warning().innerText();
  }

  /** Cancels the open warning; nothing is written. */
  async cancelWarning(): Promise<void> {
    await this.warning().locator('[data-testid="confirm-clear-cancel"], [data-testid="managed-cancel"]').click();
    await expect(this.warning()).toHaveCount(0);
  }

  /** Confirms the open warning and waits for the result (testid done: action-result on resource forms, policy-notice in the policy editor). */
  async confirmWarning(done = 'action-result'): Promise<void> {
    await this.warning().locator('[data-testid="confirm-clear"], [data-testid="managed-confirm"]').click();
    await expect(this.page.getByTestId(done)).toBeVisible({ timeout: 30_000 });
  }

  /** The list row link that shows text. */
  row(text: string): Locator {
    return this.page.getByTestId('row-link').filter({ hasText: text });
  }

  /**
   * The table row whose link shows text, loading further list pages with
   * "load more" until it appears. Lists without a search filter return the
   * oldest objects first, so an object this run created can sit on a later page.
   */
  async findRow(text: string, maxPages = 50): Promise<Locator> {
    const row = this.page.locator('tr', { has: this.row(text) });
    const more = this.page.getByTestId('load-more');
    for (let i = 0; i < maxPages; i++) {
      if ((await row.count()) > 0 || (await more.count()) === 0) break;
      await more.click();
      await this.settled();
    }
    await expect(row).toBeVisible({ timeout: 30_000 });
    return row;
  }
}

export class PortalUi {
  constructor(
    readonly page: Page,
    readonly base: string,
  ) {}

  async launcher(): Promise<void> {
    await navigate(this.page, this.base + '/');
    await expect(this.page.locator('[data-testid="app-list"], [data-testid="launcher-empty"]').first()).toBeVisible({ timeout: 30_000 });
  }

  tile(name: string): Locator {
    return this.page.getByTestId('app').filter({ has: this.page.locator('.app-name', { hasText: name }) });
  }

  async logout(): Promise<void> {
    await this.page.getByTestId('session-button').click();
    await this.page.getByTestId('logout').click();
  }
}
