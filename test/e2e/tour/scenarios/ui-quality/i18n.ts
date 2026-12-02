// Language checks shared by the admin and portal language features.
import type { Page } from '@playwright/test';

/** The UI language code of a matrix value (matrix values are lower case). */
export function languageCode(value: string): string {
  return value === 'ro-md' ? 'ro-MD' : value;
}

/** Message keys of the UI catalogues look like "nav.dashboard" or "form.error.required". */
const keyPattern = /(?<![\w./@-])(?:app|nav|navGroup|field|form|common|dashboard|policy|action|hint|list|role|permission|recording|reason|token|session|login|launcher|remote|dryrun|audit|group|conflict|error|denied|help)\.[a-z][A-Za-z0-9]*(?:\.[A-Za-z0-9]+)*(?![\w/@-])/g;

export async function untranslatedKeys(page: Page): Promise<string[]> {
  const text = await page.locator('body').innerText();
  return [...new Set(text.match(keyPattern) ?? [])];
}

export async function setLanguage(page: Page, storageKey: string, code: string): Promise<void> {
  await page.context().addInitScript(
    ([k, v]) => {
      try {
        window.localStorage.setItem(k as string, v as string);
      } catch {
        // storage blocked: the page falls back to the browser language
      }
    },
    [storageKey, code],
  );
}
