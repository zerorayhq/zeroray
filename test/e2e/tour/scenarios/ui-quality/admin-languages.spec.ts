import { expect, feature } from '../../framework';
import { languageStorage, navigation } from '../../framework/product';
import { languageCode, setLanguage, untranslatedKeys } from './i18n';

feature('ui-quality.admin-languages', async ({ admin, variant, step }) => {
  const code = languageCode(variant!.value);
  const a = await admin('system-admin');
  await step(1, async () => {
    await setLanguage(a.page, languageStorage.admin, code);
    await a.ui.goto('/');
    await expect(a.page.locator('html')).toHaveAttribute('lang', code);
  });
  const problems: string[] = [];
  await step(2, async () => {
    for (const p of navigation()) {
      await a.ui.goto(p.href);
      const lang = await a.page.locator('html').getAttribute('lang');
      if (lang !== code) problems.push(`${p.href}: html lang ${lang}`);
      const keys = await untranslatedKeys(a.page);
      if (keys.length > 0) problems.push(`${p.href}: untranslated ${keys.join(', ')}`);
      const help = a.page.getByTestId('help-panel');
      if ((await help.count()) > 0 && (await help.getAttribute('lang')) !== code) problems.push(`${p.href}: help in ${await help.getAttribute('lang')}`);
    }
  });
  await step('expect', async () => {
    expect(problems).toEqual([]);
  });
});
