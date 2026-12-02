import { expect, feature } from '../../framework';
import { languageStorage } from '../../framework/product';
import { languageCode, setLanguage, untranslatedKeys } from './i18n';

feature('ui-quality.portal-languages', async ({ user, variant, step }) => {
  const code = languageCode(variant!.value);
  const u = await user('user-allowed');
  await step(1, async () => {
    await setLanguage(u.page, languageStorage.portal, code);
    await u.ui.launcher();
  });
  await step(2, async () => {
    await u.page.getByTestId('session-button').click();
    await expect(u.page.getByTestId('session-panel')).toBeVisible();
  });
  await step('expect', async () => {
    await expect(u.page.locator('html')).toHaveAttribute('lang', code);
    expect(await untranslatedKeys(u.page)).toEqual([]);
  });
});
