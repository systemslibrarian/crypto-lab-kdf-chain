import { test, expect } from '@playwright/test';

test('reading is visible and the page reflows at 320px', async ({ page }) => {
  await page.setViewportSize({ width: 320, height: 900 });
  await page.goto('./');
  const section = page.locator('#further-reading');
  await expect(section).toBeVisible();
  await expect(section.getByRole('heading', { name: 'Further reading', exact: true })).toBeVisible();
  expect(await section.evaluate((el) => el.closest('main, details, [hidden]') === null)).toBe(true);
  const dois = ['10.1007/978-3-642-14623-7_34', '10.17487/RFC5869', '10.17487/RFC8018', '10.17487/RFC7914', '10.17487/RFC9106'];
  const links = section.getByRole('link');
  await expect(links).toHaveText(dois.map((doi) => `doi:${doi}`));
  for (const [index, doi] of dois.entries()) {
    await expect(links.nth(index)).toHaveAttribute('href', `https://doi.org/${doi}`);
  }
  await section.scrollIntoViewIfNeeded();
  expect(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth)).toBe(true);
  // This long pre-existing button and its margin previously widened the page.
  const fits = await page.locator('#panel-scrypt .btn').evaluateAll((buttons) => buttons.every((button) => {
    const panel = button.closest('.panel')!;
    return button.getBoundingClientRect().right + parseFloat(getComputedStyle(button).marginRight) <= panel.getBoundingClientRect().right;
  }));
  expect(fits).toBe(true);
});
