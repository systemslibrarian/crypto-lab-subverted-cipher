import { expect, test } from '@playwright/test';
import { boot } from './gate';

const expected = [
  ['doi:10.1007/978-3-662-44371-2_1', 'https://doi.org/10.1007/978-3-662-44371-2_1'],
  ['doi:10.1145/2810103.2813681', 'https://doi.org/10.1145/2810103.2813681'],
  ['doi:10.1007/978-3-662-48116-5_28', 'https://doi.org/10.1007/978-3-662-48116-5_28'],
  ['doi:10.46586/tosc.v2021.i2.389-422', 'https://doi.org/10.46586/tosc.v2021.i2.389-422'],
  ['doi:10.6028/NIST.FIPS.197-upd1', 'https://doi.org/10.6028/NIST.FIPS.197-upd1'],
  ['doi:10.6028/NIST.SP.800-38A', 'https://doi.org/10.6028/NIST.SP.800-38A'],
  ['doi:10.6028/NIST.SP.800-38D', 'https://doi.org/10.6028/NIST.SP.800-38D'],
  ['doi:10.17487/RFC6979', 'https://doi.org/10.17487/RFC6979'],
] as const;

test('Further reading is visible on initial load outside main in pinned order', async ({ page }) => {
  await boot(page);
  const section = page.locator('#further-reading');
  await expect(section).toBeVisible();
  await expect(section.getByRole('heading', { name: 'Further reading' })).toBeVisible();
  await expect(page.locator('main #further-reading')).toHaveCount(0);
  const links = section.locator('a');
  await expect(links).toHaveCount(expected.length);
  await expect(section.locator('ul > li')).toHaveCount(expected.length);
  for (let index = 0; index < expected.length; index += 1) {
    await expect(links.nth(index)).toHaveText(expected[index]![0]);
    await expect(links.nth(index)).toHaveAttribute('href', expected[index]![1]);
  }
});
