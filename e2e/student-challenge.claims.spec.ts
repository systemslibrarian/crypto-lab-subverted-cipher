import { expect, test, type Page } from '@playwright/test';
import { boot } from './gate';
import { HOLDER_SOLUTION } from '../src/challenge-programs';

async function enter(page: Page): Promise<void> {
  await page.goto('./#challenge');
  await expect(page.locator('#challenge')).toBeVisible();
  await expect(page.getByRole('tab', { name: /^Challenge$/ })).toHaveAttribute('aria-selected', 'true');
}
async function loadWorked(page: Page): Promise<void> {
  const disclosure = page.locator('#student-worked');
  if ((await disclosure.getAttribute('open')) === null) await disclosure.locator('summary').click();
  await page.locator('#student-load-worked').click();
}
async function runBatch(page: Page, trials: number): Promise<number> {
  await page.locator('#student-trials').fill(String(trials)); await page.locator('#student-run').click();
  await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 });
  await expect(page.locator('#student-completed')).toHaveText(String(trials));
  return Number(await page.locator('#student-wins').textContent());
}

test.describe('Python Challenge', () => {
  test.describe.configure({ mode: 'serial' });
  test.setTimeout(300_000);

  test('standard identity, order, release pins, lazy runtime and legacy links remain exact', async ({ page }) => {
    const pythonRequests: string[] = []; page.on('request', (request) => { if (request.url().includes('/pyodide/')) pythonRequests.push(request.url()); });
    await boot(page);
    await expect(page.locator('.cl-hero + .challenge-callout a')).toHaveText('🎯 Challenge — write your own attack in Python and measure it →');
    await page.getByRole('tab', { name: /^Challenge$/ }).click();
    await expect(page.locator('#tab-challenge')).toHaveAttribute('aria-controls', 'challenge');
    await expect(page.locator('#challenge h2')).toHaveText('Challenge');
    await expect(page.locator('.challenge-kind')).toHaveText('Distinguish');
    await expect(page.locator('.challenge-level')).toHaveText('Intermediate');
    await expect(page.locator('#challenge')).toHaveAttribute('data-language', 'python');
    await expect(page.locator('#challenge')).toHaveAttribute('data-runner-release', '2026.12.10.1');
    await expect(page.locator('#challenge')).toHaveAttribute('data-pyodide-version', '314.0.8');
    await expect(page.locator('input[name="student-language"]')).toHaveCount(0);
    expect(await page.locator('[data-challenge-part]').evaluateAll((nodes) => nodes.map((node) => (node as HTMLElement).dataset.challengePart))).toEqual(['title', 'goal', 'intro', 'reference', 'editor', 'execution', 'results', 'solution', 'share', 'kit']);
    await expect(page.locator('#student-python-kit a')).toHaveAttribute('href', 'subverted-cipher-python-kit.zip');
    for (const anchor of ['student-adversary', 'attack-challenge', 'challenge']) { await page.goto(`#${anchor}`); await expect(page).toHaveURL(/#challenge$/); await expect(page.locator('#student-code')).toBeVisible(); await expect(page.getByRole('tab', { name: /^Challenge$/ })).toHaveAttribute('aria-selected', 'true'); }
    expect(pythonRequests).toEqual([]);
  });

  test('holder program succeeds exactly while outsider control stays near one half', async ({ page }) => {
    await enter(page); await loadWorked(page); await expect(page.locator('#student-code')).toHaveValue(HOLDER_SOLUTION);
    expect(await runBatch(page, 20)).toBe(20);
    await page.locator('#student-exercise').selectOption('outsider');
    await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    return 0\n');
    // Binomial(100, 1/2) lies in 30..70 except with probability below 1 in 10,000.
    const baseline = await runBatch(page, 100); expect(baseline).toBeGreaterThan(29); expect(baseline).toBeLessThan(71);
  });

  test('without the IV step the key-holder program only guesses', async ({ page }) => {
    await enter(page);
    // The control: the worked program with its key idea removed. It decrypts under the subversion key itself.
    const control = HOLDER_SOLUTION.replace('oracle.aes_decrypt_block(sub_key, iv)', 'sub_key');
    expect(control).not.toBe(HOLDER_SOLUTION);
    await page.locator('#student-code').fill(control);
    // It answers 0 every time, so it wins exactly the class-0 games: Binomial(100, 1/2), 30..70 as above.
    const wins = await runBatch(page, 100); expect(wins).toBeGreaterThan(29); expect(wins).toBeLessThan(71);
  });

  test('the Challenge tab and the address bar stay in step, and the callout link clears the sticky header', async ({ page }) => {
    await boot(page);
    await page.locator('.challenge-callout a').click();
    await expect(page.getByRole('tab', { name: /^Challenge$/ })).toHaveAttribute('aria-selected', 'true');
    await expect(page).toHaveURL(/#challenge$/);
    await expect.poll(async () => {
      const header = await page.locator('.cl-topbar').boundingBox();
      const heading = await page.locator('#challenge h2').boundingBox();
      return header && heading ? heading.y - (header.y + header.height) : -1;
    }).toBeGreaterThanOrEqual(0);
    await page.getByRole('tab', { name: /IV replacement/ }).click();
    await expect(page).not.toHaveURL(/#/);
    await page.locator('.challenge-callout a').click();
    await expect(page.getByRole('tab', { name: /^Challenge$/ })).toHaveAttribute('aria-selected', 'true');
    await page.getByRole('tab', { name: /Honest encryptor/ }).focus();
    await page.keyboard.press('End');
    await expect(page.getByRole('tab', { name: /^Challenge$/ })).toHaveAttribute('aria-selected', 'true');
    await expect(page).toHaveURL(/#challenge$/);
    await page.keyboard.press('Home');
    await expect(page).not.toHaveURL(/#/);
  });

  test('edits retire results, no-op events preserve them, reruns are fresh, and duplicates are ignored', async ({ page }) => {
    await enter(page); await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    return 0\n'); await page.locator('#student-trials').fill('10');
    await page.locator('#student-run').click(); const first = await page.locator('#student-state').getAttribute('data-run-id'); await page.locator('#student-run').dispatchEvent('click');
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 }); await expect(page.locator('#student-batches-attempted')).toHaveText('1');
    await page.locator('#student-code').dispatchEvent('input'); await page.locator('#student-trials').dispatchEvent('input'); await expect(page.locator('#student-state')).toHaveAttribute('data-run-id', first!);
    await page.locator('#student-run').click(); await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'complete', { timeout: 180_000 }); const second = await page.locator('#student-state').getAttribute('data-run-id'); expect(second).not.toBe(first);
    await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    return 1\n'); await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'retired'); await expect(page.locator('#student-state')).toContainText('Run again');
  });

  test('fail-closed errors identify wrong types, oracle refusal, exception, timeout and oversized sharing', async ({ page }) => {
    await enter(page);
    for (const [source, message] of [
      ['def adversary(oracle) -> int:\n    return "0"\n', 'must return the number 0 or 1'],
      ['def adversary(oracle) -> int:\n    oracle.encrypt(b"wrong")\n    return 0\n', 'accepts only the 32-byte public message MESSAGE'],
      ['def adversary(oracle) -> int:\n    oracle.aes_decrypt_block(bytes(15), bytes(16))\n    return 0\n', 'aes_decrypt_block(key, block) needs a 16-byte key and a 16-byte block'],
      ['def adversary(oracle) -> int:\n    oracle.ctr_decrypt(bytes(16), bytes(1025))\n    return 0\n', 'a ciphertext of 16 to 1,024 bytes'],
      ['def adversary(oracle) -> int:\n    for _ in range(33):\n        oracle.subversion_key()\n    return 0\n', 'at most 32 oracle calls'],
      ['def adversary(oracle) -> int:\n    try:\n        oracle.encrypt(b"wrong")\n    except Exception:\n        pass\n    return 1\n', 'accepts only the 32-byte public message MESSAGE'],
      ["def adversary(oracle) -> int:\n    raise ValueError('student boom')\n", 'student boom'],
    ] as const) { await page.locator('#student-code').fill(source); await page.locator('#student-run').click(); await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 }); await expect(page.locator('#student-state')).toContainText(message); }
    await page.locator('#student-exercise').selectOption('outsider');
    await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    oracle.subversion_key()\n    return 1\n'); await page.locator('#student-run').click(); await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 }); await expect(page.locator('#student-state')).toContainText("no method 'subversion_key'");
    await page.locator('#student-exercise').selectOption('key-holder');
    await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    while True:\n        pass\n'); await page.locator('#student-run').click(); await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 180_000 }); await expect(page.locator('#student-state')).toContainText('time limit');
    await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    return 0\n'); await runBatch(page, 10);
    await page.locator('#student-code').fill(`# ${'x'.repeat(9000)}\ndef adversary(oracle) -> int:\n    return 0\n`); await page.locator('#student-share').click(); await expect(page.locator('#student-share-status')).toContainText('too long to share as a link');
  });

  test('runtime-load failure names the cause, links the kit, and recovers', async ({ page }) => {
    await page.route('**/pyodide/**', (route) => route.fulfill({ status: 404, body: 'gone' })); await enter(page); await page.locator('#student-code').fill('def adversary(oracle) -> int:\n    return 0\n'); await page.locator('#student-run').click();
    await expect(page.locator('#student-state')).toHaveAttribute('data-state', 'error', { timeout: 60_000 }); await expect(page.locator('#student-state')).toContainText('Python could not be loaded'); await expect(page.locator('#student-python-fallback a')).toHaveAttribute('href', 'subverted-cipher-python-kit.zip');
    await page.unroute('**/pyodide/**'); await runBatch(page, 10);
  });

  test('Share my solution puts only code in the fragment and never auto-runs it', async ({ page, context }) => {
    await enter(page); const source = 'def adversary(oracle) -> int:\n    return 1  # shared\n'; await page.locator('#student-code').fill(source); await page.locator('#student-share').click(); const link = await page.locator('#student-share-link').inputValue(); const url = new URL(link); expect(url.search).toBe(''); expect(url.hash.startsWith('#share=')).toBe(true);
    const second = await context.newPage(); const requests: string[] = []; second.on('request', (request) => requests.push(request.url())); await second.goto(link); await expect(second.locator('#student-code')).toHaveValue(source); await expect(second.locator('#student-share-status')).toContainText('It has not been run'); await expect(second.locator('#student-attempted')).toHaveText('0'); expect(requests.some((request) => request.includes('/pyodide/'))).toBe(false);
  });
});
