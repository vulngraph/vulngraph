// A still of a workload's Runtime events panel, at a 1000 px layout and 2x pixels, for docs/images/runtime-*.png.
// ASSET is the workload's asset id, OUT the file, and the panel is expanded with "Show all" unless EXPAND=0.
// It changes no state: mark the rule first when the still should show a mark.
import { readFileSync } from 'node:fs';
import { open } from './lib.mjs';

const base = process.env.BASE ?? 'http://localhost:8080';
const cookie = readFileSync(process.env.COOKIE, 'utf8').trim();
const { browser, page } = await open({ base, cookie, width: 1000, height: 1800 });
await page.goto(`${base}/investigate/assets/${encodeURIComponent(process.env.ASSET)}`, { waitUntil: 'networkidle' });
await page.waitForTimeout(1200);
if (process.env.EXPAND !== '0') {
  const show = page.getByRole('button', { name: /^Show all \d+$/ });
  if (await show.count()) await show.click();
  await page.waitForTimeout(400);
}
// Leave out the pointer and the fixed navigation bar and chat button, which would cover the panel.
await page.evaluate(() => {
  document.getElementById('__cursor')?.remove();
  for (const el of document.querySelectorAll('*')) {
    const position = getComputedStyle(el).position;
    if (position === 'fixed' || position === 'sticky') el.style.visibility = 'hidden';
  }
});
const panel = page.getByText('Runtime events', { exact: true }).locator('..');
await panel.evaluate(el => el.scrollIntoView({ block: 'start' }));
await page.waitForTimeout(400);
await panel.screenshot({ path: process.env.OUT });
await browser.close();
