import { readFileSync } from 'node:fs';
import { open, record, encode, glide, labelHidden } from './lib.mjs';

// BASE is a running stack with the demo connector synced; COOKIE is a file
// holding an admin session as `graph_session=<value>`. See README.md.
const base = process.env.BASE ?? 'http://localhost:8080';
const cookie = readFileSync(process.env.COOKIE, 'utf8').trim();
const QUERY = `MATCH (w)-[x:ExposedToInternet]->(net:Asset {id: 'internet'})
MATCH (w)-[r:HasRole]->(role:IamRole)
OPTIONAL MATCH (role)-[e:CanEscalateTo]->(adm:IamRole)
OPTIONAL MATCH (role)-[s:AccessesSecret]->(res)
RETURN net, x, w, r, role, e, adm, s, res`;

const { browser, page } = await open({ base, cookie });
const PATH = ['internet', 'acme-web-1', 'acme-web', 'acme-ec2-admin'];
const LABELS = ['exposed', 'has role', 'escalates to'];

// The force layout differs on every run; record again when it hides a label.
let frames;
for (let attempt = 1; ; attempt++) {
  await page.goto(base + '/investigate/graph', { waitUntil: 'networkidle' });
  const editor = page.locator('textarea').first();
  await editor.fill('');
  await page.waitForTimeout(800);
  frames = await record(page, async () => {
    await glide(page, editor);
    await editor.click();
    await editor.pressSequentially(QUERY, { delay: 4 });
    await page.waitForTimeout(600);
    const run = page.getByRole('button', { name: 'Run query' });
    await glide(page, run);
    await run.click();
    await page.waitForTimeout(900);
    // The result renders below the fold: bring the canvas into view.
    await page.getByText('Drag to arrange').evaluate(el => el.parentElement.scrollIntoView({ behavior: 'smooth', block: 'end' }));
    await page.waitForTimeout(2400);
    const full = page.getByRole('button', { name: 'Fullscreen' });
    await glide(page, full);
    await full.click();
    await page.waitForTimeout(1500);
    const paths = page.getByRole('button', { name: /Attack paths/ });
    await glide(page, paths);
    await paths.click();
    await page.waitForTimeout(900);
    const item = page.getByText('internet → acme-web-1 → acme-ec2-admin').first();
    await glide(page, item);
    await item.click();
    await page.waitForTimeout(4200);
  });
  if (!(await labelHidden(page, LABELS, PATH))) break;
  if (attempt === 8) throw new Error('layout kept overlapping a path label');
  console.log('attempt', attempt, 'had an overlapping label; recording again');
}
console.log(encode(frames, process.env.OUT ?? 'hero-dark.gif'));
await browser.close();
