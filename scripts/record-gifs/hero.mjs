import { readFileSync } from 'node:fs';
import { open, record, encode, glide, labelHidden } from './lib.mjs';

// BASE is a running stack with the demo connector synced and an LLM provider
// configured; COOKIE is a file holding an admin session. See README.md.
const base = process.env.BASE ?? 'http://localhost:8080';
const cookie = readFileSync(process.env.COOKIE, 'utf8').trim();
const QUESTION = 'Show the internet, each machine exposed to it, the role that machine has, and any role that role can escalate to';
const PATH = ['internet', 'acme-web-1', 'acme-web', 'acme-ec2-admin'];
const LABELS = ['exposed', 'has role', 'escalates to'];
// Where each card on the path is dragged to, in viewport pixels.
const SPOTS = [['internet', 560, 170], ['acme-web-1', 780, 320], ['acme-web', 560, 470], ['acme-ec2-admin', 780, 620]];

const { browser, page } = await open({ base, cookie });

const card = name => page.locator('div:not([class])', { hasText: new RegExp(`^${name}$`) }).first();

// Shows at most `shown` seconds of a slow wait, then stops the clock until it ends.
async function slow(rec, shown, wait) {
  const timer = setTimeout(() => rec.cut(), shown * 1000);
  try { await wait(); } finally { clearTimeout(timer); rec.roll(); }
}

// The LLM's Cypher and the force layout both differ between runs. Take again
// from a fresh page when a step cannot find what it needs or a label is hidden.
let frames;
for (let take = 1; ; take++) {
  try {
    await page.goto(base + '/investigate/graph', { waitUntil: 'networkidle' });
    await page.waitForTimeout(800);
    frames = await record(page, async rec => {
      // 1. Plain English to Cypher.
      const nl = page.getByPlaceholder(/Ask in plain English/);
      await glide(page, nl);
      await nl.click();
      await nl.pressSequentially(QUESTION, { delay: 9 });
      await page.waitForTimeout(300);
      const gen = page.getByRole('button', { name: /Generate/ });
      await glide(page, gen);
      await gen.click();
      await page.waitForTimeout(300);
      const runIn = page.getByRole('button', { name: 'Run in graph' });
      await slow(rec, 1.0, () => runIn.waitFor({ timeout: 120000 }));
      await page.waitForTimeout(2200);
      await glide(page, runIn);
      await runIn.click();
      await page.waitForTimeout(900);

      // 2. The result, fullscreen, then the attack path through it.
      const full = page.getByRole('button', { name: 'Fullscreen' });
      await full.waitFor({ timeout: 6000 });
      await full.evaluate(el => el.scrollIntoView({ block: 'center' }));
      await glide(page, full);
      await full.click();
      await page.waitForTimeout(1300);
      // The force layout often parks a card on an edge label. Arrange the path
      // by hand, off the clock, the way a user would drag it.
      rec.cut();
      for (const [name, x, y] of SPOTS) {
        const b = await card(name).boundingBox();
        await page.mouse.move(b.x + b.width / 2, b.y + b.height / 2);
        await page.mouse.down();
        await page.mouse.move(x, y, { steps: 12 });
        await page.mouse.up();
        await page.waitForTimeout(250);
      }
      await page.mouse.move(640, 760);
      await page.waitForTimeout(600);
      rec.roll();
      await page.waitForTimeout(700);
      const paths = page.getByRole('button', { name: /Attack paths/ });
      await paths.waitFor({ timeout: 5000 });
      await glide(page, paths);
      await paths.click();
      await page.waitForTimeout(700);
      const item = page.getByText(/internet → .* → acme-ec2-admin/).first();
      await glide(page, item);
      await item.click();
      await page.waitForTimeout(2600);
      if (await labelHidden(page, LABELS, PATH)) throw new Error('layout hid a path label');
      await page.waitForTimeout(1600);

      // 3. Open the exposed server's card.
      const server = card('acme-web-1');
      await glide(page, server);
      await server.click();
      const askNode = page.getByRole('button', { name: /Ask AI about this node/ });
      await askNode.waitFor({ timeout: 5000 });
      await page.waitForTimeout(2600);

      // 4. Ask the assistant about it. The assistant opens underneath a
      // fullscreen canvas, so leave fullscreen first.
      const exit = page.getByRole('button', { name: 'Exit' });
      await glide(page, exit);
      await exit.click();
      await page.waitForTimeout(700);
      await askNode.evaluate(el => el.scrollIntoView({ behavior: 'smooth', block: 'center' }));
      await page.waitForTimeout(900);
      await glide(page, askNode);
      await askNode.click();
      await page.getByText('Vulngraph AI').waitFor({ timeout: 8000 });
      const box = page.getByPlaceholder(/Ask about your security posture/);
      await page.waitForTimeout(1000);
      const panelText = () => box.evaluate(el => { let p = el; while (p.parentElement && p.clientHeight < 500) p = p.parentElement; return p.innerText.length; });
      if ((await box.inputValue()).trim()) await box.press('Enter');
      await slow(rec, 1.3, async () => {
        let last = await panelText(), still = 0;
        const start = last, deadline = Date.now() + 240000;
        while (still < 4 || last < start + 400) {
          if (Date.now() > deadline) throw new Error('the assistant did not answer in time');
          await page.waitForTimeout(1000);
          const n = await panelText();
          if (n > last + 200) rec.roll();
          still = n === last ? still + 1 : 0;
          last = n;
        }
      });
      const scroller = await box.evaluateHandle(el => {
        let p = el; while (p.parentElement && p.clientHeight < 500) p = p.parentElement;
        return [...p.querySelectorAll('*')].find(e => e.scrollHeight > e.clientHeight + 40 && /auto|scroll/.test(getComputedStyle(e).overflowY));
      });
      await scroller.evaluate(e => e.scrollTo({ top: 0, behavior: 'smooth' }));
      await page.waitForTimeout(6000);
    });
    break;
  } catch (e) {
    console.log('take', take, 'failed:', e.message.split('\n')[0]);
    if (take === 8) throw e;
  }
}
console.log(encode(frames, process.env.OUT ?? 'hero-dark.gif', { fps: 10, width: 1280, speed: 1.5 }));
await browser.close();
