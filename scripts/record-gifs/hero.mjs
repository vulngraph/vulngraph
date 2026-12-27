import { readFileSync } from 'node:fs';
import { open, record, encode, glide, labelHidden } from './lib.mjs';

// BASE is a running stack with the demo connector synced and an LLM provider
// configured; COOKIE is a file holding an admin session. See README.md.
const base = process.env.BASE ?? 'http://localhost:8080';
const cookie = readFileSync(process.env.COOKIE, 'utf8').trim();

// Code to cloud: the repository the exposed gateway service is deployed from.
const LINEAGE = {
  question: 'Which repositories ship code to internet-exposed workloads? Show the repository, the workload and the internet',
  path: ['acme-corp/ai-gateway', 'ai-gateway', 'internet'],
  labels: ['deploys', 'exposed'],
  // Where each card is dragged to, in viewport pixels: staggered left-to-right
  // diagonal leaving the right side clear for the node peek card.
  spots: [['acme-corp/ai-gateway', 190, 220], ['ai-gateway', 470, 410], ['internet', 760, 600]],
};
// The attack path: the exposed web server, its role and the admin role it can become.
const ESCALATION = {
  question: 'Show the internet, each machine exposed to it, the role that machine has, and any role that role can escalate to',
  path: ['internet', 'acme-web-1', 'acme-web', 'acme-ec2-admin'],
  labels: ['exposed', 'has role', 'escalates to'],
  spots: [['internet', 400, 110], ['acme-web-1', 860, 300], ['acme-web', 400, 500], ['acme-ec2-admin', 860, 690]],
};

const { browser, page } = await open({ base, cookie });

const card = name => page.locator('div:not([class])', { hasText: new RegExp(`^${name.replace(/[\\^$.*+?()[\]{}|/]/g, '\\$&')}$`) }).first();

// Shows at most `shown` seconds of a slow wait, then stops the clock until it ends.
async function slow(rec, shown, wait) {
  const timer = setTimeout(() => rec.cut(), shown * 1000);
  try { await wait(); } finally { clearTimeout(timer); rec.roll(); }
}

// ask types a question into "Ask in plain English" and waits for the answer.
// The server generates the Cypher and runs it; the bar shows the summary and
// the result lands on the canvas below.
async function ask(rec, question) {
  const nl = page.getByPlaceholder(/Ask in plain English/);
  await nl.evaluate(el => el.scrollIntoView({ behavior: 'smooth', block: 'center' }));
  await page.waitForTimeout(500);
  await glide(page, nl);
  await nl.click();
  await nl.fill('');
  await nl.pressSequentially(question, { delay: 9 });
  await page.waitForTimeout(300);
  const go = page.getByRole('button', { name: /^Ask AI/ });
  await glide(page, go);
  await go.click();
  // The answer and a failure both quote the question.
  const asked = page.getByText(`“${question}”`).first();
  await slow(rec, 1.0, () => asked.waitFor({ timeout: 120000 }));
  if (await page.getByText('Ask AI failed').isVisible()) throw new Error('the question failed');
  await page.waitForTimeout(2200);
  // Show the Cypher the question became. The disclosure stays open from the
  // first question, so it is only clicked while closed.
  const cypher = page.getByText('Generated Cypher');
  if (!(await cypher.evaluate(el => el.closest('details').open))) {
    await glide(page, cypher);
    await cypher.click();
  }
  await page.waitForTimeout(2200);
}

// fullscreen switches to the Graph canvas (the page opens in Table view),
// opens it fullscreen and drags the scene's cards into place off the clock:
// the force layout often parks a card on an edge label.
async function fullscreen(rec, scene) {
  const graphBtn = page.getByRole('group', { name: 'Result view' }).getByRole('button', { name: 'Graph', exact: true });
  await graphBtn.waitFor({ timeout: 6000 });
  if ((await graphBtn.getAttribute('aria-pressed')) !== 'true') {
    await graphBtn.evaluate(el => el.scrollIntoView({ block: 'center' }));
    await glide(page, graphBtn);
    await graphBtn.click();
    await page.waitForTimeout(700);
  }
  const full = page.getByRole('button', { name: /Fullscreen/ });
  await full.waitFor({ timeout: 6000 });
  await full.evaluate(el => el.scrollIntoView({ block: 'center' }));
  await glide(page, full);
  await full.click();
  rec.cut();
  await page.waitForTimeout(1300);
  for (const [name, x, y] of scene.spots) {
    const b = await card(name).boundingBox({ timeout: 3000 });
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
}

async function exitFullscreen() {
  const exit = page.getByRole('button', { name: 'Exit' });
  await glide(page, exit);
  await exit.click();
  await page.waitForTimeout(700);
}

// The LLM's Cypher and the force layout both differ between runs. Take again
// from a fresh page when a step cannot find what it needs or a label is hidden.
let frames;
for (let take = 1; ; take++) {
  try {
    await page.goto(base + '/investigate/graph', { waitUntil: 'networkidle' });
    await page.waitForTimeout(800);
    frames = await record(page, async rec => {
      // 1. Code to cloud: which repository ships the exposed workload.
      await ask(rec, LINEAGE.question);
      await fullscreen(rec, LINEAGE);
      await page.waitForTimeout(1000);
      const gateway = card('ai-gateway');
      await glide(page, gateway);
      await gateway.click();
      await page.getByText(/^Relationships \(/).waitFor({ timeout: 5000 });
      await page.mouse.move(480, 560, { steps: 8 });
      await page.waitForTimeout(400);
      if (await labelHidden(page, LINEAGE.labels, LINEAGE.path)) throw new Error('layout hid a lineage label');
      await page.waitForTimeout(3000);
      await exitFullscreen();
      await page.keyboard.press('Escape'); // closes the card

      // 2. The attack path: plain English again, then Attack paths.
      await ask(rec, ESCALATION.question);
      await fullscreen(rec, ESCALATION);
      const paths = page.getByRole('button', { name: /Attack paths/ });
      await paths.waitFor({ timeout: 5000 });
      await glide(page, paths);
      await paths.click();
      await page.waitForTimeout(700);
      const item = page.getByText(/internet → .* → acme-ec2-admin/).first();
      await glide(page, item);
      await item.click();
      await page.waitForTimeout(2600);
      if (await labelHidden(page, ESCALATION.labels, ESCALATION.path)) throw new Error('layout hid a path label');
      await page.waitForTimeout(1600);

      // 3. Open the exposed server's card.
      const server = card('acme-web-1');
      await glide(page, server);
      await server.click();
      const askNode = page.getByRole('button', { name: /Ask AI about this node/ });
      await askNode.waitFor({ timeout: 5000 });
      await page.mouse.move(640, 740, { steps: 8 });
      await page.waitForTimeout(2600);

      // 4. Ask the assistant about it. The assistant opens underneath a
      // fullscreen canvas, so leave fullscreen first.
      await exitFullscreen();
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
      await page.mouse.move(520, 740, { steps: 8 });
      const scroller = await box.evaluateHandle(el => {
        let p = el; while (p.parentElement && p.clientHeight < 500) p = p.parentElement;
        return [...p.querySelectorAll('*')].find(e => e.scrollHeight > e.clientHeight + 40 && /auto|scroll/.test(getComputedStyle(e).overflowY));
      });
      await scroller.evaluate(e => e.scrollTo({ top: 0, behavior: 'smooth' }));
      await page.waitForTimeout(5000);
    });
    break;
  } catch (e) {
    console.log('take', take, 'failed:', e.message.split('\n')[0]);
    if (take === 8) throw e;
  }
}
console.log(encode(frames, process.env.OUT ?? 'hero-dark.gif', { fps: 10, width: 1280, speed: 1.5 }));
await browser.close();
