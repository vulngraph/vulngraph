// The runtime-ai clip: a workload's Runtime events panel, "Ask AI" on one rule
// with the assistant's answer, then "Mark as expected" on the same rule. See
// README.md for what it needs and what the recording changes.
import { readFileSync, writeFileSync } from 'node:fs';
import { open, record, encode, glide } from './lib.mjs';

const base = process.env.BASE ?? 'http://localhost:8080';
const cookie = readFileSync(process.env.COOKIE, 'utf8').trim();
const ASSET = process.env.RUNTIME_ASSET ?? 'lab/deployment/shop/checkout';
const SHELL = { source: 'falco', rule: 'Terminal shell in container' };
// The rule an agent has already suggested as expected, put there through MCP.
const SUGGESTED = { source: 'tetragon', rule: 'network-egress-watch' };
const REASON = 'The release job opens a shell in checkout during rollouts.';

const api = `${base}/api/assets/${encodeURIComponent(ASSET)}/runtime-events/expected`;
const withSession = { Cookie: cookie };

// The recording changes state, so every take starts from the same marks: the
// shell rule unmarked, and the other rule proposed by an agent. AGENT_KEY is a
// file holding an admin API key; without it the proposal must already exist.
async function reset() {
  const q = ({ source, rule }) => `?source=${source}&rule=${encodeURIComponent(rule)}`;
  await fetch(api + q(SHELL), { method: 'DELETE', headers: withSession });
  if (!process.env.AGENT_KEY) return;
  const key = readFileSync(process.env.AGENT_KEY, 'utf8').trim();
  await fetch(api + q(SUGGESTED), { method: 'DELETE', headers: withSession });
  const res = await fetch(`${base}/api/mcp`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'mark_runtime_event_expected', arguments: {
      asset_id: ASSET, ...SUGGESTED, reason: 'Outbound calls to the payments API repeat every day at the same time', expires_in_days: 14 } } }),
  });
  if (!res.ok || JSON.parse(await res.text()).error) throw new Error('could not propose the second mark');
}

// Shows at most `shown` seconds of a slow wait, then stops the clock until it ends.
async function slow(rec, shown, wait) {
  const timer = setTimeout(() => rec.cut(), shown * 1000);
  try { await wait(); } finally { clearTimeout(timer); rec.roll(); }
}

const { browser, page } = await open({ base, cookie });
const probe = !!process.env.PROBE;
let shot = 0;
const still = async name => { if (probe) await page.screenshot({ path: `probe-runtime-ai-${shot++}-${name}.jpg`, type: 'jpeg', quality: 70 }); };

let frames, answer = '';
for (let take = 1; ; take++) {
  try {
    await reset();
    shot = 0;
    await page.goto(`${base}/investigate/assets/${encodeURIComponent(ASSET)}`, { waitUntil: 'networkidle' });
    await page.waitForTimeout(1200);
    frames = await record(page, async rec => {
      // 1. The panel: seen-before lines, and a rule an agent suggested as expected.
      const show = page.getByRole('button', { name: /^Show all \d+$/ });
      await show.waitFor({ timeout: 8000 });
      await show.evaluate(el => el.scrollIntoView({ block: 'center' }));
      await page.waitForTimeout(700);
      await glide(page, show);
      await show.click();
      await page.getByText('Suggested as expected by an agent').waitFor({ timeout: 5000 });
      await page.evaluate(() => window.scrollBy({ top: -120, behavior: 'smooth' }));
      await page.waitForTimeout(1800);
      await still('panel');

      // 2. Ask AI on the shell rule: the chat opens and answers.
      const ask = page.getByRole('button', { name: `Ask AI about ${SHELL.rule}` });
      await ask.evaluate(el => el.scrollIntoView({ block: 'center' }));
      await glide(page, ask);
      await ask.click();
      await page.getByText('Vulngraph AI').waitFor({ timeout: 8000 });
      const box = page.getByPlaceholder(/Ask about your security posture/);
      const panelText = () => box.evaluate(el => { let p = el; while (p.parentElement && p.clientHeight < 500) p = p.parentElement; return p.innerText; });
      await page.waitForTimeout(1200);
      await slow(rec, 1.3, async () => {
        let last = (await panelText()).length, quiet = 0;
        const start = last, deadline = Date.now() + 300000;
        while (quiet < 5 || last < start + 400) {
          if (Date.now() > deadline) throw new Error('the assistant did not answer in time');
          await page.waitForTimeout(1000);
          const n = (await panelText()).length;
          if (n > last + 200) rec.roll();
          quiet = n === last ? quiet + 1 : 0;
          last = n;
        }
      });
      answer = await panelText();
      await still('answer');
      await page.waitForTimeout(4500);

      // 3. Close the chat, and mark the rule expected.
      const close = page.getByRole('button', { name: 'Close', exact: true });
      await glide(page, close);
      await close.click();
      await page.waitForTimeout(900);
      const mark = page.getByRole('button', { name: `Mark ${SHELL.rule} as expected` });
      await mark.evaluate(el => el.scrollIntoView({ block: 'center' }));
      await page.waitForTimeout(500);
      await glide(page, mark);
      await mark.click();
      const reason = page.getByLabel('why this is expected');
      await glide(page, reason);
      await reason.click();
      await reason.pressSequentially(REASON, { delay: 14 });
      await page.waitForTimeout(900);
      await still('form');
      const save = page.getByRole('button', { name: 'Save' });
      await glide(page, save);
      await save.click();
      await page.getByRole('separator').waitFor({ timeout: 6000 });
      const chip = page.getByText('Expected', { exact: true }).first();
      await chip.evaluate(el => el.scrollIntoView({ block: 'center', behavior: 'smooth' }));
      await page.mouse.move(640, 60, { steps: 8 });
      await page.waitForTimeout(3600);
      await still('expected');
    });
    break;
  } catch (e) {
    console.log('take', take, 'failed:', e.message.split('\n')[0]);
    if (probe || take === 6) throw e;
  }
}
if (process.env.ANSWER_OUT) writeFileSync(process.env.ANSWER_OUT, answer);
if (!probe) console.log(encode(frames, process.env.OUT ?? 'clip-runtime-ai-dark.gif', { fps: 10, width: 1280, speed: 1.3 }));
await browser.close();
