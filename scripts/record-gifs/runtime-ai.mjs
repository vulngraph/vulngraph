// The runtime-ai clips: "Ask AI" on a signal in a workload's Runtime events panel, with the assistant's answer.
// SCENE=critical asks about the critical rule on the exposed workload and ends on the answer. SCENE=expected asks about
// the recurring shell policy on the internal workload, where an agent has suggested the rule as expected, and then a person
// edits the suggestion and saves it as their own mark. See README.md for what each needs and what the recording changes.
import { readFileSync, writeFileSync } from 'node:fs';
import { open, record, encode, glide } from './lib.mjs';

const base = process.env.BASE ?? 'http://localhost:8080';
const cookie = readFileSync(process.env.COOKIE, 'utf8').trim();
const scene = process.env.SCENE ?? 'critical';
const SCENES = {
  critical: { asset: 'shop-prod/deployment/shop/payments-api', rule: 'Outbound Connection to C2 Servers', source: 'falco' },
  expected: { asset: 'shop-prod/deployment/shop/checkout', rule: 'interactive-shell', source: 'tetragon' },
};
const { rule: RULE, source: SOURCE } = SCENES[scene];
const ASSET = process.env.RUNTIME_ASSET ?? SCENES[scene].asset;

const api = `${base}/api/assets/${encodeURIComponent(ASSET)}/runtime-events`;
const withSession = { Cookie: cookie };

// The expected scene changes state, so every take starts from the same marks: the rule's mark cleared (whoever set it, by
// the revision the read reports), then proposed by an agent. AGENT_KEY is a file holding an admin API key; without it the
// proposal must already exist.
async function reset() {
  if (scene !== 'expected') return;
  const read = await fetch(api, { headers: withSession });
  if (!read.ok) throw new Error('could not read the runtime events');
  const card = (await read.json()).events.find(e => e.source === SOURCE && e.rule === RULE);
  if (card?.expected) {
    const q = new URLSearchParams({ source: SOURCE, rule: RULE, revision: card.expected.revision });
    const del = await fetch(`${api}/expected?${q}`, { method: 'DELETE', headers: { ...withSession, Origin: base } });
    if (!del.ok) throw new Error('could not clear the mark');
  }
  if (!process.env.AGENT_KEY) return;
  const key = readFileSync(process.env.AGENT_KEY, 'utf8').trim();
  const res = await fetch(`${base}/api/mcp`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'mark_runtime_event_expected', arguments: {
      asset_id: ASSET, source: SOURCE, rule: RULE, reason: 'Release job opens a shell during rollouts, as the note on this workload describes.', expires_in_days: 30 } } }),
  });
  if (!res.ok || JSON.parse(await res.text()).error) throw new Error('could not propose the mark');
}

// The person's own reason and expiry in the "Edit and mark expected" form.
const OWN_REASON = process.env.OWN_REASON ?? 'Release engineers open this shell on release days. Checked against the release calendar.';
const OWN_EXPIRY_DAYS = 60;
const inDays = n => { const d = new Date(Date.now() + n * 864e5); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`; };

// Shows at most `shown` seconds of a slow wait, then stops the clock until it ends.
async function slow(rec, shown, wait) {
  const timer = setTimeout(() => rec.cut(), shown * 1000);
  try { await wait(); } finally { clearTimeout(timer); rec.roll(); }
}

const { browser, page } = await open({ base, cookie });
const probe = !!process.env.PROBE;
let shot = 0;
const still = async name => { if (probe) await page.screenshot({ path: `probe-runtime-ai-${scene}-${shot++}-${name}.jpg`, type: 'jpeg', quality: 70 }); };

let frames, answer = '';
for (let take = 1; ; take++) {
  try {
    await reset();
    shot = 0;
    await page.goto(`${base}/investigate/assets/${encodeURIComponent(ASSET)}`, { waitUntil: 'networkidle' });
    await page.waitForTimeout(1200);
    frames = await record(page, async rec => {
      // 1. The panel. The expected scene starts at the note, then shows the seen-before line and the agent's suggestion.
      if (scene === 'expected') {
        await page.getByText('Expected on release days.').first().waitFor({ timeout: 5000 });
        await page.waitForTimeout(2200);
        await still('note');
      }
      const panel = page.getByText('Runtime events', { exact: true }).locator('..');
      await panel.evaluate(el => { el.style.scrollMarginTop = '72px'; el.scrollIntoView({ block: 'start', behavior: 'smooth' }); });
      await page.waitForTimeout(1800);
      const show = page.getByRole('button', { name: /^Show all \d+$/ });
      if (await show.count()) {
        await glide(page, show);
        await show.click();
      }
      if (scene === 'expected') await page.getByText('Suggested as expected by an agent').waitFor({ timeout: 5000 });
      await page.mouse.move(1000, 640, { steps: 10 });
      await page.waitForTimeout(2800);
      await still('panel');

      // 2. Ask AI on the shell rule: the chat opens and answers.
      const ask = page.getByRole('button', { name: `Ask AI about ${RULE}` });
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
      // The chat follows the stream to the end of the answer, so read it from the top.
      const chatScroll = to => page.getByText('Explain this runtime signal and tell me what to do next.').first().evaluate((el, to) => {
        let p = el;
        while (p && !(p.scrollHeight > p.clientHeight + 20 && /auto|scroll/.test(getComputedStyle(p).overflowY))) p = p.parentElement;
        if (!p) return;
        if (to === 'top') p.scrollTo({ top: 0, behavior: 'smooth' });
        else if (to === 'end') p.scrollTo({ top: p.scrollHeight, behavior: 'smooth' });
        else p.scrollBy({ top: to, behavior: 'smooth' });
      }, to);
      await page.mouse.move(420, 760, { steps: 12 });
      await chatScroll('top');
      await page.waitForTimeout(7000);
      if (scene === 'critical') {
        await chatScroll(520);
        await page.waitForTimeout(5500);
      }
      await chatScroll('end');
      await page.waitForTimeout(5000);
      if (scene === 'critical') return;

      // 3. Close the chat. A person edits the agent's suggestion into their own mark and saves it.
      const close = page.getByRole('button', { name: 'Close', exact: true });
      await glide(page, close);
      await close.click();
      await page.waitForTimeout(900);
      const edit = page.getByRole('button', { name: 'Edit and mark expected', exact: true });
      await edit.evaluate(el => el.scrollIntoView({ block: 'center' }));
      await page.waitForTimeout(1800);
      await glide(page, edit);
      await edit.click();
      const reason = page.getByLabel('why this is expected');
      await reason.waitFor({ timeout: 4000 });
      await page.waitForTimeout(1200);
      await glide(page, reason);
      await reason.fill('');
      await reason.pressSequentially(OWN_REASON, { delay: 22 });
      const expiry = page.getByLabel('expected expiry');
      await glide(page, expiry);
      await expiry.fill(inDays(OWN_EXPIRY_DAYS));
      await page.waitForTimeout(1500);
      await still('form');
      const save = page.getByRole('button', { name: 'Save', exact: true });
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
    if (probe || take === 3) throw e;
  }
}
if (process.env.ANSWER_OUT) writeFileSync(process.env.ANSWER_OUT, answer);
if (!probe) console.log(encode(frames, process.env.OUT ?? `clip-runtime-${scene}-dark.gif`, { fps: 10, width: 1280, speed: 1.3 }));
await browser.close();
