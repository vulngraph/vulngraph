// Shared recorder: drives the app in headless Chromium at 2x, resamples the
// frames onto a fixed clock and encodes them with gifski.
import { chromium } from 'playwright';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { execFileSync, spawnSync } from 'node:child_process';

export async function open({ base, cookie, width = 1280, height = 800 }) {
  const [name, value] = cookie.split('=');
  const browser = await chromium.launch();
  const ctx = await browser.newContext({ viewport: { width, height }, deviceScaleFactor: 2, colorScheme: 'dark' });
  await ctx.addCookies([{ name, value, domain: new URL(base).hostname, path: '/', httpOnly: true, secure: false, sameSite: 'Lax' }]);
  const page = await ctx.newPage();
  // Headless Chromium draws no pointer; show one so clicks are readable.
  await page.addInitScript(() => {
    window.addEventListener('DOMContentLoaded', () => {
      const c = document.createElement('div');
      c.id = '__cursor';
      c.style.cssText = 'position:fixed;z-index:2147483647;left:-40px;top:-40px;width:18px;height:18px;border-radius:50%;' +
        'background:rgba(255,255,255,.92);box-shadow:0 0 0 2px rgba(0,0,0,.55),0 0 0 6px rgba(255,255,255,.18);' +
        'pointer-events:none;transform:translate(-50%,-50%);transition:width .12s,height .12s';
      document.body.appendChild(c);
      addEventListener('mousemove', e => { c.style.left = e.clientX + 'px'; c.style.top = e.clientY + 'px'; }, true);
      addEventListener('mousedown', () => { c.style.width = c.style.height = '12px'; }, true);
      addEventListener('mouseup', () => { c.style.width = c.style.height = '18px'; }, true);
    });
  });
  return { browser, page };
}

export async function record(page, run) {
  // Page.startScreencast ignores the device scale factor, so frames come from
  // a screenshot loop instead: full 2x pixels at whatever rate Chromium manages.
  // cut() stops the clock while the app waits on something slow, so the wait
  // does not appear in the recording; roll() starts it again.
  const frames = [];
  let on = true, cutAt = null, skipped = 0;
  const now = () => performance.now() / 1000;
  const rec = {
    cut() { cutAt ??= now(); },
    roll() { if (cutAt !== null) { skipped += now() - cutAt; cutAt = null; } },
  };
  const loop = (async () => {
    while (on) {
      if (cutAt !== null) { await new Promise(r => setTimeout(r, 40)); continue; }
      const t = now() - skipped;
      // JPEG at full quality: about a third of the PNG capture time, so motion
      // is sampled often enough; frames become PNG again before encoding.
      const data = await page.screenshot({ type: 'jpeg', quality: 100, caret: 'initial', animations: 'allow' });
      if (cutAt === null) frames.push({ t, data });
    }
  })();
  try { await run(rec); } finally { on = false; await loop; }
  return frames;
}

// Frames arrive unevenly, so resample them onto a fixed clock.
// speed > 1 plays the recording faster than it was captured.
export function encode(frames, out, { fps = 12, width = 1600, quality = 100, tail = 1.5, speed = 1, dir = 'frames' } = {}) {
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(`${dir}/jpg`, { recursive: true });
  frames.forEach((f, i) => writeFileSync(`${dir}/jpg/${i}.jpg`, f.data));
  const jpgs = frames.map((_, i) => `${dir}/jpg/${i}.jpg`);
  if (process.platform === 'darwin') execFileSync('sips', ['-s', 'format', 'png', ...jpgs, '--out', dir], { stdio: 'ignore' });
  // ImageMagick 7 is `magick mogrify`; Ubuntu's ImageMagick 6 has only `mogrify`.
  else if (spawnSync('magick', ['-version']).status === 0) execFileSync('magick', ['mogrify', '-format', 'png', '-path', dir, ...jpgs], { stdio: 'ignore' });
  else execFileSync('mogrify', ['-format', 'png', '-path', dir, ...jpgs], { stdio: 'ignore' });
  const t0 = frames[0].t, t1 = frames[frames.length - 1].t + tail;
  const files = [];
  let j = 0;
  for (let i = 0, t = t0; t <= t1; i++, t = t0 + i * speed / fps) {
    while (j + 1 < frames.length && frames[j + 1].t <= t) j++;
    files.push(`${dir}/${j}.png`);
  }
  execFileSync(process.env.GIFSKI ?? 'gifski', ['--fps', String(fps), '--width', String(width), '--quality', String(quality), '--motion-quality', '100', '--lossy-quality', '100', '-o', out, ...files], { stdio: 'ignore' });
  return { captured: frames.length, frames: files.length, seconds: (files.length / fps).toFixed(1) };
}

export async function glide(page, locator, { steps = 18 } = {}) {
  const b = await locator.boundingBox();
  await page.mouse.move(b.x + b.width / 2, b.y + b.height / 2, { steps });
  await page.waitForTimeout(250);
}

// True when an edge label on the canvas is covered by a node card or by
// another label. Edge labels carry .vg-edge-label; node names are plain
// unclassed divs on the canvas.
export function labelHidden(page, labels, nodes) {
  return page.evaluate(([labels, nodes]) => {
    const own = el => [...el.childNodes].filter(n => n.nodeType === 3).map(n => n.textContent.trim()).join('');
    const divs = [...document.querySelectorAll('div')];
    // A node card extends left of its name (icon) and below it (type line).
    const rect = (el, card) => { const r = el.getBoundingClientRect(); return card ? { x: r.x - 34, y: r.y - 8, r: r.right + 8, b: r.bottom + 22 } : { x: r.x, y: r.y, r: r.right, b: r.bottom }; };
    const L = divs.filter(d => (!d.className || d.classList.contains('vg-edge-label')) && labels.includes(own(d))).map(d => rect(d));
    const N = divs.filter(d => !d.className && nodes.includes(own(d))).map(d => rect(d, true));
    const hit = (a, b) => a.x < b.r && b.x < a.r && a.y < b.b && b.y < a.b;
    return L.length !== labels.length || L.some((l, i) => N.some(n => hit(l, n)) || L.slice(i + 1).some(m => hit(l, m)));
  }, [labels, nodes]);
}

// One scene step: ['hold', ms], ['goto', path], ['scroll', px], ['reveal', locate, block?],
// ['cypher', query], ['press', key], ['dblclick', locate], or ['click', locate]. locate takes the page.
export async function step(page, s) {
  const [kind, arg] = s;
  if (kind === 'hold') return page.waitForTimeout(arg);
  if (kind === 'goto') {
    // A full page load stalls the screenshot loop, so move within the single-page app.
    await page.evaluate(path => { history.pushState({}, '', path); dispatchEvent(new PopStateEvent('popstate')); }, arg);
    await page.waitForLoadState('networkidle');
    return page.waitForTimeout(800);
  }
  if (kind === 'press') { await page.keyboard.press(arg); return page.waitForTimeout(800); }
  if (kind === 'scroll') { await page.evaluate(y => window.scrollBy({ top: y, behavior: 'smooth' }), arg); return page.waitForTimeout(900); }
  if (kind === 'reveal') {
    const target = arg(page);
    await target.waitFor({ timeout: 6000 });
    await target.evaluate((el, block) => el.scrollIntoView({ block, behavior: 'smooth' }), s[2] ?? 'center');
    return page.waitForTimeout(1200);
  }
  if (kind === 'cypher') {
    const ed = page.locator('textarea').first();
    await glide(page, ed); await ed.fill(''); await ed.pressSequentially(arg, { delay: 3 });
    const run = page.getByRole('button', { name: 'Run query' });
    await glide(page, run); await run.click();
    return page.waitForTimeout(1500);
  }
  const target = arg(page);
  await target.waitFor({ timeout: 6000 });
  await target.evaluate(el => el.scrollIntoView({ block: 'nearest' }));
  await glide(page, target);
  // Measured before the click: the control may be gone afterwards.
  const b = await target.boundingBox();
  if (kind === 'dblclick') await target.dblclick(); else await target.click();
  // Move off the control so the pointer does not cover what was clicked.
  if (b) await page.mouse.move(Math.min(b.x + b.width + 40, 1240), b.y + b.height + 34, { steps: 8 });
  await page.waitForTimeout(500);
}
