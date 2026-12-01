// Shared recorder: drives the app in headless Chromium at 2x, resamples the
// frames onto a fixed clock and encodes them with gifski.
import { chromium } from 'playwright';
import { mkdirSync, rmSync, writeFileSync } from 'node:fs';
import { execFileSync } from 'node:child_process';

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
  const frames = [];
  let on = true;
  const loop = (async () => {
    while (on) {
      const t = performance.now() / 1000;
      // JPEG at full quality: about a third of the PNG capture time, so motion
      // is sampled often enough; frames become PNG again before encoding.
      frames.push({ t, data: await page.screenshot({ type: 'jpeg', quality: 100, caret: 'initial', animations: 'allow' }) });
    }
  })();
  await run();
  on = false;
  await loop;
  return frames;
}

// Frames arrive unevenly, so resample them onto a fixed clock.
export function encode(frames, out, { fps = 12, width = 1600, quality = 100, tail = 1.5, dir = 'frames' } = {}) {
  rmSync(dir, { recursive: true, force: true });
  mkdirSync(`${dir}/jpg`, { recursive: true });
  frames.forEach((f, i) => writeFileSync(`${dir}/jpg/${i}.jpg`, f.data));
  const jpgs = frames.map((_, i) => `${dir}/jpg/${i}.jpg`);
  if (process.platform === 'darwin') execFileSync('sips', ['-s', 'format', 'png', ...jpgs, '--out', dir], { stdio: 'ignore' });
  else execFileSync('magick', ['mogrify', '-format', 'png', '-path', dir, ...jpgs], { stdio: 'ignore' });
  const t0 = frames[0].t, t1 = frames[frames.length - 1].t + tail;
  const files = [];
  let j = 0;
  for (let i = 0, t = t0; t <= t1; i++, t = t0 + i / fps) {
    while (j + 1 < frames.length && frames[j + 1].t <= t) j++;
    files.push(`${dir}/${j}.png`);
  }
  execFileSync(process.env.GIFSKI ?? 'gifski', ['--fps', String(fps), '--width', String(width), '--quality', String(quality), '--motion-quality', '100', '--lossy-quality', '100', '-o', out, ...files], { stdio: 'ignore' });
  return { captured: frames.length, frames: files.length, seconds: (t1 - t0).toFixed(1) };
}

export async function glide(page, locator, { steps = 18 } = {}) {
  const b = await locator.boundingBox();
  await page.mouse.move(b.x + b.width / 2, b.y + b.height / 2, { steps });
  await page.waitForTimeout(250);
}

// True when an edge label on the canvas is covered by a node card or by
// another label. Labels and node names are plain unclassed divs on the canvas.
export function labelHidden(page, labels, nodes) {
  return page.evaluate(([labels, nodes]) => {
    const own = el => [...el.childNodes].filter(n => n.nodeType === 3).map(n => n.textContent.trim()).join('');
    const divs = [...document.querySelectorAll('div')].filter(d => !d.className);
    const rect = (el, pad = 0) => { const r = el.getBoundingClientRect(); return { x: r.x - pad * 3, y: r.y - pad, r: r.right + pad, b: r.bottom + pad * 2 }; };
    const L = divs.filter(d => labels.includes(own(d))).map(d => rect(d));
    const N = divs.filter(d => nodes.includes(own(d))).map(d => rect(d, 12));
    const hit = (a, b) => a.x < b.r && b.x < a.r && a.y < b.b && b.y < a.b;
    return L.length !== labels.length || L.some((l, i) => N.some(n => hit(l, n)) || L.slice(i + 1).some(m => hit(l, m)));
  }, [labels, nodes]);
}
