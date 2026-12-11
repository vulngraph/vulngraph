// Behaviour of website/demo.js, the vulngraph.ai live demo, against the
// committed page and demo-graph.json. The site has no tooling of its own, so
// jsdom comes from the frontend's dependencies: run after `bun install` in
// frontend/, as `node --test scripts/website_demo.test.mjs`.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import test from 'node:test';

const { JSDOM } = createRequire(new URL('../frontend/package.json', import.meta.url))('jsdom');
const read = (path) => readFileSync(new URL(`../website/${path}`, import.meta.url), 'utf8');
const html = read('index.html');
const script = read('demo.js');
const graph = JSON.parse(read('demo-graph.json'));

async function load({ reduceMotion = true } = {}) {
  const dom = new JSDOM(html.replace('<script src="demo.js" defer></script>', ''), { runScripts: 'outside-only', pretendToBeVisual: true });
  const w = dom.window;
  w.matchMedia = (q) => ({ matches: reduceMotion && q.includes('reduce') });
  const requests = [];
  w.fetch = (url) => {
    requests.push(String(url));
    return Promise.resolve({ ok: true, json: () => Promise.resolve(structuredClone(graph)) });
  };
  w.SVGElement.prototype.setPointerCapture = () => {};
  w.SVGElement.prototype.getBoundingClientRect = () => ({ left: 0, top: 0, width: 900, height: 514 });
  for (const [prop, size] of [['clientWidth', 900], ['clientHeight', 514]]) {
    Object.defineProperty(w.HTMLElement.prototype, prop, { get() { return this.classList.contains('demo-stage') ? size : 0; } });
  }
  w.eval(script);
  const d = w.document;
  await until(d, '.demo-stage.is-ready', 'the demo started');
  return { w, d, requests, $: (sel) => d.querySelector(sel) };
}

// Waits for a selector to match, polling for up to two seconds.
async function until(d, selector, what) {
  for (let i = 0; i < 400 && !d.querySelector(selector); i++) await new Promise((r) => setTimeout(r, 5));
  assert.ok(d.querySelector(selector), what);
}

function key(w, target, k, init = {}) {
  const ev = new w.KeyboardEvent('keydown', { key: k, bubbles: true, cancelable: true, ...init });
  target.dispatchEvent(ev);
  return ev.defaultPrevented;
}

function pointer(w, type, target, x, y) {
  const ev = new w.MouseEvent(type, { bubbles: true, clientX: x, clientY: y });
  Object.defineProperty(ev, 'pointerId', { value: 1 });
  target.dispatchEvent(ev);
}

test('draws every node inside the stage and offers every question', async () => {
  const { d } = await load();
  const nodes = d.querySelectorAll('.demo-node');
  assert.equal(nodes.length, graph.nodes.length);
  assert.equal(d.querySelectorAll('.demo-edge').length, graph.edges.length);
  assert.equal(d.querySelectorAll('.demo-question').length, graph.questions.length);
  for (const n of nodes) {
    const [x, y] = /translate\(([-\d.]+) ([-\d.]+)\)/.exec(n.getAttribute('transform')).slice(1).map(Number);
    assert.ok(x >= 0 && x <= 900 && y >= 0 && y <= 514, `${n.getAttribute('aria-label')} at ${x},${y}`);
  }
});

test('the hero is the live graph, labelled, with its text alternative', async () => {
  const { d, $ } = await load();
  assert.equal($('#demo').closest('section'), $('section.hero'), 'the live demo sits in the hero');
  assert.equal(d.querySelectorAll('.demo-stage').length, 1, 'one graph instance on the page');
  assert.equal($('.hero svg:not(.demo-graph)'), null, 'no static illustration beside it');
  assert.equal($('#demo').getAttribute('aria-labelledby'), 'demo-title');
  assert.ok($('#demo-title').textContent.trim());
  assert.equal($('.demo-graph').getAttribute('role'), 'group');
  assert.match($('.demo-graph').getAttribute('aria-label'), /Acme demo graph/);
  assert.ok($('.demo-fallback a[href]'), 'the no-JS fallback links to the docs');
});

test('each question highlights exactly its matches and shows its Cypher', async () => {
  const { d, $ } = await load();
  graph.questions.forEach((q, i) => {
    d.querySelectorAll('.demo-question')[i].click();
    assert.equal(d.querySelectorAll('.demo-node.on').length, new Set(q.matches.flat()).size, q.id);
    assert.equal(d.querySelectorAll('.demo-edge.on').length, q.edges.length, q.id);
    assert.equal($('.demo-cypher code').textContent, q.cypher);
    assert.match($('.demo-status').textContent, new RegExp(`for ${q.title.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\.$`));
    $('.demo-back button').click();
    assert.equal(d.querySelectorAll('.demo-node.on').length, 0);
  });
});

test('nodes open from the keyboard, edges by pointer, and nothing reads undefined', async () => {
  const { w, d, $ } = await load();
  const node = d.querySelector('.demo-node');
  assert.equal(node.getAttribute('tabindex'), '0');
  assert.equal(key(w, node, 'Enter'), true);
  assert.equal($('.demo-panel h3').textContent, graph.nodes[0].name);
  assert.equal(d.activeElement, $('.demo-panel h3'));
  assert.equal($('.demo-panel').getAttribute('aria-live'), null, 'the panel is not live; focus moves to it');
  d.querySelector('.demo-rels button').click();
  assert.ok(graph.edges.some((e) => e.rel === $('.demo-panel h3').textContent));
  const edge = d.querySelector('.demo-edge');
  pointer(w, 'pointerdown', edge.querySelector('.demo-edge-hit'), 5, 5);
  pointer(w, 'pointerup', edge, 5, 5);
  assert.equal($('.demo-panel h3').textContent, graph.edges[0].rel);
  assert.doesNotMatch($('.demo-panel').textContent, /undefined/);
});

test('a drag moves a node without opening it', async () => {
  const { w, d, $ } = await load();
  const node = d.querySelectorAll('.demo-node')[3];
  const before = node.getAttribute('transform');
  pointer(w, 'pointerdown', node.querySelector('circle'), 100, 100);
  pointer(w, 'pointermove', node, 160, 140);
  pointer(w, 'pointerup', node, 160, 140);
  assert.notEqual(node.getAttribute('transform'), before);
  assert.equal($('.demo-panel h3').textContent, 'Ask the graph');
});

test('keys pan and zoom the focused graph and leave modified keys to the browser', async () => {
  const { w, $ } = await load();
  const svg = $('.demo-graph');
  const view = () => $('.demo-graph > g').getAttribute('transform');
  assert.equal(svg.getAttribute('tabindex'), '0');
  assert.equal(key(w, svg, 'ArrowRight'), true);
  assert.equal(view(), 'translate(-40 0) scale(1)');
  assert.equal(key(w, svg, '+'), true);
  assert.equal(key(w, svg, '0'), true);
  assert.equal(view(), 'translate(0 0) scale(1)');
  assert.equal(key(w, svg, '=', { ctrlKey: true }), false, 'Ctrl+= is browser zoom');
  assert.equal(key(w, svg, '-', { metaKey: true }), false, 'Cmd+- is browser zoom');
  assert.equal(key(w, svg, 'ArrowLeft', { altKey: true }), false, 'Alt+Left is back');
  assert.equal(view(), 'translate(0 0) scale(1)');
});

test('a plain wheel scrolls the page; ctrl+wheel zooms', async () => {
  const { w, $ } = await load();
  const wheel = (ctrlKey) => {
    const ev = new w.WheelEvent('wheel', { deltaY: -50, ctrlKey, bubbles: true, cancelable: true, clientX: 450, clientY: 257 });
    $('.demo-graph').dispatchEvent(ev);
    return ev.defaultPrevented;
  };
  assert.equal(wheel(false), false);
  assert.equal(wheel(true), true);
  assert.doesNotMatch($('.demo-graph > g').getAttribute('transform'), /scale\(1\)$/);
});

test('the animated settle finishes inside the stage', async () => {
  const { d } = await load({ reduceMotion: false });
  assert.equal(d.querySelector('.demo-stage.is-settled'), null, 'animating, not yet settled');
  await until(d, '.demo-stage.is-settled', 'the layout settled');
  for (const n of d.querySelectorAll('.demo-node')) {
    const [x, y] = /translate\(([-\d.]+) ([-\d.]+)\)/.exec(n.getAttribute('transform')).slice(1).map(Number);
    assert.ok(x >= 0 && x <= 900 && y >= 0 && y <= 514, `${n.getAttribute('aria-label')} at ${x},${y}`);
  }
});

test('the page declares its policy first and the demo fetches only its own graph', async () => {
  const { d, requests } = await load();
  const first = d.head.firstElementChild;
  assert.equal(first.getAttribute('http-equiv'), 'Content-Security-Policy');
  assert.match(first.getAttribute('content'), /^default-src 'none'; script-src 'self';/);
  for (const q of d.querySelectorAll('.demo-question')) q.click();
  for (const n of d.querySelectorAll('.demo-node')) n.dispatchEvent(new d.defaultView.KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
  assert.deepEqual(requests, ['demo-graph.json']);
  for (const el of d.querySelectorAll('#demo [src], #demo [href]')) {
    const url = el.getAttribute('src') ?? el.getAttribute('href');
    assert.ok(!/^[a-z][a-z0-9+.-]*:|^\/\//i.test(url) || url.startsWith('https://docs.vulngraph.ai/'), `${el.tagName} ${url}`);
  }
});

test('builds its DOM without HTML strings or eval', () => {
  assert.doesNotMatch(script, /innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function/);
});
