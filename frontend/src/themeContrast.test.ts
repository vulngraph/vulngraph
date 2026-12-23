// Every text token in index.css clears WCAG AA (4.5:1) on every surface it is
// used on, in all three themes. The test reads the token blocks straight from
// the stylesheet, so a palette edit that breaks contrast fails here.
import { describe, expect, it } from "vitest";
import css from "./index.css?raw";

type RGB = [number, number, number];
type RGBA = [number, number, number, number];

const SELECTORS = {
  dark: ':root,\n:root[data-theme="dark"]',
  light: ':root[data-theme="light"]',
  neutral: ':root[data-theme="light"][data-light="neutral"]',
};

function block(selector: string): Record<string, string> {
  const start = css.indexOf(`${selector} {`);
  if (start < 0) throw new Error(`no block for ${selector}`);
  const body = css.slice(css.indexOf("{", start) + 1, css.indexOf("}", start));
  const out: Record<string, string> = {};
  for (const decl of body.replace(/\/\*[\s\S]*?\*\//g, "").split(";")) {
    const m = /^\s*(--[\w-]+)\s*:\s*([\s\S]+?)\s*$/.exec(decl);
    if (m) out[m[1]] = m[2];
  }
  return out;
}

// Later blocks only override what they declare, as in the cascade.
const dark = block(SELECTORS.dark);
const light = { ...dark, ...block(SELECTORS.light) };
const neutral = { ...light, ...block(SELECTORS.neutral) };
const THEMES = { dark, light, neutral };

function parse(value: string): RGBA {
  const v = value.trim();
  const hex = /^#([0-9a-f]{6})$/i.exec(v);
  if (hex) {
    const n = parseInt(hex[1], 16);
    return [(n >> 16) & 255, (n >> 8) & 255, n & 255, 1];
  }
  const rgba = /^rgba?\(([^)]+)\)$/.exec(v);
  if (rgba) {
    const [r, g, b, a = "1"] = rgba[1].split(",").map((s) => s.trim());
    return [Number(r), Number(g), Number(b), Number(a)];
  }
  if (v === "transparent") return [0, 0, 0, 0];
  throw new Error(`unparsed colour ${v}`);
}

function over(top: RGBA, base: RGB): RGB {
  const a = top[3];
  return [0, 1, 2].map((i) => top[i] * a + base[i] * (1 - a)) as RGB;
}

function luminance([r, g, b]: RGB): number {
  const lin = (c: number) => {
    const s = c / 255;
    return s <= 0.03928 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b);
}

function ratio(fg: RGB, bg: RGB): number {
  const [hi, lo] = [luminance(fg), luminance(bg)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

// tint mimics Tailwind's bg-<hue>/10: 10% of the hue over a base.
function tint(hue: RGBA, pct: number, base: RGB): RGB {
  return over([hue[0], hue[1], hue[2], pct], base);
}

describe.each(Object.entries(THEMES))("%s theme", (_name, t) => {
  const c = (name: string) => parse(t[name]);
  const bg = over(c("--graph-bg"), [255, 255, 255]);
  const card = over(c("--graph-card"), bg);
  const surfaces: Record<string, RGB> = {
    page: bg,
    card,
    panel: over(c("--graph-panel-bg"), bg),
    sidebar: over(c("--graph-sidebar"), bg),
    "table header": over(c("--graph-thead"), card),
    "hovered row": over(c("--graph-surface-3"), card),
    "selected item": over(c("--graph-teal-tint"), card),
    input: over(c("--graph-input-bg"), bg),
  };

  for (const text of ["--graph-text", "--graph-text-2", "--graph-text-3"]) {
    for (const [where, surface] of Object.entries(surfaces)) {
      it(`${text} on the ${where}`, () => {
        expect(ratio(over(c(text), surface), surface)).toBeGreaterThanOrEqual(4.5);
      });
    }
  }

  for (const tone of ["crit", "high", "med", "low", "ok", "info", "unk"]) {
    it(`the ${tone} chip`, () => {
      const fill = over(c(`--st-${tone}-bg`), card);
      expect(ratio(over(c(`--st-${tone}-fg`), fill), fill)).toBeGreaterThanOrEqual(4.5);
      if (tone === "unk") {
        const stripe = over(c("--st-unk-stripe"), fill);
        expect(ratio(over(c("--st-unk-fg"), stripe), stripe)).toBeGreaterThanOrEqual(4.5);
      }
    });
  }

  for (const hue of ["teal", "red", "amber", "emerald", "sky", "orange"]) {
    it(`text-${hue} on cards and on its own 10% tint`, () => {
      const fg = c(`--graph-${hue}`);
      expect(ratio(over(fg, card), card)).toBeGreaterThanOrEqual(4.5);
      expect(ratio(over(fg, bg), bg)).toBeGreaterThanOrEqual(4.5);
      const tinted = tint(fg, 0.1, card);
      expect(ratio(over(fg, tinted), tinted)).toBeGreaterThanOrEqual(4.5);
    });
  }

  it("white on the teal call-to-action", () => {
    const cta = over(c("--graph-teal-solid-a"), bg);
    expect(ratio([255, 255, 255], cta)).toBeGreaterThanOrEqual(4.5);
  });

  // The assistant panel (ChatPanel.tsx and lib/markdown.tsx): bubbles sit on
  // the panel, code blocks inside the assistant's bubble.
  describe("assistant panel", () => {
    const panel = over(c("--graph-panel-bg"), bg);
    const userBubble = over(c("--graph-surface-4"), panel);
    const aiBubble = over(c("--graph-surface-2"), panel);
    const code = over(c("--graph-code-bg"), aiBubble);
    const codeHead = over(c("--graph-code-head-bg"), aiBubble);
    const cypherHead = over(c("--graph-teal-tint"), aiBubble);
    const pairs: [string, string, RGB][] = [
      ["question text in the user bubble", "--graph-text", userBubble],
      ["answer text in the assistant bubble", "--graph-text-2", aiBubble],
      ["hints on the panel", "--graph-text-3", panel],
      ["code block text", "--graph-text-2", code],
      ["inline code", "--graph-teal", code],
      ["code block language label", "--graph-text-3", codeHead],
      ["Cypher block label", "--graph-teal", cypherHead],
      ["errors in an answer", "--graph-red", aiBubble],
    ];
    for (const [what, token, surface] of pairs) {
      it(what, () => {
        expect(ratio(over(c(token), surface), surface)).toBeGreaterThanOrEqual(4.5);
      });
    }
  });

  it("graph node labels on node cards", () => {
    const node = over(c("--g-node"), over(c("--g-canvas"), card));
    expect(ratio(over(c("--g-node-fg"), node), node)).toBeGreaterThanOrEqual(4.5);
    expect(ratio(over(c("--g-node-sub"), node), node)).toBeGreaterThanOrEqual(4.5);
  });
});
