// Deterministic answers for the Ask AI box. Everything here is computed from
// the generated Cypher and the rows it returned — never from the model's
// prose — so the plain-English answer cannot say more than the graph did.

import type { NLResult } from "./api";
import { assetTypeLabel } from "./labels";
import { shortenId } from "./format";

// ── What the query checked ───────────────────────────────────────────────────

export type QueryShape = {
  // patterns is each MATCH pattern rewritten for people, e.g.
  // "IamRole —CanEscalateTo→ IamRole".
  patterns: string[];
  // where is the WHERE condition as written, whitespace-collapsed; "" for none.
  where: string;
  orderBy: string;
  // limit is the last LIMIT in the query, when it has one.
  limit?: number;
};

// A keyword after a dot is a property (n.where), and STARTS WITH / ENDS WITH
// are operators inside a condition, not a WITH clause.
const CLAUSE = /(?<![.\w])(?<!\b(?:STARTS|ENDS)\s+)(OPTIONAL\s+MATCH|MATCH|WHERE|WITH|RETURN|ORDER\s+BY|SKIP|LIMIT|UNWIND)\b/gi;

// Literals are masked before the clause split, so a string holding a keyword
// ('where') cannot open a clause.
function maskLiterals(q: string): { masked: string; literals: string[] } {
  const literals: string[] = [];
  const masked = q.replace(/'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*"/g, (m) => {
    literals.push(m);
    return `\u0001${literals.length - 1}\u0002`;
  });
  return { masked, literals };
}

function unmask(s: string, literals: string[]): string {
  return s.replace(/\u0001(\d+)\u0002/g, (_, i) => literals[Number(i)] ?? "");
}

function clauses(cypher: string): { kw: string; body: string }[] {
  const { masked, literals } = maskLiterals(cypher.replace(/\/\/[^\n]*/g, " "));
  const marks: { kw: string; start: number; end: number }[] = [];
  for (const m of masked.matchAll(CLAUSE)) {
    marks.push({ kw: m[1].toUpperCase().replace(/\s+/g, " "), start: m.index ?? 0, end: (m.index ?? 0) + m[0].length });
  }
  return marks.map((m, i) => ({
    kw: m.kw,
    body: unmask(masked.slice(m.end, i + 1 < marks.length ? marks[i + 1].start : masked.length), literals)
      .replace(/\s+/g, " ")
      .trim(),
  }));
}

// readablePattern turns one MATCH pattern into labels and relationships:
// (r:IamRole)-[e:CanEscalateTo]->(t:IamRole) → IamRole —CanEscalateTo→ IamRole.
// A node with no label reads "any node"; a property map is kept beside it.
export function readablePattern(pattern: string): string {
  const parts: string[] = [];
  for (const m of pattern.matchAll(/\(([^)]*)\)|(<?-)\[([^\]]*)\](->?)|(<?--?>?)/g)) {
    if (m[1] !== undefined) {
      const inner = m[1].trim();
      const label = inner.match(/:\s*\x60?([A-Za-z_]\w*)\x60?/)?.[1];
      const props = inner.match(/\{[^}]*\}/)?.[0];
      parts.push([label ?? "any node", props].filter(Boolean).join(" "));
    } else if (m[3] !== undefined) {
      const types = m[3].match(/:\s*([^\s{*]+)/)?.[1]?.replace(/\x60/g, "").split("|").join(" or ") ?? "any relationship";
      const hops = m[3].match(/\*\s*([\d.]*)/);
      const label = hops ? `${types} (${hops[1] || "any"} hops)` : types;
      parts.push(m[2] === "<-" ? `←${label}—` : `—${label}→`);
    } else if (m[5] && m[5].includes("-")) {
      parts.push(m[5].startsWith("<") ? "←any—" : "—any→");
    }
  }
  return parts.join(" ");
}

// describeCypher reads what a query checks: its MATCH patterns, WHERE
// condition, sort order and LIMIT. Clauses inside a subquery are not split
// out; the description is for a person reading along, not a validator.
export function describeCypher(cypher: string): QueryShape {
  const shape: QueryShape = { patterns: [], where: "", orderBy: "" };
  const wheres: string[] = [];
  for (const { kw, body } of clauses(cypher)) {
    if (kw === "MATCH" || kw === "OPTIONAL MATCH") {
      for (const p of body.split(/\)\s*,\s*\(/)) {
        const fixed = p.startsWith("(") ? p : `(${p}`;
        const readable = readablePattern(fixed.endsWith(")") ? fixed : `${fixed})`);
        if (readable) shape.patterns.push(kw === "OPTIONAL MATCH" ? `optionally ${readable}` : readable);
      }
    } else if (kw === "WHERE" && body) wheres.push(body);
    else if (kw === "ORDER BY") shape.orderBy = body;
    else if (kw === "LIMIT") {
      const n = Number(body.match(/^\d+/)?.[0]);
      if (Number.isFinite(n) && n > 0) shape.limit = n;
    }
  }
  shape.where = wheres.join(" and ");
  return shape;
}

// ── The answer ───────────────────────────────────────────────────────────────

export type NLAnswer = {
  headline: string;
  details: string[];
  // capNote says the result may be partial: the query's LIMIT or the
  // server's node/edge cap was reached.
  capNote?: string;
};

const TOP_N = 5;

function plural(n: number, one: string, many = `${one}s`): string {
  return `${n} ${n === 1 ? one : many}`;
}

function nodeName(n: { id: string; name?: string }): string {
  return shortenId(n.name || n.id, { maxLen: 48 });
}

function cell(v: unknown): string {
  if (v === null || v === undefined) return "—";
  if (typeof v === "object") return JSON.stringify(v);
  return String(v);
}

// summarizeResult answers in words from the rows the query returned: counts by
// type and relationship, the riskiest and most-connected items by name, and
// whether the result was capped. An empty result says so, plainly.
export function summarizeResult(res: NLResult, shape: QueryShape): NLAnswer {
  const nodes = res.nodes ?? [];
  const edges = res.edges ?? [];
  const rows = res.rows ?? [];
  const capNotes: string[] = [];
  if (res.truncated) capNotes.push("the server's result cap was reached");
  const returned = Math.max(nodes.length, edges.length, rows.length);
  if (shape.limit !== undefined && returned >= shape.limit) capNotes.push(`the query stops at LIMIT ${shape.limit}`);
  const capNote = capNotes.length > 0 ? `This may not be everything: ${capNotes.join(" and ")}.` : undefined;

  if (nodes.length === 0 && rows.length > 0) {
    const cols = res.columns?.length ? res.columns : Object.keys(rows[0] ?? {});
    if (rows.length === 1 && cols.length === 1) {
      return { headline: `${cols[0]}: ${cell(rows[0][cols[0]])}`, details: [], capNote };
    }
    return {
      headline: `${plural(rows.length, "row")} returned.`,
      details: rows.slice(0, TOP_N).map((r) => cols.map((c) => `${c}: ${cell(r[c])}`).join(" · ")),
      capNote,
    };
  }
  if (nodes.length === 0) {
    return { headline: "Nothing in the graph matches this query.", details: [], capNote };
  }

  const byType = new Map<string, number>();
  for (const n of nodes) byType.set(n.type, (byType.get(n.type) ?? 0) + 1);
  const typeParts = [...byType.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([t, c]) => `${assetTypeLabel(t)}: ${c}`);
  const headline = `Found ${plural(nodes.length, "item")}${typeParts.length ? ` (${typeParts.join(", ")})` : ""}${
    edges.length ? ` linked by ${plural(edges.length, "relationship")}` : ""
  }.`;

  const details: string[] = [];
  const byRel = new Map<string, { n: number; src: Set<string>; dst: Set<string> }>();
  for (const e of edges) {
    const r = byRel.get(e.edge_type) ?? { n: 0, src: new Set(), dst: new Set() };
    r.n++;
    r.src.add(e.src_id);
    r.dst.add(e.dst_id);
    byRel.set(e.edge_type, r);
  }
  for (const [rel, r] of [...byRel.entries()].sort((a, b) => b[1].n - a[1].n)) {
    details.push(`${plural(r.n, `${rel} relationship`)} from ${plural(r.src.size, "source")} to ${plural(r.dst.size, "target")}.`);
  }

  const risk = (n: (typeof nodes)[number]) => Math.max(n.max_score ?? 0, n.score ?? 0);
  const risky = nodes.filter((n) => risk(n) > 0).sort((a, b) => risk(b) - risk(a)).slice(0, TOP_N);
  if (risky.length > 0) details.push(`Highest risk: ${risky.map((n) => `${nodeName(n)} (${risk(n)})`).join(", ")}.`);

  if (edges.length > 0) {
    const degree = new Map<string, number>();
    for (const e of edges) {
      degree.set(e.src_id, (degree.get(e.src_id) ?? 0) + 1);
      degree.set(e.dst_id, (degree.get(e.dst_id) ?? 0) + 1);
    }
    const byId = new Map(nodes.map((n) => [n.id, n]));
    const hubs = [...degree.entries()]
      .filter(([id, d]) => d > 1 && byId.has(id))
      .sort((a, b) => b[1] - a[1])
      .slice(0, TOP_N);
    if (hubs.length > 0) details.push(`Most connected: ${hubs.map(([id, d]) => `${nodeName(byId.get(id)!)} (${d})`).join(", ")}.`);
  } else {
    details.push(`Includes ${nodes.slice(0, TOP_N).map(nodeName).join(", ")}${nodes.length > TOP_N ? ", …" : ""}.`);
  }
  return { headline, details, capNote };
}

// ── What the query did not apply ─────────────────────────────────────────────

export type UnappliedPart = {
  term: string;
  reason: string;
  // source says who said so: "check" is the server's own comparison of the
  // question's filter words against the query, "model" the AI's account.
  source: "check" | "model";
};

// A model term already covers a checked filter when it names the filter's key
// word, so "admin" is listed once, not twice.
const FILTER_KEYS: Record<string, RegExp> = {
  "internet exposure": /internet|expos|public/i,
  "known exploited (KEV)": /kev|exploit/i,
  encryption: /encrypt/i,
  admin: /admin/i,
};

export function unappliedParts(res: NLResult): UnappliedPart[] {
  const out: UnappliedPart[] = (res.not_applied ?? []).map((u) => ({
    term: u.term,
    reason: u.reason || "the graph has no way to express it",
    source: "model" as const,
  }));
  for (const f of res.unapplied_filters ?? []) {
    const key = FILTER_KEYS[f] ?? new RegExp(f.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i");
    if (out.some((u) => key.test(u.term))) continue;
    out.push({
      term: f,
      reason: "the question mentions it, but the query does not filter on it, so this answers a broader question",
      source: "check",
    });
  }
  return out;
}
