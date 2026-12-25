// Helpers for a preset statement that ends in its own LIMIT. The engine flags
// a result as truncated only when it hits the request's node/edge cap; a
// LIMIT the query itself sets cuts silently, so a view built from it must
// count what the LIMIT left out.

const TRAILING_LIMIT = /\bLIMIT\s+(\d+)\s*$/i;
const RETURN_CLAUSE = /\bRETURN\b/gi;

// statementLimit is the statement's trailing LIMIT, or undefined.
export function statementLimit(stmt: string): number | undefined {
  const m = TRAILING_LIMIT.exec(stmt.trim());
  return m ? Number(m[1]) : undefined;
}

// countQueryFor rewrites a single-RETURN statement into the count of the rows
// its MATCH produces before ORDER BY / LIMIT, or undefined when the
// statement's shape (UNION, several RETURNs, no LIMIT) has no such rewrite.
export function countQueryFor(stmt: string): string | undefined {
  const s = stmt.trim();
  if (statementLimit(s) === undefined || /\bUNION\b/i.test(s)) return undefined;
  const returns = [...s.matchAll(RETURN_CLAUSE)];
  if (returns.length !== 1) return undefined;
  return `${s.slice(0, returns[0].index).trimEnd()}\nRETURN count(*) AS n`;
}

// countFromRows reads the n column a count query returns.
export function countFromRows(rows: Record<string, unknown>[] | undefined): number | undefined {
  const n = rows?.[0]?.n;
  return typeof n === "number" && Number.isFinite(n) ? n : undefined;
}
