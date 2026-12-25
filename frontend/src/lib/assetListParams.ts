// The Assets page's view, held in the URL so a view is shareable and survives
// a reload: the search, every filter and the sort. parseAssetView reads it
// from the router's search object and assetViewToSearch writes it back;
// assetViewQuery turns it into the GET /api/assets query.

export type AssetKind = "resource" | "code" | "software" | "identity";
export type AssetSort = "last_seen" | "name" | "risk" | "findings";

export type AssetView = {
  /** "" is every kind. The page opens on resources (DEFAULT_KIND). */
  kind: AssetKind | "";
  q: string;
  provider: string;
  type: string;
  accounts: string[];
  regions: string[];
  /** Each key=value, or key alone for any value. */
  tags: string[];
  owner: string;
  environment: "" | "prod" | "staging" | "dev" | "unknown";
  exposure: "" | "confirmed" | "possible" | "any";
  kev: boolean;
  mustFix: boolean;
  /** The score band of the worst finding (enrich.Band), as the server names it. */
  riskBand: "" | "page" | "high" | "pipeline" | "monitor";
  minRisk: number;
  seenWithin: string;
  running: "" | "yes" | "no" | "unknown";
  sort: AssetSort;
};

export const DEFAULT_KIND: AssetKind = "resource";
/** The page opens worst risk first, with the unscored assets after the scored. */
export const DEFAULT_SORT: AssetSort = "risk";
export const ALL_KINDS = "all";

const KINDS: AssetKind[] = ["resource", "code", "software", "identity"];
const SORTS: AssetSort[] = ["last_seen", "name", "risk", "findings"];
const ENVS = ["prod", "staging", "dev", "unknown"] as const;
const EXPOSURES = ["confirmed", "possible", "any"] as const;
const BANDS = ["page", "high", "pipeline", "monitor"] as const;
const RUNNING = ["yes", "no", "unknown"] as const;

function oneOf<T extends string>(v: string, allowed: readonly T[]): T | "" {
  return (allowed as readonly string[]).includes(v) ? (v as T) : "";
}

// The router parses ?a=x into a string and a repeated or JSON array value
// into an array; accept both, so a hand-written ?account_id=1 works.
function list(v: unknown): string[] {
  if (v == null || v === "") return [];
  const vals = Array.isArray(v) ? v : [v];
  return vals.map(String).filter((s) => s.trim() !== "");
}

function str(v: unknown): string {
  return v == null ? "" : String(v);
}

export function parseAssetView(sp: Record<string, unknown>): AssetView {
  const kindRaw = str(sp.kind);
  const sortRaw = str(sp.sort);
  const minRisk = Number(str(sp.min_risk));
  return {
    kind: kindRaw === ALL_KINDS ? "" : (oneOf(kindRaw, KINDS) || DEFAULT_KIND),
    q: str(sp.q),
    provider: str(sp.provider),
    type: str(sp.type),
    accounts: list(sp.account_id),
    regions: list(sp.region),
    tags: list(sp.tag),
    owner: str(sp.owner),
    environment: oneOf(str(sp.environment), ENVS),
    exposure: oneOf(str(sp.exposure), EXPOSURES),
    kev: str(sp.kev) === "true",
    mustFix: str(sp.must_fix) === "true",
    riskBand: oneOf(str(sp.risk_band), BANDS),
    minRisk: Number.isInteger(minRisk) && minRisk > 0 && minRisk <= 100 ? minRisk : 0,
    seenWithin: str(sp.seen_within),
    running: oneOf(str(sp.running), RUNNING),
    sort: (oneOf(sortRaw, SORTS) || DEFAULT_SORT) as AssetSort,
  };
}

// assetViewToSearch is the router search object for a view: defaults are
// left out, so the plain page has a plain URL.
export function assetViewToSearch(v: AssetView): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (v.kind === "") out.kind = ALL_KINDS;
  else if (v.kind !== DEFAULT_KIND) out.kind = v.kind;
  const strs: [string, string][] = [
    ["q", v.q], ["provider", v.provider], ["type", v.type], ["owner", v.owner],
    ["environment", v.environment], ["exposure", v.exposure], ["risk_band", v.riskBand],
    ["seen_within", v.seenWithin], ["running", v.running],
  ];
  for (const [k, val] of strs) if (val) out[k] = val;
  if (v.accounts.length) out.account_id = v.accounts;
  if (v.regions.length) out.region = v.regions;
  if (v.tags.length) out.tag = v.tags;
  if (v.kev) out.kev = "true";
  if (v.mustFix) out.must_fix = "true";
  if (v.minRisk > 0) out.min_risk = String(v.minRisk);
  if (v.sort !== DEFAULT_SORT) out.sort = v.sort;
  return out;
}

// assetViewQuery is the API query for a view (without cursor or limit).
export function assetViewQuery(v: AssetView): URLSearchParams {
  const p = new URLSearchParams();
  if (v.kind) p.set("kind", v.kind);
  if (v.q.trim()) p.set("q", v.q.trim());
  if (v.provider) p.set("provider", v.provider);
  if (v.type) p.set("type", v.type);
  for (const a of v.accounts) p.append("account_id", a);
  for (const r of v.regions) p.append("region", r);
  for (const t of v.tags) p.append("tag", t);
  if (v.owner) p.set("owner", v.owner);
  if (v.environment) p.set("environment", v.environment);
  if (v.exposure) p.set("exposure", v.exposure);
  if (v.kev) p.set("kev", "true");
  if (v.mustFix) p.set("must_fix", "true");
  if (v.riskBand) p.set("risk_band", v.riskBand);
  if (v.minRisk > 0) p.set("min_risk", String(v.minRisk));
  if (v.seenWithin) p.set("seen_within", v.seenWithin);
  if (v.running) p.set("running", v.running);
  // The API's own default is last_seen.
  if (v.sort !== "last_seen") p.set("sort", v.sort);
  return p;
}

// activeFilterCount counts what narrows the view beyond its kind and sort,
// for the "clear filters" control.
export function activeFilterCount(v: AssetView): number {
  return [
    v.q, v.provider, v.type, v.owner, v.environment, v.exposure, v.riskBand, v.seenWithin, v.running,
  ].filter(Boolean).length + v.accounts.length + v.regions.length + v.tags.length +
    (v.kev ? 1 : 0) + (v.mustFix ? 1 : 0) + (v.minRisk > 0 ? 1 : 0);
}

export function clearedFilters(v: AssetView): AssetView {
  return { ...parseAssetView({}), kind: v.kind, sort: v.sort };
}

const KIND_NOUN: Record<AssetKind, string> = {
  resource: "cloud and infrastructure resources",
  code: "code assets",
  software: "software assets",
  identity: "identities",
};

// rankScopeLabel names the ranking a ranked order or finding filter is cut
// from. The server ranks within the view's type, else its kind (RankScope),
// so a kind tab is its own top 2,000, not its share of the estate's.
export function rankScopeLabel(v: AssetView): string {
  if (v.type) return `the top 2,000 ${v.type} assets with open findings`;
  if (v.kind) return `the top 2,000 ${KIND_NOUN[v.kind]} with open findings`;
  return "the estate-wide top 2,000 assets with open findings";
}
