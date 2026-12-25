import { expect, test } from "vitest";
import { activeFilterCount, assetViewQuery, assetViewToSearch, clearedFilters, parseAssetView, rankScopeLabel } from "./assetListParams";

test("the plain page is resources, worst risk first, with a plain URL", () => {
  const v = parseAssetView({});
  expect(v.kind).toBe("resource");
  expect(v.sort).toBe("risk");
  expect(assetViewToSearch(v)).toEqual({});
  expect(assetViewQuery(v).toString()).toBe("kind=resource&sort=risk");
});

test("an explicit sort in the URL still wins, newest first included", () => {
  const v = parseAssetView({ sort: "last_seen" });
  expect(v.sort).toBe("last_seen");
  expect(assetViewToSearch(v)).toEqual({ sort: "last_seen" });
  expect(parseAssetView(assetViewToSearch(v))).toEqual(v);
  expect(assetViewQuery(v).has("sort")).toBe(false);
  expect(parseAssetView({ sort: "name" }).sort).toBe("name");
});

test("a view round-trips through the URL and reaches the API query", () => {
  const sp = {
    kind: "software", q: "10.1.0.0/16", provider: "aws", account_id: ["1", "2"], region: "eu-west-1", tag: ["team=payments", "env"],
    owner: "payments", environment: "prod", exposure: "possible", kev: "true", must_fix: "true", risk_band: "pipeline",
    min_risk: "70", seen_within: "7d", running: "yes", sort: "risk",
  };
  const v = parseAssetView(sp);
  expect(v.regions).toEqual(["eu-west-1"]);
  expect(v.riskBand).toBe("pipeline");
  expect(parseAssetView(assetViewToSearch(v))).toEqual(v);
  const q = assetViewQuery(v);
  expect(q.getAll("account_id")).toEqual(["1", "2"]);
  expect(q.getAll("tag")).toEqual(["team=payments", "env"]);
  expect(q.get("sort")).toBe("risk");
  expect(q.get("kind")).toBe("software");
  expect(q.get("min_risk")).toBe("70");
  expect(q.get("risk_band")).toBe("pipeline");
  expect(activeFilterCount(v)).toBe(16);
  const cleared = clearedFilters(v);
  expect(activeFilterCount(cleared)).toBe(0);
  expect(cleared.kind).toBe("software");
  expect(cleared.sort).toBe("risk");
});

test("every kind is a URL value, and garbage falls back to the defaults", () => {
  expect(parseAssetView({ kind: "all" }).kind).toBe("");
  expect(assetViewToSearch(parseAssetView({ kind: "all" }))).toEqual({ kind: "all" });
  expect(assetViewQuery(parseAssetView({ kind: "all" })).has("kind")).toBe(false);
  const v = parseAssetView({ kind: "database", sort: "age", environment: "qa", running: "maybe", min_risk: "500", kev: "yes" });
  expect(v).toMatchObject({ kind: "resource", sort: "risk", environment: "", running: "", minRisk: 0, kev: false });
});

test("every band the server knows survives the URL", () => {
  for (const band of ["page", "high", "pipeline", "monitor"]) {
    const v = parseAssetView({ risk_band: band });
    expect(v.riskBand).toBe(band);
    expect(assetViewQuery(parseAssetView(assetViewToSearch(v))).get("risk_band")).toBe(band);
  }
  expect(parseAssetView({ risk_band: "critical" }).riskBand).toBe("");
});

// The ranking is read within the view's type, else its kind: a kind tab is not
// "the estate-wide top 2,000".
test("the ranking note names the scope it is cut from", () => {
  expect(rankScopeLabel(parseAssetView({}))).toBe("the top 2,000 cloud and infrastructure resources with open findings");
  expect(rankScopeLabel(parseAssetView({ type: "dynamodb_table" }))).toBe("the top 2,000 dynamodb_table assets with open findings");
  expect(rankScopeLabel({ ...parseAssetView({}), kind: "" })).toBe("the estate-wide top 2,000 assets with open findings");
});
