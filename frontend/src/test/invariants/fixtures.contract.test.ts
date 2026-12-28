import { describe, expect, it } from "vitest";
import { allFixtures, match, parseFixtureName } from "./fixtures";

// The fixture-loader contract: each fixture file is one GET route of the API
// contract, named canonically, so the harness can drop in the responses it
// records under the same names (docs/invariants.md, "Corpus").

const spec = import.meta.glob(["../../../../openapi/openapi.yaml", "../../../../openapi/domains/*.yaml"], {
  query: "?raw",
  import: "default",
  eager: true,
}) as Record<string, string>;

// getRoutes is every path the OpenAPI index lists whose path item declares
// a get operation, as a matcher over concrete paths ({id} → one segment).
function getRoutes(): { template: string; re: RegExp }[] {
  const index = Object.entries(spec).find(([k]) => k.endsWith("/openapi.yaml"))?.[1] ?? "";
  const routes: { template: string; re: RegExp }[] = [];
  for (const m of index.matchAll(/^ {2}(\/api\/\S+):\n {4}\$ref: '\.\/domains\/([\w-]+\.yaml)#\/components\/pathItems\/(\w+)'/gm)) {
    const [, template, domain, item] = m;
    const file = Object.entries(spec).find(([k]) => k.endsWith(`/domains/${domain}`))?.[1] ?? "";
    const block = new RegExp(`^ {4}${item}:\\n((?: {6,}.*\\n|\\s*\\n)*)`, "m").exec(file)?.[1] ?? "";
    if (!/^ {6}get:/m.test(block)) continue;
    const re = new RegExp("^" + template.replace(/\{[^}]+\}/g, "[^/]+") + "$");
    routes.push({ template, re });
  }
  return routes;
}

describe("fixture loader contract", () => {
  const routes = getRoutes();

  it("reads the API contract", () => {
    expect(routes.length).toBeGreaterThan(50);
    expect(routes.map((r) => r.template)).toContain("/api/drift/view");
  });

  it("names every fixture after one GET route of the contract", () => {
    const fixtures = allFixtures();
    expect(fixtures.length).toBeGreaterThan(0);
    for (const f of fixtures) {
      // A literal route outranks a templated one (/api/assets/summary over
      // /api/assets/{id}), as the server's router resolves it.
      const literal = routes.filter((r) => r.template === f.path);
      const hits = literal.length > 0 ? literal : routes.filter((r) => r.re.test(f.path));
      expect(hits, `${f.scenario}/${f.file} → GET ${f.path}`).toHaveLength(1);
    }
  });

  it("holds one file per request shape in each scenario", () => {
    const seen = new Set<string>();
    for (const f of allFixtures()) {
      const key = `${f.scenario} ${f.path}?${new URLSearchParams(f.query).toString()}`;
      expect(seen.has(key), key).toBe(false);
      seen.add(key);
    }
  });

  it("refuses names that are not canonical", () => {
    expect(() => parseFixtureName("api.drift.view@since=24h&exposed=true.json")).toThrow(/not sorted/);
    expect(() => parseFixtureName("api..view.json")).toThrow(/empty/);
    expect(() => parseFixtureName("api.view@since.json")).toThrow(/bad query/);
    expect(parseFixtureName("api.drift.view@exposed=true&since=24h.json")).toEqual({
      path: "/api/drift/view", query: { exposed: "true", since: "24h" },
    });
  });

  it("answers a request with the file naming the most of its parameters", () => {
    const fixtures = allFixtures().filter((f) => f.scenario === "exposure-24h");
    const pick = (q: string) => match(fixtures, "/api/drift/view", new URLSearchParams(q))?.file;
    expect(pick("since=24h&exposed=true&view=flat&limit=1")).toBe("api.drift.view@exposed=true&since=24h.json");
    expect(pick("since=24h")).toBe("api.drift.view@since=24h.json");
    expect(pick("since=72h")).toBeUndefined();
  });
});
