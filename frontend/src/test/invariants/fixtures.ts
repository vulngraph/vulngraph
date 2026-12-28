import { http, HttpResponse, type HttpHandler } from "msw";

// Recorded REST responses, one file per GET route, grouped by scenario:
//
//   fixtures/<scenario>/<route>[@<query>].json
//
// <route> is the request path without its leading slash, segments joined by
// "." (GET /api/queue/summary → api.queue.summary). <query> narrows a file to
// requests carrying those parameters: key=value pairs sorted by key and
// joined by "&" (GET /api/drift/view?since=72h&view=flat →
// api.drift.view@since=72h&view=flat.json, which also answers a request
// with more parameters). A request matches the file naming the most of its
// parameters; a file without "@" answers any request on its route. A GET in
// a scenario that matches no file is answered 500, never an empty body, so a
// gap in a recording cannot read as "nothing there".
//
// The harness replaces a scenario directory with the responses it recorded
// from a running instance, using the same names (docs/invariants.md).

export interface Fixture {
  scenario: string;
  file: string;
  path: string; // "/api/queue/summary"
  query: Record<string, string>;
  body: unknown;
}

const files = import.meta.glob("./fixtures/*/*.json", { eager: true, import: "default" }) as Record<string, unknown>;

// parseFixtureName reads a fixture filename back into its route and query,
// or throws when the name is not canonical (unsorted or repeated keys, an
// empty segment): two spellings of one request must not both exist.
export function parseFixtureName(file: string): { path: string; query: Record<string, string> } {
  const m = /^([^@]+?)(?:@(.+))?\.json$/.exec(file);
  if (!m) throw new Error(`${file}: not <route>[@<query>].json`);
  const segments = m[1].split(".");
  if (segments.some((s) => s === "")) throw new Error(`${file}: empty path segment`);
  const query: Record<string, string> = {};
  if (m[2]) {
    const keys: string[] = [];
    for (const pair of m[2].split("&")) {
      const [k, v, extra] = pair.split("=");
      if (!k || v === undefined || extra !== undefined) throw new Error(`${file}: bad query pair ${pair}`);
      if (k in query) throw new Error(`${file}: ${k} repeated`);
      query[k] = v;
      keys.push(k);
    }
    if (keys.join("&") !== [...keys].sort().join("&")) throw new Error(`${file}: query keys are not sorted`);
  }
  return { path: "/" + segments.join("/"), query };
}

export function allFixtures(): Fixture[] {
  return Object.entries(files).map(([key, body]) => {
    const [, scenario, file] = /^\.\/fixtures\/([^/]+)\/([^/]+)$/.exec(key) ?? [];
    return { scenario, file, ...parseFixtureName(file), body };
  });
}

export function scenarioFixtures(scenario: string): Fixture[] {
  const out = allFixtures().filter((f) => f.scenario === scenario);
  if (out.length === 0) throw new Error(`no fixtures for scenario ${scenario}`);
  return out;
}

// match picks the fixture answering a request: every parameter it names
// must be on the request, and the one naming the most wins.
export function match(fixtures: Fixture[], path: string, params: URLSearchParams): Fixture | undefined {
  let best: Fixture | undefined;
  for (const f of fixtures) {
    if (f.path !== path) continue;
    const keys = Object.keys(f.query);
    if (!keys.every((k) => params.get(k) === f.query[k])) continue;
    if (!best || keys.length > Object.keys(best.query).length) best = f;
  }
  return best;
}

export interface ScenarioOptions {
  // hold delays the matching responses until the returned release() runs.
  hold?: (f: Fixture) => boolean;
}

// scenarioHandlers serves one scenario's fixtures through MSW. Each route
// with a fixture is claimed: a request on it that matches none is a 500.
export function scenarioHandlers(scenario: string, opts: ScenarioOptions = {}) {
  const fixtures = scenarioFixtures(scenario);
  let release: () => void = () => {};
  const held = new Promise<void>((resolve) => { release = resolve; });
  const routes = [...new Set(fixtures.map((f) => f.path))];
  const handlers: HttpHandler[] = routes.map((route) =>
    http.get(route, async ({ request }) => {
      const url = new URL(request.url);
      const f = match(fixtures, url.pathname, url.searchParams);
      if (!f) {
        return HttpResponse.json(
          { title: "fixture not recorded", detail: `${scenario}: no fixture answers GET ${url.pathname}${url.search}` },
          { status: 500 },
        );
      }
      if (opts.hold?.(f)) await held;
      return HttpResponse.json(f.body as Record<string, unknown>);
    }),
  );
  return { handlers, release: () => release() };
}
