import { http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";
import { parseFilters, resolveView } from "./Findings";
import { mustFixEmptyMessage } from "../components/MustFixView";
import scoreBands from "../generated/score-bands.json";

function minScore(band: string): number {
  const b = scoreBands.bands.find((x) => x.band === band);
  if (!b) throw new Error(`no ${band} band`);
  return b.min_score;
}

const emptySummary = { total: 0, by_severity: {}, by_band: {} };

// The default Findings view is "Must fix". These tests cover the grouped/instance
// views, so switch to the "All" view tab first. (Must fix and Start here have
// their own tests below.) This must run before the All view renders the band
// pills, one of which is also named "All".
async function openAllView() {
  fireEvent.click(await screen.findByRole("tab", { name: "All" }));
}

// The grouped view fetches clusters, the governor queue, and the summary banner.
const grouped = (items: unknown[], queue: unknown[] = []) => [
  http.get("/api/findings/clusters", () => HttpResponse.json({ items })),
  http.get("/api/queue", () => HttpResponse.json({ items: queue })),
  http.get("/api/findings/summary", () => HttpResponse.json(emptySummary)),
];

const sampleFinding = {
  id: "f1",
  source: "cspm",
  type: "exposure",
  severity: "high",
  score: 84,
  score_band: "page",
  known_exploited: true,
  title: "EC2 instance has a public IP",
  resource_id: "i-123",
  detected_at: "2026-06-10T00:00:00Z",
};

test("keyboard navigation opens the active flat finding without intercepting search", async () => {
  server.use(meHandler("viewer"), http.get("/api/findings/summary", () => HttpResponse.json(emptySummary)),
    http.get("/api/findings", () => HttpResponse.json({ items: [sampleFinding], next_cursor: "" })));
  renderApp("/investigate/findings?view=all&grouped=false");
  const row = (await screen.findByText(sampleFinding.title)).closest("tr")!;
  const search = screen.getByPlaceholderText("search findings…");
  fireEvent.keyDown(search, { key: "j" });
  expect(row).not.toHaveClass("ring-1");
  fireEvent.keyDown(document.body, { key: "j" });
  expect(row).toHaveClass("ring-1");
  fireEvent.keyDown(document.body, { key: "Enter" });
  expect(await screen.findByRole("dialog")).toBeInTheDocument();
});

const sampleCluster = {
  check_id: "aws-public-ip",
  title: "EC2 instance has a public IP",
  severity: "high",
  source: "cspm",
  max_score: 84,
  max_score_known: true, unscored_count: 0,
  worst_band: "page",
  instances: 12,
  resources: 9,
  known_exploited: true,
  last_detected: "2026-06-10T00:00:00Z",
};

test("groups findings by check as a decision card in the All view", async () => {
  server.use(meHandler("viewer"), ...grouped([sampleCluster]));

  renderApp("/investigate/findings");
  await openAllView();

  // The cluster shows the issue once, with the worst score and the instance +
  // resource counts — not 12 duplicate rows.
  expect(await screen.findByText("EC2 instance has a public IP")).toBeInTheDocument();
  expect(screen.getByText("84")).toBeInTheDocument();
  expect(screen.getByText("KEV")).toBeInTheDocument();
  // Resource count now renders as a teal pill showing just the number
  expect(screen.getByText("9")).toBeInTheDocument();
});

test("a cluster with unscored findings does not present its maximum as current", async () => {
  server.use(meHandler("viewer"), ...grouped([{ ...sampleCluster, max_score_known: false, unscored_count: 1 }]));
  renderApp("/investigate/findings");
  await openAllView();
  expect(await screen.findByText("unknown")).toBeInTheDocument();
  expect(screen.queryByText("84")).not.toBeInTheDocument();
});

test("a band filter on the grouped view keeps that band and every band above it", async () => {
  const cluster = (check_id: string, title: string, worst_band: string, max_score: number) =>
    ({ ...sampleCluster, check_id, title, worst_band, max_score, known_exploited: false });
  server.use(meHandler("viewer"), ...grouped([
    cluster("c-page", "Page cluster", "page", 90),
    cluster("c-high", "High cluster", "high", 70),
    cluster("c-pipe", "Pipeline cluster", "pipeline", 55),
  ]));

  renderApp("/investigate/findings");
  await openAllView();
  expect(await screen.findByText("Pipeline cluster")).toBeInTheDocument();

  fireEvent.click(screen.getByRole("button", { name: "High band" }));
  await waitFor(() => expect(screen.queryByText("Pipeline cluster")).not.toBeInTheDocument());
  expect(screen.getByText("Page cluster")).toBeInTheDocument();
  expect(screen.getByText("High cluster")).toBeInTheDocument();
});

test("a cluster shows the finding score and remediation — no approve button (actions are in Decisions)", async () => {
  server.use(
    meHandler("admin"),
    ...grouped([sampleCluster]),
  );

  renderApp("/investigate/findings");
  await openAllView();

  // Title renders (uses sampleCluster title).
  expect(await screen.findByText(/EC2 instance has a public IP/)).toBeInTheDocument();
  // Approve fix button must NOT be present — governance actions live in Decisions only.
  expect(screen.queryByRole("button", { name: /Approve fix/ })).not.toBeInTheDocument();
});

test("expanding a cluster drills into its instances", async () => {
  server.use(
    meHandler("viewer"),
    ...grouped([sampleCluster]),
    http.get("/api/findings", ({ request }) => {
      const params = new URL(request.url).searchParams;
      // Other views' mount fetches land here too — Start here (?safe=true), Must fix
      // (?must_fix=true) and its unenriched-vs-clean probe (?limit=). Only the
      // cluster drill carries check_id, so key on that rather than excluding each
      // sibling request by name as they get added.
      if (!params.has("check_id")) return HttpResponse.json({ items: [], next_cursor: "" });
      // Expanding fetches the instances for that check, from the cluster's
      // source: an IaC declaration of the check is a cluster of its own.
      expect(params.get("check_id")).toBe("aws-public-ip");
      expect(params.get("source")).toBe("cspm");
      return HttpResponse.json({ items: [sampleFinding], next_cursor: "" });
    }),
  );

  renderApp("/investigate/findings");
  await openAllView();

  // The title Link now has stopPropagation so it navigates without toggling.
  // Click the parent <button> wrapper (the expand toggle) instead.
  const titleLink = await screen.findByText("EC2 instance has a public IP");
  // ClusterCard uses div[role="button"] (not <button>) to allow <Link> inside without invalid HTML.
  const expandButton = titleLink.closest("[role='button']");
  if (!expandButton) throw new Error("expand button not found");
  fireEvent.click(expandButton);
  // The instance's resource id shows once the cluster expands.
  expect(await screen.findByText("i-123")).toBeInTheDocument();
});

test("renders the flat instance list under the All toggle", async () => {
  server.use(
    meHandler("viewer"),
    ...grouped([sampleCluster]),
    http.get("/api/findings", () => HttpResponse.json({ items: [sampleFinding], next_cursor: "" })),
  );

  renderApp("/investigate/findings");
  await openAllView();

  fireEvent.click(await screen.findByRole("button", { name: "All instances" }));
  expect(await screen.findByText("i-123")).toBeInTheDocument();
  const table = screen.getByRole("table");
  expect(within(table).getByText("84")).toBeInTheDocument();
  expect(within(table).getByText("KEV")).toBeInTheDocument();
});

test("shows the empty state when there are no findings", async () => {
  server.use(meHandler("viewer"), ...grouped([]));

  renderApp("/investigate/findings");
  await openAllView();

  expect(await screen.findByText(/No findings/)).toBeInTheDocument();
});

test("a viewer sees no suppress action", async () => {
  server.use(
    meHandler("viewer"),
    ...grouped([sampleCluster]),
    http.get("/api/findings", () => HttpResponse.json({ items: [sampleFinding], next_cursor: "" })),
  );

  renderApp("/investigate/findings");
  await openAllView();

  fireEvent.click(await screen.findByRole("button", { name: "All instances" }));
  await screen.findByText("i-123");
  expect(screen.queryByRole("button", { name: "Suppress" })).not.toBeInTheDocument();
});

test("an admin can suppress a finding with a reason and an expiry (default 90 days)", async () => {
  let posted: { reason?: string; expires_at?: string } | null = null;
  server.use(
    meHandler("admin"),
    ...grouped([sampleCluster]),
    http.get("/api/findings", () => HttpResponse.json({ items: [sampleFinding], next_cursor: "" })),
    http.post("/api/findings/f1/suppress", async ({ request }) => {
      posted = (await request.json()) as { reason?: string; expires_at?: string };
      return HttpResponse.json({ finding_id: "f1", reason: posted?.reason, suppressed_by: "admin@example.com", suppressed_at: "2026-06-11T00:00:00Z" }, { status: 201 });
    }),
  );

  // Also need to respond to useFinding so the inline detail renders
  server.use(
    http.get("/api/findings/f1", () =>
      HttpResponse.json({ id: "f1", source: "cspm", type: "exposure", severity: "high",
        score: 84, score_band: "page", known_exploited: false, title: "EC2 instance has a public IP",
        resource_id: "i-123", detected_at: "2026-06-10T00:00:00Z",
        exposure: {}, blast: {}, provenance: {}, factors: [] }),
    ),
  );

  renderApp("/investigate/findings");
  await openAllView();

  fireEvent.click(await screen.findByRole("button", { name: "All instances" }));
  // A row's primary click now opens the finding slide-over (house convention);
  // the chevron still toggles the inline detail that hosts the suppress form.
  await screen.findAllByText("EC2 instance has a public IP");
  fireEvent.click(screen.getByRole("button", { name: /expand details for EC2 instance has a public IP/i }));
  fireEvent.click(await screen.findByRole("button", { name: "Suppress" }));
  fireEvent.change(screen.getByPlaceholderText(/why this finding/i), { target: { value: "false positive" } });
  fireEvent.click(screen.getByRole("button", { name: "Confirm" }));

  await waitFor(() => expect(posted?.reason).toBe("false positive"));
  // Pre-filled with 90 days out, sent as the end of that local day.
  const days = (new Date(posted!.expires_at!).getTime() - Date.now()) / 86_400_000;
  expect(days).toBeGreaterThan(89);
  expect(days).toBeLessThan(91);
});

test("a finding whose suppression expired is flagged as such", async () => {
  server.use(
    meHandler("viewer"),
    ...grouped([sampleCluster]),
    http.get("/api/findings", () =>
      HttpResponse.json({ items: [{ ...sampleFinding, exception_expired: true }], next_cursor: "" }),
    ),
  );

  renderApp("/investigate/findings");
  await openAllView();
  fireEvent.click(await screen.findByRole("button", { name: "All instances" }));

  expect(await screen.findByText("exception expired")).toBeInTheDocument();
});

test("Must fix (default) lists evidence-backed must-fix findings with their reason", async () => {
  let requestedMustFix = false;
  server.use(
    meHandler("viewer"),
    http.get("/api/findings", ({ request }) => {
      // Default view is Must fix — it requests the must-fix worklist.
      if (new URL(request.url).searchParams.get("must_fix") === "true") {
        requestedMustFix = true;
        return HttpResponse.json({
          items: [{ ...sampleFinding, enrichment_state: "enriched", must_fix_class: "must_fix", must_fix_reason: "internet-reachable (2 hops) · KEV · blast 42" }],
          next_cursor: "",
        });
      }
      // The view also probes an unfiltered page, so that an EMPTY must-fix list can
      // distinguish "nothing qualified" from "enrichment never ran".
      return HttpResponse.json({ items: [{ ...sampleFinding, enrichment_state: "enriched" }], next_cursor: "" });
    }),
  );

  renderApp("/investigate/findings");

  expect(await screen.findByText("EC2 instance has a public IP")).toBeInTheDocument();
  expect(await screen.findByText(/internet-reachable \(2 hops\)/)).toBeInTheDocument();
  expect(requestedMustFix).toBe(true);
});

// An observed active compromise is must-fix on the threat itself, with no internet
// path or blast radius: the banner must say the set includes it, and the row's
// reason must say why it is there.
test("Must fix shows an active compromise with its threat-based reason", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/findings", ({ request }) => {
      if (new URL(request.url).searchParams.get("must_fix") === "true") {
        return HttpResponse.json({
          items: [{
            ...sampleFinding, title: "Credentials used outside AWS", enrichment_state: "enriched", must_fix_class: "must_fix",
            must_fix_reason: "must fix on the observed threat itself, whatever its reach or blast radius · active compromise detected · blast radius unmeasured",
          }],
          next_cursor: "",
        });
      }
      return HttpResponse.json({ items: [{ ...sampleFinding, enrichment_state: "enriched" }], next_cursor: "" });
    }),
  );

  renderApp("/investigate/findings");

  expect(await screen.findByText("Credentials used outside AWS")).toBeInTheDocument();
  expect(screen.getByText(/must fix on the observed threat itself/)).toBeInTheDocument();
  expect(screen.getByText(/Real exploitable attack path, active threat, or exposed credential/)).toBeInTheDocument();
  expect(screen.getByText("active threat", { selector: "[data-chip='why-urgent']" })).toBeInTheDocument();
});

// The search box wrote ?q= to the URL on every view, but only ClusterView/InstanceView
// (the All tab) ever read it back — Must fix and Start here share FindingWorklist, which
// had no search filter at all, so typing a query there silently did nothing. The
// search now runs on the server, so it reaches past the first page.
test("Must fix applies the ?q= search filter, not just the All tab", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/findings", ({ request }) => {
      const params = new URL(request.url).searchParams;
      if (params.get("must_fix") === "true") {
        const q = (params.get("q") ?? "").toLowerCase();
        return HttpResponse.json({
          items: [
            { ...sampleFinding, id: "f1", title: "EC2 instance has a public IP", enrichment_state: "enriched" },
            { ...sampleFinding, id: "f2", title: "S3 bucket is publicly readable", enrichment_state: "enriched" },
          ].filter((f) => f.title.toLowerCase().includes(q)),
          next_cursor: "",
        });
      }
      return HttpResponse.json({ items: [{ ...sampleFinding, enrichment_state: "enriched" }], next_cursor: "" });
    }),
  );

  renderApp("/investigate/findings?view=mustFix&q=S3+bucket");

  expect(await screen.findByText("S3 bucket is publicly readable")).toBeInTheDocument();
  expect(screen.queryByText("EC2 instance has a public IP")).not.toBeInTheDocument();
});

// An empty must-fix list used to render "Nothing meets the must-fix bar — that's the
// goal" regardless of WHY it was empty. When enrichment has never run, must_fix_class
// is blank on every finding, the filter matches nothing, and a total absence of
// assessment was reported to the user as success. That is the single most misleading
// state in the product, and it is now impossible to reach.
test("Must fix distinguishes an unenriched corpus from a genuinely clean one", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/summary", () => HttpResponse.json({ ...emptySummary, total: 1, by_must_fix_class: { unknown: 1 } })),
    http.get("/api/findings", ({ request }) => {
      if (new URL(request.url).searchParams.get("must_fix") === "true") {
        return HttpResponse.json({ items: [], next_cursor: "" }); // nothing matches the tier
      }
      // ...but findings DO exist, and none of them has been enriched.
      return HttpResponse.json({
        items: [{ ...sampleFinding, score: 0, score_band: "", must_fix_class: "", enrichment_state: "never_enriched" }],
        next_cursor: "",
      });
    }),
  );

  renderApp("/investigate/findings?view=urgent");

  expect(await screen.findByText(/1 finding has no urgency class yet/i)).toBeInTheDocument();
  expect(screen.queryByText(/Nothing meets the must-fix bar/i)).not.toBeInTheDocument();
});

// The enriched empty state claimed no finding was internet-reachable and
// exploitable, while reach and blast were unknown for many. It says only that
// nothing is classed must-fix, and counts what was never classed.
test("an empty Must fix list counts unclassified and elevated findings and asserts no absence", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/findings", () =>
      HttpResponse.json({ items: [], next_cursor: "" })),
    http.get("/api/findings/summary", () => HttpResponse.json({
      ...emptySummary, total: 50, by_must_fix_class: { unknown: 30, elevated: 4, routine: 16 },
    })),
  );

  // An empty Urgent tab is not the default (All is); a link to it still lands there.
  renderApp("/investigate/findings?view=urgent");

  const msg = await screen.findByText(/No finding is currently urgent/);
  expect(msg.textContent).toMatch(/30 findings have no urgency class yet/);
  expect(msg.textContent).toMatch(/4 are elevated/);
  expect(msg.textContent).not.toMatch(/no finding is internet-reachable/i);
  // The elevated set is one click away, listed as instances of that class.
  const elevated = screen.getByRole("link", { name: /4 elevated: exploitable but reach or blast unknown/ });
  const search = new URLSearchParams(elevated.getAttribute("href")?.split("?")[1]);
  expect(search.get("view")).toBe("all");
  expect(search.get("class")).toBe("elevated");
});

// A deep link that names a filter (Home signals, Drift, Decisions, Compliance,
// the verdict queue) opened the Must-fix tab, which could hide what was clicked.
test("a deep link with a search and no view opens the All view", async () => {
  server.use(meHandler("viewer"), ...grouped([sampleCluster]));

  renderApp("/investigate/findings?q=aws-public-ip");

  expect(await screen.findByRole("tab", { name: "All", selected: true })).toBeInTheDocument();
  expect(await screen.findByText("EC2 instance has a public IP")).toBeInTheDocument();
});

// A group shows a fix only when its instances agree on it.
test("a cluster whose instances carry different fixes says so instead of showing one", async () => {
  server.use(meHandler("viewer"), ...grouped([{ ...sampleCluster, remediation_differs: true }]));

  renderApp("/investigate/findings?view=all");

  expect(await screen.findByText(/fixes differ per instance/)).toBeInTheDocument();
});

test("Start here tab lists safe∩high-signal findings with their evidence", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/findings", ({ request }) => {
      if (new URL(request.url).searchParams.get("safe") === "true") {
        return HttpResponse.json({
          items: [{ ...sampleFinding, safety_class: "safe", dependents: 0, unused: true, fix_target: "console:111:eu-west-1" }],
          next_cursor: "",
        });
      }
      return HttpResponse.json({ items: [], next_cursor: "" }); // must-fix default mount
    }),
  );

  renderApp("/investigate/findings");
  fireEvent.click(await screen.findByRole("tab", { name: "Quick wins" }));

  expect(await screen.findByText("EC2 instance has a public IP")).toBeInTheDocument();
  expect(screen.getByText("Safe to fix")).toBeInTheDocument();
});

test("passes the min_score filter to the API", async () => {
  const seen: string[] = [];
  server.use(
    meHandler("viewer"),
    ...grouped([sampleCluster]),
    http.get("/api/findings", ({ request }) => {
      seen.push(new URL(request.url).searchParams.get("min_score") ?? "");
      return HttpResponse.json({ items: [], next_cursor: "" });
    }),
  );

  renderApp("/investigate/findings");
  await openAllView();

  fireEvent.click(await screen.findByRole("button", { name: "All instances" }));
  await screen.findByText(/No findings match/);
  // The flat view derives the threshold from the shared band filter in the
  // page toolbar, using the server's band boundaries.
  fireEvent.click(screen.getByRole("button", { name: "High band" }));
  await waitFor(() => expect(seen).toContain(String(minScore("high"))));

  // Medium is the server's pipeline band, which starts where reasoning starts.
  fireEvent.click(screen.getByRole("button", { name: "Medium band" }));
  await waitFor(() => expect(seen).toContain(String(minScore("pipeline"))));
});

test("the view switcher is three tabs — Signals/Hygiene/Timeline/Drift are gone", async () => {
  server.use(meHandler("viewer"), ...grouped([sampleCluster]));

  renderApp("/investigate/findings");

  // The three that remain.
  expect(await screen.findByRole("tab", { name: "Urgent" })).toBeInTheDocument();
  expect(screen.getByRole("tab", { name: "Quick wins" })).toBeInTheDocument();
  expect(screen.getByRole("tab", { name: "All" })).toBeInTheDocument();
  // Signals folded into the band filter; Hygiene/Timeline into the sort control;
  // Drift is its own route (/investigate/drift) under the Investigate sub-nav.
  for (const gone of ["Signals", "Hygiene", "Timeline"]) {
    expect(screen.queryByRole("tab", { name: gone })).not.toBeInTheDocument();
  }
});

test("the filter bar is visible on every view, not just All", async () => {
  server.use(
    meHandler("viewer"),
    ...grouped([sampleCluster]),
    http.get("/api/findings", () => HttpResponse.json({ items: [], next_cursor: "" })),
  );

  // Default view (Must fix) — filters used to be hidden here entirely, so users
  // never discovered them.
  renderApp("/investigate/findings");
  expect(await screen.findByPlaceholderText(/search findings/)).toBeInTheDocument();
  expect(screen.getByLabelText("Source filter")).toBeInTheDocument();
  // ...but the band pills are not, since Must fix defines its own tier.
  expect(screen.queryByRole("button", { name: "Top band" })).not.toBeInTheDocument();
});

test("a ?view=signals alias lands on All with the High band applied", async () => {
  const seen: string[] = [];
  server.use(
    meHandler("viewer"),
    ...grouped([sampleCluster]),
    http.get("/api/findings", ({ request }) => {
      seen.push(new URL(request.url).searchParams.get("min_score") ?? "");
      return HttpResponse.json({ items: [], next_cursor: "" });
    }),
  );

  // ?view=signals is the High-and-above band filter.
  renderApp("/investigate/findings?view=signals&grouped=false");

  await screen.findByText(/No findings match/);
  await waitFor(() => expect(seen).toContain(String(minScore("high"))));
});

test("a legacy ?view=timeline link lands on All sorted by detection date", async () => {
  const seen: string[] = [];
  server.use(
    meHandler("viewer"),
    ...grouped([sampleCluster]),
    http.get("/api/findings", ({ request }) => {
      seen.push(new URL(request.url).searchParams.get("sort") ?? "");
      return HttpResponse.json({ items: [], next_cursor: "" });
    }),
  );

  renderApp("/investigate/findings?view=timeline&grouped=false");

  await screen.findByText(/No findings match/);
  await waitFor(() => expect(seen).toContain("detected"));
});

test("the sort control switches the flat view between score and newest", async () => {
  const seen: string[] = [];
  server.use(
    meHandler("viewer"),
    ...grouped([sampleCluster]),
    http.get("/api/findings", ({ request }) => {
      seen.push(new URL(request.url).searchParams.get("sort") ?? "");
      return HttpResponse.json({ items: [], next_cursor: "" });
    }),
  );

  renderApp("/investigate/findings?view=all&grouped=false");
  await screen.findByText(/No findings match/);

  fireEvent.change(screen.getByLabelText("Sort"), { target: { value: "detected" } });
  await waitFor(() => expect(seen).toContain("detected"));
});

// A truncated cluster read holds the top checks only: its issue count is a
// floor, and must not read as the total.
test("a truncated All view says at least, not an exact count", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/clusters", () => HttpResponse.json({ items: [sampleCluster], truncated: true, total_checks: 8710 })),
    http.get("/api/queue", () => HttpResponse.json({ items: [] })),
    http.get("/api/findings/summary", () => HttpResponse.json(emptySummary)),
  );

  renderApp("/investigate/findings?view=all");
  const line = (await screen.findByText(/needs? attention/)).closest("span")!;
  expect(line.textContent).toMatch(/^at least 1 issue needs attention · showing the top 1 of 8,710 checks by score$/);
});

test("search is written to the URL, so the views read it back from there", async () => {
  server.use(meHandler("viewer"), ...grouped([sampleCluster]));

  renderApp("/investigate/findings?view=all");
  await screen.findByText(/needs? attention/);

  // The box is local state debounced into the URL; the views only ever read the
  // URL, so seeing the query echoed proves the round-trip (and that a refresh or
  // a shared link would keep it).
  fireEvent.change(screen.getByPlaceholderText(/search findings/), { target: { value: "public-ip" } });
  expect(await screen.findByText(/"public-ip"/)).toBeInTheDocument();
});

test("owner and environment filters go server-side and list instances, with owner/env badges", async () => {
  const seen: URLSearchParams[] = [];
  server.use(
    meHandler("viewer"),
    ...grouped([sampleCluster]),
    http.get("/api/findings", ({ request }) => {
      seen.push(new URL(request.url).searchParams);
      return HttpResponse.json({
        items: [{ ...sampleFinding, owner_team: "payments", owner_source: "tag", environment: "prod" }],
        next_cursor: "",
      });
    }),
  );

  // Grouped is the All view's default, but clusters carry no owner — the
  // routed filter must list instances rather than be silently ignored.
  renderApp("/investigate/findings?view=all&owner=payments&environment=prod");

  expect(await screen.findByText("@payments")).toBeInTheDocument();
  expect(screen.getByText("prod", { selector: "span" })).toBeInTheDocument();
  await waitFor(() => {
    expect(seen.some((p) => p.get("owner") === "payments" && p.get("environment") === "prod")).toBe(true);
  });
  expect(screen.getByText(/owner, environment and class filters list instances/)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Export CSV" })).toBeInTheDocument();
});

test("a band filter says how many unscored issues it hides", async () => {
  const cluster = (check_id: string, title: string, worst_band: string, max_score: number) =>
    ({ ...sampleCluster, check_id, title, worst_band, max_score, known_exploited: false });
  server.use(meHandler("viewer"), ...grouped([
    cluster("c-page", "Page cluster", "page", 90),
    cluster("c-new", "Unscored cluster", "", 0),
  ]));

  renderApp("/investigate/findings");
  await openAllView();
  expect(await screen.findByText("Unscored cluster")).toBeInTheDocument();
  expect(screen.queryByText(/unscored issue.* hidden by this filter/)).not.toBeInTheDocument();

  fireEvent.click(screen.getByRole("button", { name: "High band" }));
  expect(await screen.findByText(/1 unscored issue hidden by this filter/)).toBeInTheDocument();
  expect(screen.queryByText("Unscored cluster")).not.toBeInTheDocument();
});

// Expanding a group of many instances fetches context for the first rows only,
// not one /api/findings/<id> per instance.
test("expanding a large cluster prefetches only the first rows' context", async () => {
  const detailFetches = new Set<string>();
  const many = Array.from({ length: 40 }, (_, i) => ({ ...sampleFinding, id: `f-${i}`, resource_id: `i-${i}` }));
  server.use(
    meHandler("viewer"),
    ...grouped([sampleCluster]),
    http.get("/api/findings", ({ request }) => {
      const params = new URL(request.url).searchParams;
      if (!params.has("check_id")) return HttpResponse.json({ items: [], next_cursor: "" });
      return HttpResponse.json({ items: many, next_cursor: "" });
    }),
    http.get("/api/findings/:id", ({ params }) => {
      detailFetches.add(String(params.id));
      return HttpResponse.json({ ...sampleFinding, id: params.id });
    }),
  );

  renderApp("/investigate/findings");
  await openAllView();
  const titleLink = await screen.findByText("EC2 instance has a public IP");
  fireEvent.click(titleLink.closest("[role='button']")!);
  expect(await screen.findByText("i-39")).toBeInTheDocument();
  await waitFor(() => expect(detailFetches.size).toBe(10));
  expect(detailFetches.has("f-39")).toBe(false);
});

// The type, provider and search filters ran in the browser over the top 500
// clusters, so a match ranked below them read "0 matching". They are sent to
// the server, which applies them before the cap; the truncation note then
// describes the filtered set.
test("the grouped view filters by type, provider and search on the server", async () => {
  const seen: URLSearchParams[] = [];
  const audit = { ...sampleCluster, check_id: "gcp-flow-logs-off", title: "VPC flow logs off", worst_band: "high", max_score: 70 };
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/clusters", ({ request }) => {
      const p = new URL(request.url).searchParams;
      seen.push(p);
      const match = p.get("category") === "audit" && p.get("provider") === "gcp" && p.get("q") === "flow log";
      return HttpResponse.json({ items: match ? [audit] : [], total_checks: match ? 1 : 0, truncated: false });
    }),
    http.get("/api/queue", () => HttpResponse.json({ items: [] })),
    http.get("/api/findings/summary", () => HttpResponse.json(emptySummary)),
  );

  renderApp("/investigate/findings?view=all&category=audit&provider=gcp&q=flow+log");

  expect(await screen.findByText("VPC flow logs off")).toBeInTheDocument();
  expect(seen.at(-1)?.get("checks")).toBeNull();
});

test("a filtered read that is still truncated says it shows the top of the filtered set", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/clusters", ({ request }) => {
      const filtered = new URL(request.url).searchParams.get("category") === "vulnerability";
      return HttpResponse.json({ items: [sampleCluster], truncated: filtered, total_checks: filtered ? 900 : 1 });
    }),
    http.get("/api/queue", () => HttpResponse.json({ items: [] })),
    http.get("/api/findings/summary", () => HttpResponse.json(emptySummary)),
  );

  renderApp("/investigate/findings?view=all&category=vulnerability");
  const line = (await screen.findByText(/needs? attention/)).closest("span")!;
  expect(line.textContent).toMatch(/showing the top 1 of 900 matching checks by score$/);
});

test("the flat view sends the type, provider, search and check filters to the server", async () => {
  const seen: URLSearchParams[] = [];
  server.use(
    meHandler("viewer"),
    ...grouped([sampleCluster]),
    http.get("/api/findings", ({ request }) => {
      seen.push(new URL(request.url).searchParams);
      return HttpResponse.json({ items: [], next_cursor: "" });
    }),
  );

  renderApp("/investigate/findings?view=all&grouped=false&category=dns&provider=aws&q=takeover&checks=a,b");
  await screen.findByText(/No findings match/);
  const p = seen.at(-1)!;
  expect([p.get("category"), p.get("provider"), p.get("q"), p.get("checks")]).toEqual(["dns", "aws", "takeover", "a,b"]);
});

// Changing a filter on Must fix used to switch to All without a word.
test("changing a filter on Must fix keeps the tab and filters the worklist", async () => {
  const seen: URLSearchParams[] = [];
  server.use(
    meHandler("viewer"),
    ...grouped([sampleCluster]),
    http.get("/api/findings", ({ request }) => {
      seen.push(new URL(request.url).searchParams);
      return HttpResponse.json({ items: [], next_cursor: "" });
    }),
  );

  renderApp("/investigate/findings");
  fireEvent.change(await screen.findByLabelText("Type filter"), { target: { value: "network" } });

  await waitFor(() =>
    expect(seen.some((p) => p.get("must_fix") === "true" && p.get("category") === "network")).toBe(true));
  expect(screen.getByRole("tab", { name: "Urgent" })).toHaveAttribute("aria-selected", "true");
  expect(await screen.findByText("No urgent finding matches these filters.")).toBeInTheDocument();
});

test("a worklist tab says the band and check filters apply on All only", async () => {
  server.use(
    meHandler("viewer"),
    ...grouped([sampleCluster]),
    http.get("/api/findings", () => HttpResponse.json({ items: [], next_cursor: "" })),
  );

  renderApp("/investigate/findings?view=startHere&band=page");
  expect(await screen.findByRole("note")).toHaveTextContent("The score band filter applies on All only");
});

test("the band chips name a score band, not a severity", async () => {
  server.use(meHandler("viewer"), ...grouped([sampleCluster]));

  renderApp("/investigate/findings?view=all");
  const top = await screen.findByRole("button", { name: "Top band" });
  expect(top).toHaveAttribute("title", expect.stringMatching(/not the detection severity/));
  expect(screen.queryByRole("button", { name: "Critical" })).not.toBeInTheDocument();
});

// At 390 px a long GuardDuty check id held the Must-fix row 248 px wider than
// the screen: the id wraps inside its cell instead.
test("a long check id on a worklist row wraps", async () => {
  const id = "guardduty-unauthorizedaccess-iamuser-instancecredentialexfiltration-outsideaws";
  server.use(
    meHandler("viewer"),
    ...grouped([sampleCluster]),
    http.get("/api/findings", () =>
      HttpResponse.json({ items: [{ ...sampleFinding, check_id: id, must_fix_class: "must_fix", enrichment_state: "enriched" }], next_cursor: "" })),
  );

  renderApp("/investigate/findings");
  const cell = await screen.findByText(id);
  expect(cell).toHaveClass("break-all", "min-w-0");
  expect(cell.closest("details")).toBeInTheDocument();
});

// The tabs are Urgent, Quick wins and All, each with its count; the old view
// names still land on the tabs that replaced them.
test("old view names map to the new tabs", () => {
  expect(parseFilters({ view: "mustFix" }).view).toBe("urgent");
  expect(parseFilters({ view: "mustfix" }).view).toBe("urgent");
  expect(parseFilters({ view: "startHere" }).view).toBe("quickWins");
  expect(parseFilters({ view: "quickWins" }).view).toBe("quickWins");
  expect(parseFilters({ view: "signals" })).toMatchObject({ view: "all", band: "high" });
});

test("the default tab is Urgent unless Urgent is known empty, and any filter opens All", () => {
  expect(resolveView(parseFilters({}), 3)).toBe("urgent");
  expect(resolveView(parseFilters({}), undefined)).toBe("urgent");
  expect(resolveView(parseFilters({}), 0)).toBe("all");
  expect(resolveView(parseFilters({ q: "x" }), 3)).toBe("all");
  expect(resolveView(parseFilters({ view: "urgent" }), 0)).toBe("urgent");
});

test("each tab label carries its count, and an empty Urgent opens All", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/summary", () => HttpResponse.json({
      ...emptySummary, total: 50, by_must_fix_class: { must_fix: 0, elevated: 2 }, quick_wins: 7,
    })),
    ...grouped([sampleCluster]),
  );
  renderApp("/investigate/findings");
  expect(await screen.findByRole("tab", { name: "Urgent (0)" })).toBeInTheDocument();
  expect(screen.getByRole("tab", { name: "Quick wins (7)" })).toBeInTheDocument();
  expect(screen.getByRole("tab", { name: "All (50)" })).toHaveAttribute("aria-selected", "true");
});

test("a saved Start here link opens Quick wins with its explainer", async () => {
  server.use(meHandler("viewer"));
  renderApp("/investigate/findings?view=startHere");
  expect(await screen.findByRole("tab", { name: /^Quick wins/ })).toHaveAttribute("aria-selected", "true");
  expect(screen.getByText("Low-risk fixes with evidence they're not internet-facing or production. Unknown never qualifies.")).toBeInTheDocument();
});

test("why-urgent chips name the evidence the reason states", async () => {
  const { urgentChips } = await import("../lib/urgency");
  expect(urgentChips("modeled internet path (weighted distance 1) · known-exploited (KEV) · blast radius 7")).toEqual(["reach", "KEV", "blast 7"]);
  expect(urgentChips("must fix on the observed threat itself, whatever its reach or blast radius · active compromise detected · blast radius unmeasured")).toEqual(["active threat"]);
  expect(urgentChips("live credential exposed in org/repo — GitHub's validity check reports it active")).toEqual(["leaked live key"]);
  expect(urgentChips("not reachable from the internet (exploitable from any internal foothold) · blast radius 3")).toEqual([]);
  expect(urgentChips(undefined)).toEqual([]);
});

// Home's below-threshold tile links band=monitor. The band was applied in the
// browser over the 500 worst clusters, which the monitor band, ranked last,
// never reaches: a tile of 108,799 findings opened a page saying "0 matching".
// The band now narrows on the server, before the cap, and the page leads with
// the tile's own count (the summary's by_band monitor).
test("a band=monitor link lists the monitor band and the tile's count", async () => {
  const monitor = { ...sampleCluster, check_id: "aws-low-1", title: "Low-signal check", worst_band: "monitor", max_score: 20, instances: 7 };
  const bands: (string | null)[] = [];
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/clusters", ({ request }) => {
      const band = new URL(request.url).searchParams.get("band");
      bands.push(band);
      // The unfiltered read's 500 worst clusters hold no monitor-band check.
      return HttpResponse.json(band === "monitor"
        ? { items: [monitor], total_checks: 1, truncated: false }
        : { items: [sampleCluster], total_checks: 28608, truncated: true });
    }),
    http.get("/api/queue", () => HttpResponse.json({ items: [] })),
    http.get("/api/findings/summary", () => HttpResponse.json({ total: 108900, by_severity: {}, by_band: { high: 101, monitor: 108799 } })),
  );
  renderApp("/investigate/findings?view=all&band=monitor");
  expect(await screen.findByText("Low-signal check")).toBeInTheDocument();
  expect(bands).toContain("monitor");
  expect(screen.queryByText("EC2 instance has a public IP")).not.toBeInTheDocument();
  expect(await screen.findByText("108,799")).toBeInTheDocument();
  expect(screen.queryByText(/0 matching/)).not.toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Monitor" }).className).toContain("bg-surface-3");
});

// Switching to Monitor in place behaves like opening the band=monitor link:
// whether the monitor band shows was set once, on mount, so the switch folded
// every cluster away and read "at least 0 issues".
test("switching to the monitor band in place lists it", async () => {
  const monitor = { ...sampleCluster, check_id: "aws-low-1", title: "Low-signal check", worst_band: "monitor", max_score: 20, instances: 7 };
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/clusters", ({ request }) => {
      const band = new URL(request.url).searchParams.get("band");
      return HttpResponse.json(band === "monitor"
        ? { items: [monitor], total_checks: 28171, truncated: true }
        : { items: [sampleCluster], total_checks: 28608, truncated: true });
    }),
    http.get("/api/queue", () => HttpResponse.json({ items: [] })),
    http.get("/api/findings/summary", () => HttpResponse.json({ total: 108900, by_severity: {}, by_band: { high: 101, monitor: 108192 } })),
  );
  renderApp("/investigate/findings?view=all&band=high");
  expect(await screen.findByText("EC2 instance has a public IP")).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Monitor" }));
  expect(await screen.findByText("Low-signal check")).toBeInTheDocument();
  const line = (await screen.findByText(/lower-risk/)).closest("span")!.parentElement!;
  expect(line.textContent).toBe("108,192 lower-risk findings (monitor) across 28,171 issues · showing the top 1 by score");
  expect(screen.queryByText(/at least 0/)).not.toBeInTheDocument();
});

// The fold's empty line counts clusters, so it names issues.
test("the folded monitor line counts issues", async () => {
  const monitor = { ...sampleCluster, check_id: "aws-low-1", title: "Low-signal check", worst_band: "monitor", max_score: 20 };
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/clusters", () => HttpResponse.json({ items: [monitor, { ...monitor, check_id: "aws-low-2" }], total_checks: 2, truncated: false })),
    http.get("/api/queue", () => HttpResponse.json({ items: [] })),
    http.get("/api/findings/summary", () => HttpResponse.json(emptySummary)),
  );
  renderApp("/investigate/findings?view=all&q=low");
  expect(await screen.findByText(/matching issues scored under/)).toBeInTheDocument();
});

// The monitor band's read is capped at the top checks, but the server counts
// them all: the line names that total, not "at least" the capped page, and
// reads as a sentence.
test("a truncated monitor band names the known issue total", async () => {
  const monitor = { ...sampleCluster, check_id: "aws-low-1", title: "Low-signal check", worst_band: "monitor", max_score: 20 };
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/clusters", () => HttpResponse.json({ items: [monitor], total_checks: 28182, truncated: true })),
    http.get("/api/queue", () => HttpResponse.json({ items: [] })),
    http.get("/api/findings/summary", () => HttpResponse.json({ total: 108700, by_severity: {}, by_band: { monitor: 108663 } })),
  );
  renderApp("/investigate/findings?view=all&band=monitor");
  const line = (await screen.findByText(/lower-risk/)).closest("span")!.parentElement!;
  expect(line.textContent).toBe("108,663 lower-risk findings (monitor) across 28,182 issues · showing the top 1 by score");
});

test("a truncated monitor band with no total says at least", async () => {
  const monitor = { ...sampleCluster, check_id: "aws-low-1", title: "Low-signal check", worst_band: "monitor", max_score: 20 };
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/clusters", () => HttpResponse.json({ items: [monitor], truncated: true })),
    http.get("/api/queue", () => HttpResponse.json({ items: [] })),
    http.get("/api/findings/summary", () => HttpResponse.json({ total: 108700, by_severity: {}, by_band: { monitor: 108663 } })),
  );
  renderApp("/investigate/findings?view=all&band=monitor");
  const line = (await screen.findByText(/lower-risk/)).closest("span")!.parentElement!;
  expect(line.textContent).toBe("108,663 lower-risk findings (monitor) across at least 1 issue · showing the top 1 by score");
});

// A band the browser filters (high) cannot use the server's total, which
// counts every band: the count stays a floor.
test("a truncated high band stays a floor", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/clusters", () => HttpResponse.json({ items: [sampleCluster], total_checks: 28182, truncated: true })),
    http.get("/api/queue", () => HttpResponse.json({ items: [] })),
    http.get("/api/findings/summary", () => HttpResponse.json(emptySummary)),
  );
  renderApp("/investigate/findings?view=all&band=high");
  const line = (await screen.findByText(/needs? attention/)).closest("span")!;
  expect(line.textContent).toBe("at least 1 issue needs attention · showing the top 1 of 28,182 checks by score");
});

// The server refuses a one-character search (it would match nearly every
// finding), so the page does not send one; two characters narrow the read.
test("a one-character search is not sent; two are", async () => {
  const qs: (string | null)[] = [];
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/clusters", ({ request }) => {
      qs.push(new URL(request.url).searchParams.get("q"));
      return HttpResponse.json({ items: [sampleCluster] });
    }),
    http.get("/api/findings/summary", () => HttpResponse.json(emptySummary)),
  );
  renderApp("/investigate/findings?view=all&q=x");
  await waitFor(() => expect(qs.length).toBeGreaterThan(0));
  expect(qs.every((q) => q === null)).toBe(true);
  renderApp("/investigate/findings?view=all&q=s3");
  await waitFor(() => expect(qs).toContain("s3"));
});

// The source filter lists every source the server can produce, from the one
// label map, and a list row labels its source rather than showing the key.
test("the source filter offers every finding source by its label", async () => {
  server.use(
    meHandler("viewer"),
    ...grouped([{ ...sampleCluster, source: "vm_vuln" }]),
    http.get("/api/findings", () => HttpResponse.json({ items: [], next_cursor: "" })),
  );
  renderApp("/investigate/findings");
  const select = await screen.findByLabelText("Source filter");
  const labels = Array.from(select.querySelectorAll("option")).map((o) => o.textContent);
  for (const want of ["Posture checks", "Supply chain", "VM vulnerabilities", "Infrastructure as code", "GuardDuty"]) {
    expect(labels).toContain(want);
  }
  await openAllView();
  expect(await screen.findByText("VM vulnerabilities", { selector: "span" })).toBeInTheDocument();
  expect(screen.queryByText("vm_vuln")).not.toBeInTheDocument();
});

// A link from a set that counts findings (a queue cluster, a hotspot) lands on
// exactly those findings, and a compliance check's link on its live evidence,
// never a substring search that pulls in other sources' findings.
test("an exact finding set reaches the server as instances", async () => {
  const seen: URLSearchParams[] = [];
  server.use(
    meHandler("viewer"),
    ...grouped([sampleCluster]),
    http.get("/api/findings", ({ request }) => {
      seen.push(new URL(request.url).searchParams);
      return HttpResponse.json({ items: [], next_cursor: "" });
    }),
  );

  renderApp("/investigate/findings?view=all&ids=f1,f2");
  await waitFor(() => expect(seen.some((p) => p.get("ids") === "f1,f2")).toBe(true));
  expect(seen.every((p) => !p.has("q"))).toBe(true);
  expect(await screen.findByText("2 findings")).toBeInTheDocument();
});

test("a queue cluster link asks the server for the cluster, and says when it may be partial", async () => {
  const seen: URLSearchParams[] = [];
  server.use(
    meHandler("viewer"),
    ...grouped([sampleCluster]),
    http.get("/api/findings", ({ request }) => {
      seen.push(new URL(request.url).searchParams);
      return HttpResponse.json({ items: [], next_cursor: "", cluster_complete: false });
    }),
  );

  renderApp("/investigate/findings?view=all&cluster=CVE-1%7Cremediate");
  await waitFor(() => expect(seen.some((p) => p.get("cluster") === "CVE-1|remediate")).toBe(true));
  expect(seen.every((p) => !p.has("ids") && !p.has("checks"))).toBe(true);
  expect(await screen.findByText("queue cluster")).toBeInTheDocument();
  expect(await screen.findByText(/this cluster may hold more findings/)).toBeInTheDocument();
});

test("a compliance link lists one check's live evidence", async () => {
  const seen: URLSearchParams[] = [];
  server.use(
    meHandler("viewer"),
    ...grouped([sampleCluster]),
    http.get("/api/findings", ({ request }) => {
      seen.push(new URL(request.url).searchParams);
      return HttpResponse.json({ items: [], next_cursor: "" });
    }),
  );

  renderApp("/investigate/findings?view=all&checks=aws-sg-open&live=true");
  await waitFor(() =>
    expect(seen.some((p) => p.get("live_only") === "true" && p.get("checks") === "aws-sg-open")).toBe(true));
  expect(await screen.findByText("live evidence only")).toBeInTheDocument();

  // live evidence narrows one check: clearing the check clears it too, so the
  // list never asks for live_only without a check (a 400).
  fireEvent.click(screen.getByRole("button", { name: "Clear the check filter" }));
  await waitFor(() => expect(screen.queryByText("live evidence only")).not.toBeInTheDocument());
});

test("urgent does not probe an unfiltered page and missing classes remain unknown", async () => {
  const reads: string[] = [];
  server.use(meHandler("viewer"),
    http.get("/api/findings/summary", () => HttpResponse.json(emptySummary)),
    http.get("/api/findings", ({ request }) => {
      reads.push(new URL(request.url).search);
      return HttpResponse.json({ items: [], next_cursor: "" });
    }),
  );
  renderApp("/investigate/findings?view=urgent");
  expect(await screen.findByText(/How many findings are unclassified could not be loaded/)).toBeInTheDocument();
  expect(reads.length).toBeGreaterThan(0);
  expect(reads.every((s) => new URLSearchParams(s).get("must_fix") === "true")).toBe(true);
  expect(screen.queryByText(/Every open finding has a class/)).not.toBeInTheDocument();
});


test("unscored findings prevent the empty urgency view claiming all have a class", () => {
  const text = mustFixEmptyMessage({ ...emptySummary, by_must_fix_class: {}, unenriched: 40 } as Parameters<typeof mustFixEmptyMessage>[0], false);
  expect(text).toContain("40 findings await enrichment");
  expect(text).not.toContain("Every open finding has a class");
});
