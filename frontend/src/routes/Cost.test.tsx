import { delay, http, HttpResponse } from "msw";
import { screen, waitFor } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";
import { SCORE_THRESHOLDS } from "../lib/format";

// A representative shape: thousands of cost-bearing resources in the high band or above, of which the API
// returns a bounded page. The headline must be the TOTAL, never the page size —
// the pre-fix page printed the row count of a LIMIT 100 query as the population,
// so it read "100" forever.
function costAtRiskHandler(total = 7000, returned = 2) {
  return http.get("/api/findings/cost-at-risk", () =>
    HttpResponse.json({
      min_score: SCORE_THRESHOLDS.high,
      total,
      returned,
      by_type: { cloud_function: 5500, ec2_instance: 700 },
      by_provider: { gcp: 6000, aws: 1000 },
      cost_bearing_types: ["ec2_instance", "cloud_function"],
      items: [
        { id: "i-1", name: "payments-api", type: "ec2_instance", provider: "aws", region: "eu-west-1", max_score: 95, finding_count: 6 },
        { id: "fn-1", name: "invoice-fn", type: "cloud_function", provider: "gcp", region: "europe-west4", max_score: 90, finding_count: 2 },
      ].slice(0, returned),
    }),
  );
}

function costStatusHandler(collected: boolean, failure = "permission_denied", collectionState = "enabled") {
  return http.get("/api/cost/status", () =>
    HttpResponse.json({
      connectors: collected
        ? [{ connector_id: "c-1", account_id: "1234", account_known: true, outcome: "ok", snapshots_stored: 120, last_collected_at: "2026-08-21T00:00:00Z" }]
        : [{ connector_id: "c-1", account_known: false, outcome: failure, snapshots_stored: 0, attempt_at: "2026-08-21T00:00:00Z" }],
      snapshots_total: collected ? 120 : 0,
      collected,
      required_iam_permission: "ce:GetCostAndUsage",
      collection_state: collectionState,
    }),
  );
}

const connectorsHandler = http.get("/api/connectors", () =>
  HttpResponse.json([{ id: "c-1", name: "aws-prod", type: "aws", enabled: true }]),
);

const notCollectedSpend = {
  kind: "actual",
  source: "AWS Cost Explorer (GetCostAndUsage)",
  basis: "AWS Cost Explorer AmortizedCost, USD: credits, refunds and tax are excluded.",
  currency: "USD",
  collected: false,
  totals_complete: false,
  partial_reason: "no spend is stored; some connectors have no stored spend",
  window_days: 30,
  accounts_billed: 0,
  connectors_total: 1,
  connectors_reporting: 0,
  connectors_not_priced: 1,
  connectors_stale: 0,
  daily: [],
  services: [],
  accounts: [],
  connectors: [{ connector_id: "c-1", name: "aws-prod", account_known: false, outcome: "permission_denied", priced: false, accounts: 0 }],
  week: { known: false, reason: "no spend is stored", last_7d_usd: 0, prior_7d_usd: 0 },
};

const noSavings = {
  kind: "estimated",
  source: "inventory",
  pricing_basis: "AWS on-demand list prices for us-east-1 (USD)",
  currency: "USD",
  period: "month",
  monthly_usd: 0,
  monthly_is_floor: false,
  priced: 0,
  not_priced: 0,
  stale: 0,
  truncated: false,
  read_limit: 500,
  unread_types: [],
  sort: "saving_desc",
  group_by: "category",
  items_total: 0,
  matched_monthly_usd: 0,
  matched_monthly_is_floor: false,
  groups: [],
  items: [],
};

// useCost registers a test's handlers ahead of the page's other reads, which
// default to "nothing collected": earlier handlers in one call win.
function useCost(...handlers: Parameters<typeof server.use>) {
  server.use(
    ...handlers,
    http.get("/api/cost/summary", () => HttpResponse.json(notCollectedSpend)),
    http.get("/api/cost/opportunities", () => HttpResponse.json(noSavings)),
    http.get("/api/cost/anomalies", () => HttpResponse.json({ items: [], collection_known: true, uncovered_connectors: [] })),
  );
}

function day(i: number) {
  return `2026-12-${String(i + 1).padStart(2, "0")}`;
}

const collectedSpend = {
  ...notCollectedSpend,
  collected: true,
  partial_reason: "some connectors have no stored spend",
  window_start: day(0),
  window_end: day(29),
  last_collected_at: "2026-12-30T10:00:00Z",
  total_usd: 1234.5,
  accounts_billed: 1,
  connectors_total: 2,
  connectors_reporting: 1,
  connectors_not_priced: 1,
  daily: Array.from({ length: 30 }, (_, i) => ({
    date: day(i),
    cost_usd: i === 10 ? 0 : 41.15,
    accounts_reporting: i === 10 ? 0 : 1,
    provisional: i === 29,
  })),
  services: [{ service: "Amazon Simple Storage Service", cost_usd: 1000, last_7d_usd: 0, prior_7d_usd: 0 }],
  accounts: [{ account_id: "123456789012", account_known: true, cost_usd: 1234.5, days_reported: 29, latest_date: day(29), connector_ids: ["c-1"] }],
  connectors: [
    { connector_id: "c-1", name: "aws-prod", account_id: "123456789012", account_known: true, outcome: "ok", priced: true, accounts: 1, latest_date: day(29) },
    { connector_id: "c-2", name: "aws-sandbox", account_known: false, outcome: "permission_denied", priced: false, accounts: 0 },
  ],
  week: { known: false, reason: "the accounts reporting changed during these two weeks", last_7d_usd: 0, prior_7d_usd: 0 },
};

test("the at-risk headline is the server-side total, not the page size", async () => {
  useCost(meHandler("viewer"), costAtRiskHandler(), costStatusHandler(false), connectorsHandler);

  renderApp("/investigate/cost");

  // 7,000 — not "2" (the rows returned) and not "100" (the old limit clamp).
  expect(await screen.findByText("7,000")).toBeInTheDocument();
  // "100" was the old limit clamp masquerading as a count; nothing on the page
  // may print it as a population figure.
  expect(screen.queryByText("100")).not.toBeInTheDocument();

  // Provider chip counts come from by_provider, not from the sliced chip array.
  await waitFor(() => {
    expect(screen.getByText(`6,000 billed resources at score ≥ ${SCORE_THRESHOLDS.high}`, { exact: false })).toBeInTheDocument();
  });
  expect(screen.getByText(`1,000 billed resources at score ≥ ${SCORE_THRESHOLDS.high}`, { exact: false })).toBeInTheDocument();

  // The composition is published, so the number is auditable.
  expect(screen.getByText("cloud_function")).toBeInTheDocument();
  expect(screen.getByText("5,500")).toBeInTheDocument();
});

// 21 rows returned for one provider draw 12 chips: the section says it shows
// the 12 it draws, as the provider card below it does, never the 21.
test("the at-risk section says how many it shows, the chips it draws", async () => {
  const items = Array.from({ length: 21 }, (_, i) => ({
    id: `i-${i}`, name: `host-${i}`, type: "ec2_instance", provider: "aws", region: "eu-west-1", max_score: 95 - i, finding_count: 1,
  }));
  useCost(meHandler("viewer"), costStatusHandler(false), connectorsHandler,
    http.get("/api/findings/cost-at-risk", () => HttpResponse.json({
      min_score: SCORE_THRESHOLDS.high, total: 21, returned: 21, by_type: { ec2_instance: 21 }, by_provider: { aws: 21 },
      cost_bearing_types: ["ec2_instance"], items,
    })));
  renderApp("/investigate/cost");
  expect(await screen.findByText(/Showing the 12 worst, at most 12 per provider\./)).toBeInTheDocument();
  expect(screen.queryByText(/Showing the 21 worst/)).not.toBeInTheDocument();
  expect(screen.getByText(/· showing 12/)).toBeInTheDocument();
});

test("a permission denial is reported as a denial, never as 'no anomalies'", async () => {
  useCost(meHandler("viewer"), costAtRiskHandler(), costStatusHandler(false), connectorsHandler);

  renderApp("/investigate/cost");

  expect(await screen.findByText("No billing data collected")).toBeInTheDocument();
  expect(screen.getAllByText(/ce:GetCostAndUsage/).length).toBeGreaterThan(0);
  expect(screen.getAllByText(/AWS denied the Cost Explorer call/).length).toBeGreaterThan(0);
  expect(screen.getByRole("link", { name: "Cost Explorer setup guide" })).toHaveAttribute(
    "href",
    "https://docs.vulngraph.ai/iam/cost-explorer-permission/",
  );
  // The old copy claimed health, and the old advice could not be acted on.
  expect(screen.queryByText(/No cost anomalies/)).not.toBeInTheDocument();
  expect(screen.queryByText(/Run a CSPM scan/)).not.toBeInTheDocument();
});

// The live failure: every connector failed AssumeRole, while the headline
// blamed a missing IAM permission. The headline names the recorded cause.
test("a credential failure is headlined as a credential failure, not a missing permission", async () => {
  useCost(meHandler("viewer"), costAtRiskHandler(), costStatusHandler(false, "credential_error"), connectorsHandler);

  renderApp("/investigate/cost");

  expect(await screen.findByText("No billing data collected")).toBeInTheDocument();
  expect(screen.getByText(/Cost Explorer was never called: the connector's AWS credentials could not be obtained/)).toBeInTheDocument();
  expect(screen.queryByText(/missing IAM permission/)).not.toBeInTheDocument();
  expect(screen.queryByText(/AWS denied the Cost Explorer call/)).not.toBeInTheDocument();
});

// A switched-off worker is named as the cause, instead of promising a run
// every 6 hours that will never come.
test("switched-off collection says so", async () => {
  useCost(
    meHandler("viewer"),
    costAtRiskHandler(),
    http.get("/api/cost/status", () =>
      HttpResponse.json({
        connectors: [],
        snapshots_total: 0,
        collected: false,
        required_iam_permission: "ce:GetCostAndUsage",
        collection_state: "disabled",
      }),
    ),
    connectorsHandler,
  );

  renderApp("/investigate/cost");

  expect(await screen.findByText("Cost collection is switched off")).toBeInTheDocument();
  expect(screen.queryByText(/No collection attempt has been recorded yet/)).not.toBeInTheDocument();
});

// One connector collecting must not hide another's failure.
test("a failing connector is shown even when others have billing data", async () => {
  useCost(
    meHandler("viewer"),
    costAtRiskHandler(),
    http.get("/api/cost/status", () =>
      HttpResponse.json({
        connectors: [
          { connector_id: "c-1", account_id: "1234", account_known: true, outcome: "ok", snapshots_stored: 120 },
          { connector_id: "c-2", account_known: false, outcome: "credential_error", snapshots_stored: 0 },
        ],
        snapshots_total: 120,
        collected: true,
        required_iam_permission: "ce:GetCostAndUsage",
        collection_state: "enabled",
      }),
    ),
    http.get("/api/cost/anomalies", () => HttpResponse.json({ items: [], collection_known: true, uncovered_connectors: [] })),
    connectorsHandler,
  );

  renderApp("/investigate/cost");

  expect(await screen.findByText("Some connectors are not collecting")).toBeInTheDocument();
  expect(screen.getAllByText(/AWS credentials could not be obtained/).length).toBeGreaterThan(0);
});

test("the dead waste estimator and the stale-asset tautology are gone", async () => {
  useCost(meHandler("viewer"), costAtRiskHandler(), costStatusHandler(true), connectorsHandler);

  renderApp("/investigate/cost");

  await screen.findByText("7,000");
  // No check emits the check_ids the price table matched, so the tile could
  // only ever render "—" over a false advice string.
  expect(screen.queryByText("Estimated monthly waste")).not.toBeInTheDocument();
  // The stale filter was applied to a set selected because it HAS findings.
  expect(screen.queryByText("All assets recently seen")).not.toBeInTheDocument();
  expect(screen.queryByText("Stale assets")).not.toBeInTheDocument();
});

test("an empty billed-risk population reads as zero, and a failure reads as a failure", async () => {
  useCost(
    meHandler("viewer"),
    http.get("/api/findings/cost-at-risk", () =>
      HttpResponse.json({
        min_score: SCORE_THRESHOLDS.high, total: 0, returned: 0, by_type: {}, by_provider: {},
        cost_bearing_types: ["ec2_instance"], items: [],
      }),
    ),
    costStatusHandler(true),
    connectorsHandler,
  );

  renderApp("/investigate/cost");

  expect(
    await screen.findByText(`No billed resource currently carries a finding at score ≥ ${SCORE_THRESHOLDS.high}`, { exact: false }),
  ).toBeInTheDocument();
});

test("a failed rollup says so instead of showing a clean zero", async () => {
  useCost(
    meHandler("viewer"),
    http.get("/api/findings/cost-at-risk", () => HttpResponse.json({ error: "boom" }, { status: 500 })),
    costStatusHandler(true),
    connectorsHandler,
  );

  renderApp("/investigate/cost");

  expect((await screen.findAllByText(/rollup (query )?failed/)).length).toBeGreaterThan(0);
  expect(screen.getAllByText("unknown").length).toBeGreaterThan(0);
});

test("old anomalies do not make failed collection look clean", async () => {
  useCost(
    meHandler("viewer"), costAtRiskHandler(), costStatusHandler(true), connectorsHandler,
    http.get("/api/cost/summary", () => HttpResponse.json({ ...collectedSpend, connectors_not_priced: 0 })),
    http.get("/api/cost/anomalies", () => HttpResponse.json({ items: [], collection_known: false, uncovered_connectors: ["c-1"] })),
  );
  renderApp("/investigate/cost");
  expect(await screen.findByText(/Anomaly collection is unknown for: aws-prod/)).toBeInTheDocument();
  expect(screen.getByText(/Anomalies are unknown for connectors without current billing collection/)).toBeInTheDocument();
  expect(screen.queryByText(/Billing data is being collected and no service/)).not.toBeInTheDocument();
});

test("billed spend is labelled actual, with its source, period and unpriced accounts", async () => {
  useCost(
    meHandler("viewer"),
    costAtRiskHandler(),
    costStatusHandler(true),
    http.get("/api/cost/summary", () => HttpResponse.json(collectedSpend)),
    http.get("/api/connectors", () =>
      HttpResponse.json([
        { id: "c-1", name: "aws-prod", type: "aws", enabled: true },
        { id: "c-2", name: "aws-sandbox", type: "aws", enabled: true },
      ]),
    ),
  );

  renderApp("/investigate/cost");

  // The headline total, and the only account's row in the account breakdown.
  expect(await screen.findAllByText("$1,235")).toHaveLength(2);
  expect(screen.getAllByText("actual").length).toBeGreaterThan(0);
  // The coverage count is the server's, as MCP reads it: enabled AWS
  // connectors, not the browser's connector list.
  expect(screen.getByText(/1 AWS account · 1 of 2 connectors reporting · 1 not priced/)).toBeInTheDocument();
  expect(screen.getByText("Incomplete total: some connectors have no stored spend.")).toBeInTheDocument();
  expect(screen.getByText(/amortized; credits, refunds and tax excluded/)).toBeInTheDocument();
  expect(screen.getByText("123456789012")).toBeInTheDocument();
  expect(screen.getByText(/AWS Cost Explorer · collected/)).toBeInTheDocument();
  // The account that stored nothing is listed as not priced, never as $0.
  expect(screen.getByText("aws-sandbox")).toBeInTheDocument();
  expect(screen.getAllByText("not priced").length).toBeGreaterThan(0);
  expect(screen.queryByText("$0")).not.toBeInTheDocument();
  // A week across a coverage change is not compared.
  expect(screen.getByText(/Not comparable: the accounts reporting changed/)).toBeInTheDocument();
  expect(screen.getByText("Amazon Simple Storage Service")).toBeInTheDocument();
});

// The headline read "9 of 9 connectors reporting" while one connector's last
// collection had failed to store; the server now counts it as stale.
test("a connector whose last collection failed is not counted as reporting", async () => {
  useCost(
    meHandler("viewer"),
    costAtRiskHandler(),
    costStatusHandler(true),
    http.get("/api/cost/summary", () =>
      HttpResponse.json({ ...collectedSpend, connectors_reporting: 0, connectors_not_priced: 1, connectors_stale: 1 }),
    ),
    connectorsHandler,
  );
  renderApp("/investigate/cost");
  expect(
    await screen.findByText(/0 of 2 connectors reporting · 1 not priced · 1 latest collection did not complete, showing older spend/),
  ).toBeInTheDocument();
});

test("no stored spend reads as unknown, never as $0", async () => {
  useCost(meHandler("viewer"), costAtRiskHandler(), costStatusHandler(false), connectorsHandler);

  renderApp("/investigate/cost");

  expect(await screen.findByText(/No spend is stored for any AWS account. See billing collection/)).toBeInTheDocument();
  expect(screen.getAllByText("unknown").length).toBeGreaterThan(0);
  expect(screen.queryByText("$0")).not.toBeInTheDocument();
});

test("savings are labelled estimated, ranked with dollars, and an unpriced item says why", async () => {
  useCost(
    meHandler("viewer"),
    costAtRiskHandler(),
    costStatusHandler(true),
    connectorsHandler,
    http.get("/api/cost/opportunities", () =>
      HttpResponse.json({
        ...noSavings,
        monthly_usd: 11.65,
        monthly_is_floor: true,
        priced: 2,
        not_priced: 1,
        items_total: 2,
        matched_monthly_usd: 8,
        matched_monthly_is_floor: true,
        groups: [{ key: "hygiene", count: 2, priced: 1, not_priced: 1, monthly_usd: 8, monthly_is_floor: true }],
        items: [
          {
            asset_id: "vol-1", asset_path: "/investigate/assets/vol-1", name: "scratch-disk", type: "ebs_volume", region: "eu-west-1",
            account_id: "1234", reason: "unattached_volume", category: "hygiene", evidence: "EBS volume state is available (attached to no instance), 100 GB gp3",
            action: "Attach it if it is still needed; otherwise snapshot it if the data matters, then delete the volume.",
            priced: true, monthly_usd: 8, price_basis: "100 GB x $0.080 per GB-month (gp3 storage)",
            owner: "payments", owner_known: true, environment: "staging",
          },
          {
            asset_id: "vol-2", asset_path: "/investigate/assets/vol-2", name: "old-disk", type: "ebs_volume", region: "eu-west-1",
            account_id: "1234", reason: "unattached_volume", category: "hygiene", evidence: "EBS volume state is available (attached to no instance), 50 GB",
            action: "Attach it if it is still needed.", priced: false,
            not_priced_reason: "the volume type was not collected yet (it is read from the next sync)",
            owner_known: false, environment: "unknown",
          },
        ],
      }),
    ),
  );

  renderApp("/investigate/cost");

  // An unpriced item makes the total a floor, and it says so.
  expect((await screen.findAllByText("≥ $11.65/mo")).length).toBeGreaterThan(0);
  expect(screen.getAllByText("estimated").length).toBeGreaterThan(0);
  expect(screen.getByText("3 idle · 2 priced · 1 not priced")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "scratch-disk" })).toHaveAttribute("href", "/investigate/assets/vol-1");
  expect(screen.getByText(/the volume type was not collected yet/)).toBeInTheDocument();
  expect(screen.getByText(/owner payments · env staging/)).toBeInTheDocument();
});

// The page once filtered at the band (61) while MCP used the endpoint default
// (60). Both now read the server default, and the page prints what it was given.
test("the at-risk floor is the server's, as MCP reads it", async () => {
  let asked = "";
  useCost(
    meHandler("viewer"),
    http.get("/api/findings/cost-at-risk", ({ request }) => {
      asked = new URL(request.url).search;
      return HttpResponse.json({
        min_score: 61, total: 3, returned: 0, by_type: { ec2_instance: 3 }, by_provider: { aws: 3 },
        cost_bearing_types: ["ec2_instance"], items: [],
      });
    }),
    costStatusHandler(true),
    connectorsHandler,
  );

  renderApp("/investigate/cost");

  expect((await screen.findAllByText(/finding scoring ≥ 61/)).length).toBeGreaterThan(0);
  expect(asked).not.toContain("min_score");
});

test("a savings total that cannot be given reads unknown, with the reason", async () => {
  useCost(
    meHandler("viewer"),
    costAtRiskHandler(),
    costStatusHandler(true),
    connectorsHandler,
    http.get("/api/cost/opportunities", () =>
      HttpResponse.json({ ...noSavings, monthly_usd: undefined, matched_monthly_usd: undefined, monthly_is_floor: true, matched_monthly_is_floor: true, stale: 4, unread_types: ["ebs_volume", "elastic_ip"] }),
    ),
  );

  renderApp("/investigate/cost");

  expect(await screen.findByText(/Not collected recently: ebs_volume, elastic_ip/)).toBeInTheDocument();
  expect(screen.getAllByText("unknown").length).toBeGreaterThan(0);
  expect(screen.getByText(/4 more idle resources were last seen over 48 hours ago/)).toBeInTheDocument();
  expect(screen.queryByText("$0.00/mo")).not.toBeInTheDocument();
});

// Each card reads its own query: savings still loading must not borrow the
// spend card's state, or show a total it does not have yet.
test("a section still loading says so, whatever the others hold", async () => {
  useCost(
    meHandler("viewer"),
    costAtRiskHandler(),
    costStatusHandler(true),
    connectorsHandler,
    http.get("/api/cost/summary", () => HttpResponse.json(collectedSpend)),
    http.get("/api/cost/opportunities", async () => {
      await delay("infinite");
      return HttpResponse.json(noSavings);
    }),
  );

  renderApp("/investigate/cost");

  // The headline total, and the only account's row in the account breakdown.
  expect(await screen.findAllByText("$1,235")).toHaveLength(2);
  expect(screen.getAllByText("Loading savings…").length).toBeGreaterThan(0);
  expect(screen.queryByText(/\/mo$/)).not.toBeInTheDocument();
});

test("the headline and default savings explorer share one opportunities read", async () => {
  const paths: string[] = [];
  useCost(http.get("/api/cost/opportunities", ({ request }) => {
    paths.push(new URL(request.url).search);
    return HttpResponse.json(noSavings);
  }), meHandler(), costAtRiskHandler(), costStatusHandler(false), connectorsHandler);
  renderApp("/investigate/cost");
  await waitFor(() => expect(paths).toHaveLength(1));
  expect(paths[0]).toBe("?sort=saving_desc&group_by=category&limit=50");
  expect(await screen.findByText("Group by")).toBeInTheDocument();
  expect(paths).toHaveLength(1);
});
