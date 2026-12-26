import { http, HttpResponse } from "msw";
import { screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";

const thresholds = { min_daily_usd: 20, spike_multiple: 3, min_baseline_days: 7, eval_days: 2, instance_classes: ["p", "g"], allowed_regions: [] };

function security(body: Record<string, unknown>) {
  return http.get("/api/cost/security-anomalies", () =>
    HttpResponse.json({
      finding_source: "aws_cost_anomaly",
      required_iam_permission: "ce:GetCostAndUsage",
      not_covered: ["Sustained high CPU on one instance is not covered."],
      thresholds,
      accounts_evaluated: 0,
      org_regions: [],
      connectors: [],
      accounts: [],
      anomalies: [],
      ...body,
    }),
  );
}

// The Cost page's other reads, answered empty: this file tests only the
// security spend section.
function useCostPage(...handlers: Parameters<typeof server.use>) {
  server.use(
    meHandler("viewer"),
    ...handlers,
    http.get("/api/cost/status", () =>
      HttpResponse.json({ connectors: [], snapshots_total: 0, collected: false, required_iam_permission: "ce:GetCostAndUsage", collection_state: "enabled" }),
    ),
    http.get("/api/cost/summary", () =>
      HttpResponse.json({
        kind: "actual", source: "AWS Cost Explorer", basis: "AmortizedCost", currency: "USD", collected: false, window_days: 30,
        accounts_billed: 0, connectors_total: 0, connectors_reporting: 0, connectors_not_priced: 0, connectors_stale: 0, daily: [], services: [], accounts: [], connectors: [],
        week: { known: false, reason: "no spend is stored", last_7d_usd: 0, prior_7d_usd: 0 },
      }),
    ),
    http.get("/api/cost/opportunities", () =>
      HttpResponse.json({
        kind: "estimated", source: "inventory", pricing_basis: "list", currency: "USD", period: "month", monthly_usd: 0, monthly_is_floor: false,
        priced: 0, not_priced: 0, stale: 0, truncated: false, read_limit: 500, unread_types: [], sort: "saving_desc",
        items_total: 0, matched_monthly_usd: 0, matched_monthly_is_floor: false, groups: [], items: [],
      }),
    ),
    http.get("/api/findings/cost-at-risk", () => HttpResponse.json({ min_score: 61, total: 0, returned: 0, by_type: {}, by_provider: {}, cost_bearing_types: [], items: [] })),
    http.get("/api/connectors", () => HttpResponse.json([])),
  );
}

test("a refused usage query reads as not enabled, never as nothing found", async () => {
  useCostPage(
    security({
      status: "not_enabled",
      reason: "not enabled: missing permission ce:GetCostAndUsage",
      connectors: [{ connector_id: "c-1", name: "aws-prod", status: "not_enabled", reason: "not enabled: missing permission ce:GetCostAndUsage" }],
    }),
  );
  renderApp("/investigate/cost");
  expect(await screen.findByText(/Status: not enabled/)).toBeInTheDocument();
  expect(screen.getByText("aws-prod: not enabled: missing permission ce:GetCostAndUsage")).toBeInTheDocument();
  expect(screen.queryByText("No spend matched the rules.")).not.toBeInTheDocument();
});

test("anomalies show amount, baseline and date, and link to their findings", async () => {
  useCostPage(
    security({
      status: "evaluated",
      accounts_evaluated: 1,
      anomalies: [
        {
          rule: "bedrock_no_baseline", threat: "llmjacking", family: "bedrock", account_id: "111111111111", region: "us-west-2", region_known: true,
          usage_types: ["USW2-MP:USW2_InputTokenCount-Units"], reason: "$400.00 of Amazon Bedrock spend in us-west-2 on 2026-12-26",
          amount_usd: 400, usage_qty: 1, baseline_known: false, baseline_days: 28, baseline_start: "2026-11-27", baseline_end: "2026-12-24",
          observed_date: "2026-12-26", eval_start: "2026-12-25", eval_end: "2026-12-26", provisional: true,
        },
      ],
    }),
  );
  renderApp("/investigate/cost");
  expect(await screen.findByText(/· no baseline —/)).toBeInTheDocument();
  expect(screen.getByText(/\$400\.00 on 2026-12-26 \(provisional\)/)).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "Open them as findings" }).getAttribute("href")).toContain("source=aws_cost_anomaly");
});

test("an evaluated empty list says nothing matched", async () => {
  useCostPage(security({ status: "evaluated", accounts_evaluated: 3 }));
  renderApp("/investigate/cost");
  expect(await screen.findByText("No spend matched the rules.")).toBeInTheDocument();
});

test("unusual-region rules that could not run say why", async () => {
  useCostPage(
    security({
      status: "partial",
      region_rules: { status: "unknown", reason: "unusual-region rules not run: the usage of member has not been read, so no region can be called unused" },
    }),
  );
  renderApp("/investigate/cost");
  expect(await screen.findByText(/unusual-region rules not run: the usage of member/)).toBeInTheDocument();
});

test("a failed read is an error, not a clean result", async () => {
  useCostPage(http.get("/api/cost/security-anomalies", () => HttpResponse.json({ detail: "down" }, { status: 500 })));
  renderApp("/investigate/cost");
  expect(await screen.findByText(/Security spend anomalies are unavailable/)).toBeInTheDocument();
});
