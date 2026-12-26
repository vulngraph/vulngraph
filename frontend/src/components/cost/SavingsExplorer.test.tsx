import { http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../../test/setup";
import { meHandler } from "../../test/handlers";
import { renderApp } from "../../test/render";

// The savings list at scale: grouped totals from the server, pages of items,
// and every count or total that may be short stated as a floor.

function item(i: number, account: string) {
  return {
    asset_id: `vol-${i}`, asset_path: `/investigate/assets/vol-${i}`, name: `disk-${i}`, type: "ebs_volume", region: "eu-west-1",
    account_id: account, reason: "unattached_volume", category: "hygiene", evidence: "EBS volume state is available",
    action: "Delete it if unused.", priced: true, monthly_usd: 1000 - i, price_basis: "list price",
    owner_known: false, environment: "unknown",
  };
}

const base = {
  kind: "estimated", source: "inventory", pricing_basis: "AWS on-demand list prices for us-east-1 (USD)", currency: "USD",
  period: "month", monthly_usd: 4000, monthly_is_floor: true, priced: 500, not_priced: 0, stale: 0, truncated: true,
  read_limit: 500, unread_types: [], sort: "saving_desc", matched_monthly_is_floor: true,
};

// requests records every savings read's query string, in order.
function savingsHandler(requests: URLSearchParams[]) {
  return http.get("/api/cost/opportunities", ({ request }) => {
    const p = new URL(request.url).searchParams;
    requests.push(p);
    const account = p.get("account_id");
    const all = Array.from({ length: account ? 3 : 120 }, (_, i) => item(i, account ?? (i % 2 ? "222222222222" : "111111111111")));
    const offset = Number(p.get("cursor") ?? 0);
    const limit = Number(p.get("limit") ?? all.length);
    const page = all.slice(offset, offset + limit);
    const next = offset + page.length < all.length ? String(offset + page.length) : undefined;
    const groups =
      p.get("group_by") === "account"
        ? [
            { key: "111111111111", count: 60, priced: 60, not_priced: 0, monthly_usd: 2500, monthly_is_floor: true },
            { key: "unknown", count: 1, priced: 0, not_priced: 1, monthly_is_floor: true },
          ]
        : [{ key: "hygiene", count: all.length, priced: all.length, not_priced: 0, monthly_usd: 4000, monthly_is_floor: true }];
    return HttpResponse.json({
      ...base, group_by: p.get("group_by") ?? undefined, items_total: all.length,
      matched_monthly_usd: account ? 300 : 4000, groups, next_cursor: next, items: page,
    });
  });
}

function setup(requests: URLSearchParams[]) {
  server.use(
    meHandler("viewer"),
    savingsHandler(requests),
    http.get("/api/cost/summary", () => HttpResponse.json({ collected: false, daily: [], services: [], accounts: [], connectors: [], week: { known: false, last_7d_usd: 0, prior_7d_usd: 0 } })),
    http.get("/api/cost/status", () => HttpResponse.json({ connectors: [], snapshots_total: 0, collected: false, required_iam_permission: "ce:GetCostAndUsage", collection_state: "enabled" })),
    http.get("/api/findings/cost-at-risk", () => HttpResponse.json({ min_score: 61, total: 0, returned: 0, by_type: {}, by_provider: {}, cost_bearing_types: [], items: [] })),
    http.get("/api/connectors", () => HttpResponse.json([])),
  );
  renderApp("/investigate/cost");
}

const pageReads = (rs: URLSearchParams[]) => rs.filter((p) => p.get("limit") === "50");

test("a truncated read states counts and totals as floors, grouped by category, a page at a time", async () => {
  const requests: URLSearchParams[] = [];
  setup(requests);

  expect(await screen.findByText(/Hygiene: orphaned or forgotten/)).toBeInTheDocument();
  expect(screen.getAllByText("at least 120").length).toBeGreaterThan(0);
  expect(screen.getAllByText("≥ $4,000/mo").length).toBeGreaterThan(0);
  expect(screen.getByText(/every count and total here is a floor/)).toBeInTheDocument();
  expect(screen.getAllByRole("link", { name: /^disk-/ })).toHaveLength(50);
  expect(pageReads(requests)[0].get("group_by")).toBe("category");
  expect(pageReads(requests)[0].get("sort")).toBe("saving_desc");

  fireEvent.click(screen.getByRole("button", { name: "Load more" }));
  await waitFor(() => expect(screen.getAllByRole("link", { name: /^disk-/ })).toHaveLength(100));
  expect(pageReads(requests).at(-1)?.get("cursor")).toBe("50");
  expect(screen.getByText(/Showing 100 of at least 120/)).toBeInTheDocument();
});

test("clicking a group filters to it, and the filter chip removes it", async () => {
  const requests: URLSearchParams[] = [];
  setup(requests);

  fireEvent.click(await screen.findByRole("button", { name: "Account" }));
  const groupButton = await screen.findByRole("button", { name: "111111111111" });
  // A group with no value cannot be filtered to, and a group with nothing priced has no figure.
  const unknownRow = screen.getByText("account unknown").closest("tr") as HTMLElement;
  expect(within(unknownRow).getByText("unknown")).toBeInTheDocument();
  expect(within(unknownRow).queryByRole("button")).not.toBeInTheDocument();

  fireEvent.click(groupButton);
  await waitFor(() => expect(pageReads(requests).at(-1)?.get("account_id")).toBe("111111111111"));
  expect(await screen.findByText(/of ≥ \$4,000\/mo in all/)).toBeInTheDocument();

  expect(screen.getAllByRole("link", { name: /^disk-/ })).toHaveLength(3);

  // Back to the unfiltered list (served from the cache it was first read into).
  fireEvent.click(screen.getByRole("button", { name: "Remove account filter" }));
  await waitFor(() => expect(screen.getAllByRole("link", { name: /^disk-/ })).toHaveLength(50));
  expect(screen.queryByRole("button", { name: "Remove account filter" })).not.toBeInTheDocument();
});

test("sorting asks the server, and the export reads every match in one page", async () => {
  const requests: URLSearchParams[] = [];
  setup(requests);
  await screen.findByText(/Hygiene: orphaned or forgotten/);

  fireEvent.change(screen.getByLabelText("Sort savings"), { target: { value: "saving_asc" } });
  await waitFor(() => expect(pageReads(requests).at(-1)?.get("sort")).toBe("saving_asc"));

  fireEvent.click(screen.getByRole("button", { name: "Export CSV" }));
  await waitFor(() => expect(requests.some((p) => p.get("limit") === "500" && p.get("sort") === "saving_asc")).toBe(true));
});

test("an item DNS still points at names the record, its finding and the takeover check's gap; the DNS filter asks the server", async () => {
  const requests: URLSearchParams[] = [];
  const note =
    "DNS still points here: dangling record, subdomain takeover risk once this resource is released or deleted. Delete or repoint the record first.";
  server.use(
    meHandler("viewer"),
    http.get("/api/cost/opportunities", ({ request }) => {
      const p = new URL(request.url).searchParams;
      requests.push(p);
      const eip = {
        ...item(1, "111111111111"), asset_id: "eip-1", name: "eip-1", type: "elastic_ip", reason: "unassociated_ip",
        dns_known: true, dns_findings_known: true, dns_records_truncated: false, dns_note: note,
        dns_records: [{
          record_id: "Z1/A/www.example.com", record_path: "/investigate/assets/Z1%2FA%2Fwww.example.com", name: "www.example.com",
          record_type: "A", matched_value: "203.0.113.10", finding_id: "f-1", finding_path: "/investigate/findings/f-1", check_id: "dns-cname-takeover-risk",
        }],
      };
      const unknown = {
        ...item(2, "111111111111"), asset_id: "lb-2", name: "lb-2", type: "load_balancer", reason: "idle_load_balancer",
        dns_known: false, dns_findings_known: false, dns_records_truncated: false, dns_records: [],
        dns_unknown_reason: "no current correlation sweep stands behind the DNS links",
        dns_note: "Whether DNS still points here is unknown: no current correlation sweep stands behind the DNS links.",
      };
      const items = p.get("dns_dangling") === "true" ? [eip] : [eip, unknown];
      return HttpResponse.json({ ...base, truncated: false, items_total: items.length, matched_monthly_usd: 10, groups: [], items });
    }),
    http.get("/api/cost/summary", () => HttpResponse.json({ collected: false, daily: [], services: [], accounts: [], connectors: [], week: { known: false, last_7d_usd: 0, prior_7d_usd: 0 } })),
    http.get("/api/cost/status", () => HttpResponse.json({ connectors: [], snapshots_total: 0, collected: false, required_iam_permission: "ce:GetCostAndUsage", collection_state: "enabled" })),
    http.get("/api/findings/cost-at-risk", () => HttpResponse.json({ min_score: 61, total: 0, returned: 0, by_type: {}, by_provider: {}, cost_bearing_types: [], items: [] })),
    http.get("/api/connectors", () => HttpResponse.json([])),
  );
  renderApp("/investigate/cost");

  expect(await screen.findByText(note)).toBeInTheDocument();
  expect(screen.getByText("Unassociated Elastic IP")).toBeInTheDocument();
  expect(screen.getByText("Load balancer with no targets")).toBeInTheDocument();
  expect(screen.getByRole("link", { name: "www.example.com" }).getAttribute("href")).toBe("/investigate/assets/Z1%2FA%2Fwww.example.com");
  expect(screen.getByRole("link", { name: /takeover finding/ }).getAttribute("href")).toBe("/investigate/findings/f-1");
  expect(screen.getByText(/Whether DNS still points here is unknown/)).toBeInTheDocument();

  // The negative is bounded by what was collected: a record in a zone Vulngraph does not read is not seen.
  expect(screen.getByRole("option", { name: "No record in the collected DNS zones points here" })).toBeInTheDocument();
  expect(screen.queryByRole("option", { name: "No DNS record points here" })).not.toBeInTheDocument();

  fireEvent.change(screen.getByLabelText("DNS filter"), { target: { value: "true" } });
  await waitFor(() => expect(requests.at(-1)?.get("dns_dangling")).toBe("true"));
  await waitFor(() => expect(screen.queryByRole("link", { name: "lb-2" })).not.toBeInTheDocument());
  expect(screen.getByRole("button", { name: "Remove DNS still points here filter" })).toBeInTheDocument();
});
