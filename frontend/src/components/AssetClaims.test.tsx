import { http, HttpResponse } from "msw";
import { screen, waitFor } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";

const claim = (id: string, relation: string, value: object, extra: object = {}) => ({
  id, subject_kind: "asset", subject_id: "a-1", body: "", author: "alice", author_kind: "person",
  status: "confirmed", created_at: "2026-12-01T00:00:00Z", expires_at: "2027-06-01T00:00:00Z",
  confirmed_by: "alice", confirmed_at: null, relation, value, audience: [], verify_by: "2027-03-01T00:00:00Z", ...extra,
});

test("asset page shows its claims with use and check state", async () => {
  const requests: URL[] = [];
  const rows: Record<string, unknown[]> = {
    deploys_from: [claim("c1", "deploys_from", { repo: "acme/infra" }, { use: "verify_first", check: { state: "contradicted", checked_at: "2026-12-14T00:00:00Z", changed_at: "2026-12-14T00:00:00Z" } })],
    accountable_team: [claim("c2", "accountable_team", { team: "platform" }, { use: "answer", check: { state: "fresh", checked_at: new Date(Date.now() - 2 * 3600_000).toISOString(), changed_at: null } })],
    reviewers: [claim("c3", "reviewers", { teams: ["sec"] }, { use: "withheld", check: { state: "unknown", checked_at: "2026-12-14T00:00:00Z", changed_at: null } })],
  };
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/a-1", () => HttpResponse.json({ id: "a-1", name: "web-1", type: "ec2_instance", provider: "aws", region: "eu-west-1", graph_base_score: 10, risk_known: true, finding_count: 0, max_score: 0, environment: "prod", environment_source: "tag:env", last_seen: "2026-06-10T00:00:00Z" })),
    http.get("/api/assets/a-1/blast-radius", () => HttpResponse.json({ seed_id: "a-1", max_depth: 2, reachable: 0, truncated: false, sentinels: [], assets: [], edges: [] })),
    http.get("/api/assets/a-1/changes", () => HttpResponse.json({ changes: [], complete: true, truncated: false })),
    http.get("/api/assets/a-1/package-findings", () => HttpResponse.json({ asset_id: "a-1", asset_type: "ec2_instance", packages_count: 0, packages_truncated: false, inventory_known: true, cve_matchable: true, count_at_least: false, lower_bound_reasons: [], total: 0, by_severity: {}, known_exploited_count: 0, kev_known: true, kev_refreshed_at: null, top_suppressed_count: 0, suppressed_known: true, unscored_count: 0, max_score: 0, top: [] })),
    http.get("/api/notes", ({ request }) => {
      const u = new URL(request.url);
      requests.push(u);
      return HttpResponse.json(u.searchParams.get("claims") === "all" ? Object.values(rows).flat() : []);
    }),
  );
  renderApp("/investigate/assets/a-1");
  expect(await screen.findByText("acme/infra")).toBeInTheDocument();
  await waitFor(() => expect(requests.some((u) => u.searchParams.get("claims") === null)).toBe(true));
  expect(requests.map((u) => [u.searchParams.get("subject_kind"), u.searchParams.get("subject_id"), u.searchParams.get("claims")])).toEqual(
    expect.arrayContaining([["asset", "a-1", null], ["asset", "a-1", "all"]]),
  );
  for (const u of requests) {
    expect(u.searchParams.get("subject_kind")).toBe("asset");
    expect(u.searchParams.get("subject_id")).toBe("a-1");
    expect([null, "all"]).toContain(u.searchParams.get("claims"));
  }
  expect(screen.getByText(/evidence contradicts this — verify first/)).toBeInTheDocument();
  expect(screen.getByText(/verified 2h ago/)).toBeInTheDocument();
  expect(screen.getByText(/cannot be verified/)).toBeInTheDocument();
  expect(screen.getByText(/use: verify first/)).toBeInTheDocument();
  expect(screen.getByRole("link", { name: /Knowledge & Skills settings/ })).toHaveAttribute("href", "/settings?sub=knowledge");
});
