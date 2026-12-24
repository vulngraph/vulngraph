import { http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";

const summary = {
  total: 3,
  by_provider: { aws: 2, github: 1 },
  by_type: { ec2_instance: 2, github_repo: 1 },
};
const ec2 = { id: "i-1", name: "web", type: "ec2_instance", provider: "aws", region: "eu-west-1", public_ip: "203.0.113.3", account_id: "123456789012", graph_base_score: 0, risk_known: true, finding_count: 4, max_score: 86, risk_band: "page", last_seen: "2026-06-14T00:00:00Z" };
const repo = { id: "org/app", name: "app", type: "github_repo", provider: "github", region: "global", graph_base_score: 0, risk_known: true, finding_count: 0, max_score: 0, last_seen: "2026-06-14T00:00:00Z" };

test("filters assets by provider via the summary chips", async () => {
  const seen: string[] = [];
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/summary", () => HttpResponse.json(summary)),
    http.get("/api/assets", ({ request }) => {
      const p = new URL(request.url).searchParams.get("provider") ?? "";
      seen.push(p);
      const items = p === "github" ? [repo] : p === "aws" ? [ec2] : [ec2, repo];
      return HttpResponse.json({ items, next_cursor: "" });
    }),
  );

  renderApp("/investigate/assets");

  // Both assets show initially; provider chips render with counts.
  expect(await screen.findByText("web")).toBeInTheDocument();
  expect(await screen.findByText("app")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "github (1)" })).toBeInTheDocument();
  // The network column surfaces the public IP — the whole point of the richer row.
  expect(screen.getByText("203.0.113.3")).toBeInTheDocument();

  // The risk rollup shows on the row: the worst finding score + the count.
  expect(screen.getByText("86")).toBeInTheDocument();

  // Clicking the github chip scopes the list (and the request).
  fireEvent.click(screen.getByRole("button", { name: "github (1)" }));
  await waitFor(() => expect(seen).toContain("github"));
  expect(await screen.findByText("app")).toBeInTheDocument();
});

// The INTERNET badge came from a public IP or domain, so an S3 bucket's
// domain showed it while the asset's detail said not internet-exposed. The
// badge follows the row's exposure claim, the rule the detail uses.
test("the internet badge follows the exposure claim, not an address", async () => {
  const bucket = { ...ec2, id: "b-1", name: "cdc-bucket", type: "s3_bucket", public_ip: undefined, domain: "cdc-bucket.s3.amazonaws.com" };
  const lb = { ...ec2, id: "lb-1", name: "edge-lb", type: "load_balancer", public_ip: undefined, exposure_tier: "confirmed" };
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/summary", () => HttpResponse.json(summary)),
    http.get("/api/assets", () => HttpResponse.json({ items: [bucket, lb], next_cursor: "" })),
  );

  renderApp("/investigate/assets");

  expect(await screen.findByText("cdc-bucket")).toBeInTheDocument();
  expect(screen.getAllByTitle("Internet-exposed (confirmed)")).toHaveLength(1);
  expect(screen.getByText("edge-lb").closest("tr")?.textContent).toMatch(/internet/i);
  expect(screen.getByText("cdc-bucket").closest("tr")?.textContent).not.toMatch(/internet\b/i);
});

// Two DNS records with one name (an A and an AAAA) read as duplicate rows;
// each row names its record type.
test("DNS records with one name show their record type", async () => {
  const rec = (id: string, type: string) => ({ ...ec2, id, name: "*.app.example.com", type: "dns_record", public_ip: undefined, metadata: { type } });
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/summary", () => HttpResponse.json(summary)),
    http.get("/api/assets", () => HttpResponse.json({ items: [rec("r-a", "A"), rec("r-aaaa", "AAAA")], next_cursor: "" })),
  );

  renderApp("/investigate/assets");

  expect(await screen.findAllByText("*.app.example.com")).toHaveLength(2);
  expect(screen.getByText("A")).toBeInTheDocument();
  expect(screen.getByText("AAAA")).toBeInTheDocument();
});

// Sibling workflows share a long prefix, so a phone truncating the name shows
// every row as "ClickHouse/zli…". The name wraps there instead, and the
// lowest band keeps its own name rather than the severity word "low".
test("a row shows the whole name on a phone and the monitor band by name", async () => {
  const wf = {
    ...repo, id: "wf-1", type: "github_workflow", name: "ClickHouse/zlib-ng/.github/workflows/release.yml",
    finding_count: 2, max_score: 24, risk_band: "monitor",
  };
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/summary", () => HttpResponse.json(summary)),
    http.get("/api/assets", () => HttpResponse.json({ items: [wf], next_cursor: "" })),
  );

  renderApp("/investigate/assets");

  const name = await screen.findByText(wf.name);
  expect(name).toHaveClass("max-md:wrap-anywhere", "md:truncate");
  expect(name).not.toHaveClass("truncate");
  expect(screen.getByText("monitor")).toBeInTheDocument();
  expect(screen.queryByText("low")).not.toBeInTheDocument();
  expect(screen.getByText("GitHub workflow")).toBeInTheDocument();
});

// A cursor the server refuses (one cut before an upgrade changed the list
// order) is not resent: the list restarts from its first page.
test("a refused cursor restarts the list instead of resending it", async () => {
  const cursors: string[] = [];
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/summary", () => HttpResponse.json(summary)),
    http.get("/api/assets", ({ request }) => {
      const c = new URL(request.url).searchParams.get("cursor") ?? "";
      cursors.push(c);
      if (c === "old") {
        return HttpResponse.json({ title: "Bad Request", status: 400, detail: "invalid cursor" }, { status: 400 });
      }
      return HttpResponse.json({ items: [ec2], next_cursor: "old" });
    }),
  );

  renderApp("/investigate/assets");

  fireEvent.click(await screen.findByRole("button", { name: "Load more" }));
  await waitFor(() => expect(cursors).toEqual(["", "old", ""]));
  expect(await screen.findByText("web")).toBeInTheDocument();
  expect(await screen.findByRole("button", { name: "Load more" })).toBeInTheDocument();
  expect(cursors.filter((c) => c === "old")).toHaveLength(1);
});

test("the searchable type dropdown scopes the list", async () => {
  const seen: string[] = [];
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/summary", () => HttpResponse.json(summary)),
    http.get("/api/assets", ({ request }) => {
      const t = new URL(request.url).searchParams.get("type") ?? "";
      seen.push(t);
      return HttpResponse.json({ items: t === "github_repo" ? [repo] : [ec2, repo], next_cursor: "" });
    }),
  );

  renderApp("/investigate/assets");

  await screen.findByText("web"); // wait for the summary counts to land
  // Types live behind one dropdown now — no pill row, no "more…" select.
  const trigger = await screen.findByRole("button", { name: /Type filter: all/ });
  fireEvent.click(trigger);

  // The search box filters items; the raw type id is matched as a keyword.
  fireEvent.change(screen.getByPlaceholderText("search types…"), { target: { value: "github_repo" } });
  const opts = screen.getAllByRole("menuitemradio");
  expect(opts).toHaveLength(1);
  fireEvent.click(opts[0]!);

  await waitFor(() => expect(seen).toContain("github_repo"));
  // Trigger reflects the active type and the menu closed.
  expect(await screen.findByRole("button", { name: /Type filter: GitHub repository/ })).toBeInTheDocument();
});

test("row actions are reachable from a keyboard-focusable menu", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/summary", () => HttpResponse.json(summary)),
    http.get("/api/assets", () => HttpResponse.json({ items: [ec2], next_cursor: "" })),
  );

  renderApp("/investigate/assets");

  await screen.findByText("web");
  // The ⋯ trigger is a real button (was an opacity-0 hover-only div before).
  const actions = screen.getByRole("button", { name: "Actions for web" });
  expect(actions).toHaveAttribute("aria-expanded", "false");
  fireEvent.click(actions);
  expect(actions).toHaveAttribute("aria-expanded", "true");
  expect(screen.getByRole("menuitemradio", { name: /Detail/ })).toBeInTheDocument();
  expect(screen.getByRole("menuitemradio", { name: /Ask AI/ })).toBeInTheDocument();
});

test("the Riskiest toggle requests the risk-sorted inventory", async () => {
  const sorts: string[] = [];
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/summary", () => HttpResponse.json(summary)),
    http.get("/api/assets", ({ request }) => {
      sorts.push(new URL(request.url).searchParams.get("sort") ?? "");
      return HttpResponse.json({ items: [ec2], next_cursor: "" });
    }),
  );

  renderApp("/investigate/assets");

  await screen.findByText("web");
  fireEvent.click(screen.getByRole("button", { name: "Riskiest" }));
  await waitFor(() => expect(sorts).toContain("risk"));
});

test("Riskiest mode disables the provider pills instead of leaving them clickable-but-ignored", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/summary", () => HttpResponse.json(summary)),
    http.get("/api/assets", () => HttpResponse.json({ items: [ec2], next_cursor: "" })),
  );

  renderApp("/investigate/assets");

  await screen.findByText("web");
  const githubPill = screen.getByRole("button", { name: "github (1)" });
  expect(githubPill).not.toBeDisabled();

  fireEvent.click(screen.getByRole("button", { name: "Riskiest" }));
  await waitFor(() => expect(screen.getByRole("button", { name: "Riskiest" })).toHaveAttribute("aria-pressed", "true"));

  expect(screen.getByRole("button", { name: "github (1)" })).toBeDisabled();
  expect(screen.getByText(/provider filter doesn't apply to Riskiest/)).toBeInTheDocument();
});

// Image-scanner packages carry no provider. The chip and the column name them
// "unattributed" with the reason, never a blank "(1474)", and the chip filters
// with the value the API lists them by.
test("assets with no provider read as unattributed, not a blank chip", async () => {
  const seen: string[] = [];
  const pkg = { id: "pkg:npm/lodash@4.17.20", name: "lodash", type: "package", provider: "", region: "", graph_base_score: 0, risk_known: true, finding_count: 0, max_score: 0, last_seen: "2026-06-14T00:00:00Z" };
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/summary", () => HttpResponse.json({ total: 3, by_provider: { aws: 2, unattributed: 1 }, by_type: { ec2_instance: 2, package: 1 } })),
    http.get("/api/assets", ({ request }) => {
      const p = new URL(request.url).searchParams.get("provider") ?? "";
      seen.push(p);
      return HttpResponse.json({ items: p === "unattributed" ? [pkg] : [ec2, pkg], next_cursor: "" });
    }),
  );

  renderApp("/investigate/assets");

  const chip = await screen.findByRole("button", { name: "unattributed (1)" });
  expect(chip).toHaveAttribute("title", expect.stringContaining("scanned container images"));
  expect(screen.queryByRole("button", { name: " (1)" })).not.toBeInTheDocument();
  expect(await screen.findByText("lodash")).toBeInTheDocument();
  expect(screen.getByText("unattributed")).toHaveAttribute("title", expect.stringContaining("each image's provider"));

  fireEvent.click(chip);
  await waitFor(() => expect(seen).toContain("unattributed"));
});

// An asset's risk is its finding rollup. A medium finding under a 0 graph base
// score still shows its score, and a rollup that could not be read says so
// instead of showing the same dash as an asset with no findings.
test("the Risk column is the finding rollup, and an unread rollup is unmeasured", async () => {
  const medium = { ...ec2, id: "i-2", name: "medium-web", graph_base_score: 0, finding_count: 2, max_score: 50, risk_band: "monitor" };
  const unread = { ...ec2, id: "i-3", name: "unread-web", risk_known: false, finding_count: 0, max_score: 0, risk_band: undefined };
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/summary", () => HttpResponse.json(summary)),
    http.get("/api/assets", () => HttpResponse.json({ items: [medium, unread], next_cursor: "" })),
  );

  renderApp("/investigate/assets");

  expect(await screen.findByText("medium-web")).toBeInTheDocument();
  expect(screen.getByText("50")).toBeInTheDocument();
  expect(screen.getByText("unmeasured")).toBeInTheDocument();
  // The min-score filter reads the graph base score, so it is not labelled as risk.
  expect(screen.getByText("Min base score")).toBeInTheDocument();
  expect(screen.queryByText("Min risk")).not.toBeInTheDocument();
});
