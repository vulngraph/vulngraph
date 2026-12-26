import { http, HttpResponse } from "msw";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { QueryClientProvider } from "@tanstack/react-query";
import { RouterContextProvider, createMemoryHistory, createRouter } from "@tanstack/react-router";
import { routeTree } from "../router";
import { testClient } from "../test/render";
import { AssetDetailPanel, ExposureStatus, TypedAssetSection } from "./AssetDetailPanel";

// An RDS instance row without storage_encrypted (e.g. IaC-declared) is unknown,
// not unencrypted: the red chip used to fire on anything but "true".
describe("TypedAssetSection RDS encryption chip", () => {
  test.each([
    { storage_encrypted: "true", text: "Encrypted ✓" },
    { storage_encrypted: "false", text: "Unencrypted ⚠" },
    { storage_encrypted: undefined, text: "Encryption unknown" },
  ])("storage_encrypted=$storage_encrypted renders $text", ({ storage_encrypted, text }) => {
    const meta: Record<string, string> = { engine: "postgres" };
    if (storage_encrypted !== undefined) meta.storage_encrypted = storage_encrypted;
    render(<TypedAssetSection type="rds_instance" meta={meta} />);
    expect(screen.getByText(text)).toBeInTheDocument();
    if (storage_encrypted !== "false") expect(screen.queryByText("Unencrypted ⚠")).toBeNull();
  });
});

const panelAsset = {
  id: "i-1", name: "web-server", type: "ec2_instance", provider: "aws", region: "eu-west-1",
  graph_base_score: 10, risk_known: true, finding_count: 0, max_score: 0, last_seen: "2026-06-10T00:00:00Z", environment: "prod", environment_source: "tag:env",
};

function renderPanel() {
  const client = testClient();
  const router = createRouter({ routeTree, context: { queryClient: client }, history: createMemoryHistory({ initialEntries: ["/login"] }) });
  return render(
    <QueryClientProvider client={client}>
      <RouterContextProvider router={router}>
        <AssetDetailPanel assetId="i-1" onClose={() => {}} />
      </RouterContextProvider>
    </QueryClientProvider>,
  );
}

function panelHandlers(blast: () => Response, findings: () => Response) {
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/i-1", () => HttpResponse.json(panelAsset)),
    http.get("/api/assets/i-1/blast-radius", blast),
    http.get("/api/findings", findings),
  );
}

const okFindings = () => HttpResponse.json({ items: [], next_cursor: "" });
const isolatedBlast = () =>
  HttpResponse.json({ seed_id: "i-1", max_depth: 2, reachable: 0, truncated: false, sentinels: [], assets: [panelAsset], edges: [] });

describe("AssetDetailPanel reach and findings states", () => {
  test("a successful empty walk reads as no outbound reach, whatever the graph engine says", async () => {
    panelHandlers(isolatedBlast, okFindings);
    server.use(http.get("/api/graph/status", () => HttpResponse.json({ ready: false, state: "not_configured" })));
    renderPanel();
    expect(await screen.findByText("No outbound reach")).toBeInTheDocument();
    expect(screen.queryByText(/not measured/)).not.toBeInTheDocument();
  });

  test("the reach is the server's count, not the length of the listed assets", async () => {
    panelHandlers(() => HttpResponse.json({
      seed_id: "i-1", max_depth: 2, reachable: 60, truncated: false, lower_bound: true, lower_bound_reason: "a floor",
      sentinels: [{ id: "internet", type: "internet" }], edges: [],
      assets: [panelAsset, { ...panelAsset, id: "i-2", name: "db" }],
    }), okFindings);
    renderPanel();
    expect(await screen.findByText("Reaches 60+ assets")).toBeInTheDocument();
    expect(screen.queryByText(/Reaches 1/)).not.toBeInTheDocument();
  });

  // An image, a bucket or a secret has no attack walk of its own: the server
  // says why, and the panel shows that reason rather than "the query failed".
  test("an unwalkable type shows why its blast radius is unmeasured", async () => {
    const why = "blast radius is unmeasured: an image has no identity of its own; its reach is that of the workloads running it";
    panelHandlers(() => HttpResponse.json({ detail: why }, { status: 422 }), okFindings);
    renderPanel();
    expect(await screen.findByText("Unmeasured")).toBeInTheDocument();
    expect(screen.queryByText("Reachability not measured: the query failed")).not.toBeInTheDocument();
  });

  test("a loading walk is not reported as isolation", async () => {
    panelHandlers(() => new Promise<Response>(() => {}) as unknown as Response, okFindings);
    renderPanel();
    expect(await screen.findByText("web-server")).toBeInTheDocument();
    expect(screen.queryByText("No outbound reach")).not.toBeInTheDocument();
    expect(screen.queryByText(/not measured/)).not.toBeInTheDocument();
  });

  test("a failed walk reads as not measured, never no outbound reach", async () => {
    panelHandlers(() => HttpResponse.json({ detail: "walk failed" }, { status: 503 }), okFindings);
    renderPanel();
    expect(await screen.findByText("Reachability not measured: the query failed")).toBeInTheDocument();
    expect(screen.queryByText("No outbound reach")).not.toBeInTheDocument();
  });

  test("a failed findings fetch says unavailable, not no findings", async () => {
    panelHandlers(isolatedBlast, () => HttpResponse.json({ detail: "boom" }, { status: 500 }));
    renderPanel();
    expect(await screen.findByText("Findings unavailable")).toBeInTheDocument();
    fireEvent.click(screen.getByText("Findings"));
    expect(screen.queryByText("No findings")).not.toBeInTheDocument();
    expect(screen.queryByText("No findings.")).not.toBeInTheDocument();
  });
});

// An RDS row without publicly_accessible is unknown, not private.
describe("TypedAssetSection RDS exposure chip", () => {
  test.each([
    { publicly_accessible: "true", text: "Publicly accessible ⚠" },
    { publicly_accessible: "false", text: "Private" },
    { publicly_accessible: undefined, text: "Exposure unknown" },
  ])("publicly_accessible=$publicly_accessible renders $text", ({ publicly_accessible, text }) => {
    const meta: Record<string, string> = { engine: "postgres" };
    if (publicly_accessible !== undefined) meta.publicly_accessible = publicly_accessible;
    render(<TypedAssetSection type="rds_instance" meta={meta} />);
    expect(screen.getByText(text)).toBeInTheDocument();
    if (publicly_accessible === undefined) expect(screen.queryByText("Private")).toBeNull();
  });
});

// The exposure verdict is the backend's graded tier. An address or a scheme is
// not evidence, and a missing answer is unknown rather than private.
describe("ExposureStatus", () => {
  test.each([
    { tier: "confirmed" as const, text: "Internet-exposed" },
    { tier: "possible" as const, text: "Possibly internet-exposed" },
    { tier: "none" as const, text: "Not internet-exposed" },
    { tier: "unknown" as const, text: "Exposure unknown" },
    { tier: undefined, text: "Exposure unknown" },
  ])("tier=$tier renders $text", ({ tier, text }) => {
    render(<ExposureStatus tier={tier} address="198.51.100.7" />);
    expect(screen.getByText(text)).toBeInTheDocument();
  });

  test("an address alone never reads as exposed", () => {
    render(<ExposureStatus tier={undefined} address="198.51.100.7" />);
    expect(screen.queryByText(/Internet-exposed/)).toBeNull();
    expect(screen.queryByText("198.51.100.7")).toBeNull();
  });

  test("the address is shown beside an exposure claim", () => {
    render(<ExposureStatus tier="possible" address="198.51.100.7" />);
    expect(screen.getByText("198.51.100.7")).toBeInTheDocument();
  });
});

describe("TypedAssetSection exposure chips", () => {
  test("an internet-facing scheme does not claim exposure", () => {
    render(<TypedAssetSection type="load_balancer" meta={{ scheme: "internet-facing" }} exposureTier="none" />);
    expect(screen.getByText("Not internet-exposed")).toBeInTheDocument();
    expect(screen.queryByText("Internet-facing")).toBeNull();
  });

  test("a public IP does not claim exposure on an instance", () => {
    render(<TypedAssetSection type="ec2_instance" meta={{ state: "running" }} exposureTier="none" />);
    expect(screen.queryByText("Internet-facing")).toBeNull();
    expect(screen.getByText("Not internet-exposed")).toBeInTheDocument();
  });

  test("a confirmed instance is shown as confirmed", () => {
    render(<TypedAssetSection type="ec2_instance" meta={{ state: "running" }} exposureTier="confirmed" />);
    expect(screen.getByText("Internet-exposed")).toBeInTheDocument();
  });
});

describe("AssetDetailPanel risk score", () => {
  test("an unread finding rollup reads as unmeasured, never as no risk", async () => {
    panelHandlers(isolatedBlast, okFindings);
    server.use(http.get("/api/assets/i-1", () => HttpResponse.json({ ...panelAsset, risk_known: false })));
    renderPanel();
    expect(await screen.findByText(/unmeasured — the finding rollup could not be read/)).toBeInTheDocument();
  });

  test("the risk score is max_score, not the graph base score", async () => {
    panelHandlers(isolatedBlast, okFindings);
    server.use(http.get("/api/assets/i-1", () =>
      HttpResponse.json({ ...panelAsset, graph_base_score: 0, finding_count: 2, max_score: 50, risk_band: "monitor" })));
    renderPanel();
    expect(await screen.findAllByText("50")).not.toHaveLength(0);
    expect(screen.queryByText(/unmeasured — the finding rollup/)).not.toBeInTheDocument();
  });

  // An unmeasured rollup sends finding_count 0, which is no count: the panel
  // counts the whole loaded list (not the five it shows), says "+" while more
  // pages remain, and claims no worst score.
  test("an unmeasured rollup counts the loaded findings and claims no worst score", async () => {
    const items = Array.from({ length: 7 }, (_, i) => ({
      id: `f${i}`, source: "cspm", type: "misconfiguration", severity: "medium", score: i === 0 ? 40 : 0, title: `finding ${i}`,
      resource_id: "i-1", detected_at: "2026-06-10T00:00:00Z", enrichment_state: i === 0 ? "enriched" : "never_enriched",
    }));
    panelHandlers(isolatedBlast, () => HttpResponse.json({ items, next_cursor: "more" }));
    server.use(http.get("/api/assets/i-1", () => HttpResponse.json({
      ...panelAsset, risk_known: false, risk_unknown_reason: "no open finding on it is scored yet, so its risk is unmeasured",
    })));
    renderPanel();
    expect(await screen.findByText("7+ findings · risk not measured")).toBeInTheDocument();
    expect(screen.queryByText(/worst 40/)).not.toBeInTheDocument();
    expect(screen.queryByText("No findings")).not.toBeInTheDocument();
  });
});
