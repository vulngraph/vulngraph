import { http, HttpResponse } from "msw";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { QueryClientProvider } from "@tanstack/react-query";
import { RouterContextProvider, createMemoryHistory, createRouter } from "@tanstack/react-router";
import { routeTree } from "../router";
import { testClient } from "../test/render";
import { AssetDetailPanel, TypedAssetSection } from "./AssetDetailPanel";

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
  risk_score: 10, last_seen: "2026-06-10T00:00:00Z", environment: "prod", environment_source: "tag:env",
};

function renderPanel() {
  const router = createRouter({ routeTree, history: createMemoryHistory({ initialEntries: ["/login"] }) });
  return render(
    <QueryClientProvider client={testClient()}>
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
  HttpResponse.json({ seed_id: "i-1", max_depth: 2, truncated: false, assets: [panelAsset], edges: [] });

describe("AssetDetailPanel reach and findings states", () => {
  test("a successful empty walk reads as no outbound reach, whatever the graph engine says", async () => {
    panelHandlers(isolatedBlast, okFindings);
    server.use(http.get("/api/graph/status", () => HttpResponse.json({ ready: false, state: "not_configured" })));
    renderPanel();
    expect(await screen.findByText("No outbound reach")).toBeInTheDocument();
    expect(screen.queryByText(/not measured/)).not.toBeInTheDocument();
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
