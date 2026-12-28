import { http, HttpResponse } from "msw";
import { fireEvent, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";
import { domainTab } from "./DomainMonitor";

const BASE = {
  monitored_domain: "zeta.test",
  source: "crt_sh",
  similarity_score: 0.88,
  issuer: "Let's Encrypt",
  not_before: "2026-08-01",
  not_after: "2026-11-01",
  status: "pending",
  ai_is_phishing: true,
  ai_confidence: 0.98,
  detected_at: "2026-08-20T00:00:00Z",
};

test("a heuristic verdict is labelled Heuristic, never AI", async () => {
  server.use(
    meHandler("admin"),
    http.get("/api/intel/domains", () => HttpResponse.json({ domains: [] })),
    http.get("/api/intel/phishing", ({ request }) => {
      if (new URL(request.url).searchParams.get("status") !== "pending") {
        return HttpResponse.json({ candidates: [], total: 0, monitoring: true, scan_known: true });
      }
      return HttpResponse.json({
        candidates: [
          { ...BASE, id: "h", domain: "zeta-login.test", triage_source: "heuristic",
            ai_reasoning: "heuristic: similarity score + free certificate issuer" },
          { ...BASE, id: "l", domain: "z3ta.test", triage_source: "llm", ai_reasoning: "homoglyph of zeta.test" },
        ],
        total: 2, monitoring: true, scan_known: true,
      });
    }),
  );

  renderApp("/investigate/domains");

  expect(await screen.findByText("Heuristic: High (98%)")).toBeInTheDocument();
  expect(screen.getByText("AI: High (98%)")).toBeInTheDocument();
  expect(screen.getAllByText(/^AI:/)).toHaveLength(1);
  expect(screen.queryByText(/triaged by Claude/)).not.toBeInTheDocument();
});

test("an auto-dismissed row is labelled by why it was cleared", async () => {
  server.use(
    meHandler("admin"),
    http.get("/api/intel/domains", () => HttpResponse.json({ domains: [] })),
    http.get("/api/intel/phishing", ({ request }) => {
      if (new URL(request.url).searchParams.get("status") !== "pending") {
        return HttpResponse.json({ candidates: [], total: 0, monitoring: true, scan_known: true });
      }
      // Served on the default tab so the badges render without a click; the
      // label must come from cleared_by, not from the status alone.
      return HttpResponse.json({
        candidates: [
          { ...BASE, id: "t", domain: "zeta-box.test", status: "auto_dismissed", triage_source: "llm",
            cleared_by: "triage", ai_reasoning: "unrelated product name" },
          { ...BASE, id: "r", domain: "www.northwind.example", status: "auto_dismissed", triage_source: "heuristic",
            cleared_by: "rescore",
            ai_reasoning: "heuristic: similarity score [auto: re-scored 0.40, below the 0.65 detection threshold]" },
        ],
        total: 2, monitoring: true, scan_known: true,
      });
    }),
  );

  renderApp("/investigate/domains");

  expect(await screen.findByText("Cleared by AI")).toBeInTheDocument();
  expect(screen.getByText("Cleared by re-score")).toBeInTheDocument();
  expect(screen.getAllByText("Cleared by AI")).toHaveLength(1);
});

// The Cleared tab's empty state names the tab, not the wire status.
test("an empty Cleared tab says no cleared candidates", async () => {
  server.use(
    meHandler("admin"),
    http.get("/api/intel/domains", () => HttpResponse.json({ domains: [] })),
    http.get("/api/intel/phishing", () => HttpResponse.json({ candidates: [], total: 0, monitoring: true, scan_known: true })),
  );
  renderApp("/investigate/domains");
  fireEvent.click(await screen.findByRole("button", { name: /^Cleared/ }));
  expect(await screen.findByText("No cleared candidates.")).toBeInTheDocument();
  expect(screen.queryByText(/auto dismissed/)).not.toBeInTheDocument();
});

// The surface listed confirmed exposures only (exposed: 1), so EC2 and Lambda
// showed and the possible-tier load balancers, CloudFront, API gateways, EKS
// endpoints and RDS that Assets lists as internet-facing did not. It matches
// the exposure edge at every tier, Kubernetes workloads included, and counts
// exposed assets, not graph nodes.
test("the attack surface counts every exposure tier, as the Assets filter does", async () => {
  const queries: string[] = [];
  server.use(
    meHandler("admin"),
    http.get("/api/intel/domains", () => HttpResponse.json({ domains: [] })),
    http.get("/api/intel/phishing", () => HttpResponse.json({ candidates: [], total: 0, monitoring: true, scan_known: true })),
    http.post("/api/graph/cypher", async ({ request }) => {
      queries.push(((await request.json()) as { query: string }).query);
      const node = (id: string, type: string) => ({ id, name: id, type, provider: "aws" });
      return HttpResponse.json({
        nodes: [node("i-1", "ec2_instance"), node("lb-1", "load_balancer"), node("internet", "internet")],
        edges: [
          { src_id: "i-1", dst_id: "internet", edge_type: "ExposedToInternet" },
          { src_id: "lb-1", dst_id: "internet", edge_type: "ExposedToInternet" },
        ],
        truncated: false,
      });
    }),
  );

  renderApp("/investigate/domains");
  fireEvent.click(await screen.findByRole("button", { name: /Attack Surface/ }));

  expect(await screen.findByText(/2 exposed assets/)).toBeInTheDocument();
  expect(screen.getByText(/confirmed or possible/)).toBeInTheDocument();
  expect(queries[0]).not.toContain("exposed: 1");
  expect(queries[0]).toContain("ExposedToInternet|ExposedToInternetK8sWorkload");
});

// With no monitored domain the CT-log scan has nothing to look for, so an
// empty queue is not a clean result.
test("with no monitored domain the phishing tab says monitoring is not running", async () => {
  server.use(
    meHandler("admin"),
    http.get("/api/intel/domains", () => HttpResponse.json({ domains: [] })),
    http.get("/api/intel/phishing", () => HttpResponse.json({ candidates: [], total: 0, monitoring: true, scan_known: true })),
  );
  renderApp("/investigate/domains");
  expect(await screen.findByText(/Phishing monitoring is not running: no domain is monitored/)).toBeInTheDocument();
  expect(screen.queryByText(/^No pending phishing candidates/)).not.toBeInTheDocument();
});

test("with monitored domains an empty queue reads as none found", async () => {
  server.use(
    meHandler("admin"),
    http.get("/api/intel/domains", () => HttpResponse.json({ domains: [{ id: "d1", domain: "example.com", created_at: "2026-01-01T00:00:00Z" }] })),
    http.get("/api/intel/phishing", () => HttpResponse.json({ candidates: [], total: 0, monitoring: true, scan_known: true })),
  );
  renderApp("/investigate/domains");
  expect(await screen.findByText(/^No pending phishing candidates\. Look-alike domains of the domains you monitor/)).toBeInTheDocument();
});

test("a failed CT scan does not make an empty queue look clean", async () => {
  server.use(
    meHandler("admin"),
    http.get("/api/intel/domains", () => HttpResponse.json({ domains: [{ id: "d1", domain: "example.com", created_at: "2026-01-01T00:00:00Z" }] })),
    http.get("/api/intel/phishing", () => HttpResponse.json({ candidates: [], total: 0, monitoring: true, scan_known: false, scan_unknown_reason: "scan_failed" })),
  );
  renderApp("/investigate/domains");
  expect(await screen.findByText(/CT scan coverage is unknown \(scan_failed\)/)).toBeInTheDocument();
  expect(screen.queryByText(/^No pending phishing candidates\. Look-alike/)).not.toBeInTheDocument();
});

test("an unreadable monitored-domain list is unknown, not clean", async () => {
  server.use(
    meHandler("admin"),
    http.get("/api/intel/domains", () => HttpResponse.json({ type: "/errors/internal", title: "Internal", status: 500 }, { status: 500 })),
    http.get("/api/intel/phishing", () => HttpResponse.json({ candidates: [], total: 0, monitoring: true, scan_known: true })),
  );
  renderApp("/investigate/domains");
  expect(await screen.findByText(/whether any domain is being scanned is unknown/)).toBeInTheDocument();
});

// The CT-log explainer showed under the exposure graph, and the tab was local
// state, so a reload or a shared link always opened Suspected Phishing.
test("the tab is kept in the URL and the phishing explainer stays off the attack surface", async () => {
  server.use(
    meHandler("admin"),
    http.get("/api/intel/domains", () => HttpResponse.json({ domains: [] })),
    http.get("/api/intel/phishing", () => HttpResponse.json({ candidates: [], total: 0, monitoring: true, scan_known: true })),
  );
  const { router } = renderApp("/investigate/domains?tab=surface");
  expect(await screen.findByText(/confirmed or possible/)).toBeInTheDocument();
  expect(screen.queryByText("How detection works")).not.toBeInTheDocument();

  fireEvent.click(screen.getByRole("button", { name: /Monitored Domains/ }));
  expect(await screen.findByText("How detection works")).toBeInTheDocument();
  expect(router.state.location.search).toEqual({ tab: "domains" });
});

test("domainTab opens the phishing queue for an unknown tab", () => {
  expect(domainTab({ tab: "surface" })).toBe("surface");
  expect(domainTab({ tab: "nope" })).toBe("candidates");
  expect(domainTab({})).toBe("candidates");
});
