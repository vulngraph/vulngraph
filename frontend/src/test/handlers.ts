import { http, HttpResponse } from "msw";

// meHandler mocks GET /api/auth/me with a session of the given role — the gate
// AppShell and the admin-action UI read through useMe/useIsAdmin.
export function meHandler(role: "admin" | "analyst" | "viewer" = "viewer") {
  return http.get("/api/auth/me", () =>
    HttpResponse.json({ id: "u1", email: `${role}@example.com`, role }),
  );
}

// Default handlers always registered — endpoints every page hits on mount.
// Tests can override these with their own handler before the default.
export const defaultHandlers = [
  http.get("/api/graph/status", () =>
    HttpResponse.json({ ready: true, state: "ready" }),
  ),
  http.get("/api/graph/stats", () =>
    HttpResponse.json({
      nodes: { assets: 0, roles: 0, repos: 0 }, last_rebuilt: null, ready: true,
    }),
  ),
  http.get("/api/notes", () => HttpResponse.json([])),
  http.get("/api/notes/gaps", () => HttpResponse.json({ window_days: 7, min_credentials: 2, gaps: [], suggestions_known: true })),
  http.get("/api/agent/proposals", () => HttpResponse.json({ items: [], truncated: false })),
  http.get("/api/findings/:id/code-fix", () => HttpResponse.json({ links: [] })),
  http.get("/api/agent/work-items", () => HttpResponse.json({ items: [], truncated: false })),
  http.get("/api/drift/analyses", () => HttpResponse.json({ enabled: false, analyses: [], truncated: false })),
  http.get("/api/assets/:id/disk-scan", ({ params }) =>
    HttpResponse.json({ asset_id: params.id, state: "none", volumes: [] }),
  ),
  http.get("/api/connectors/:id/disk-scan", ({ params }) =>
    HttpResponse.json({
      connector_id: params.id, type: "aws", mode: "off", modes: ["off", "existing_snapshots", "create_snapshots"],
      confirmation: "I accept the snapshot cost and the snapshot permissions", warning: "Disk scanning reads your VMs' disks from cloud snapshots.",
    }),
  ),
  http.get("/api/queue", () =>
    HttpResponse.json({ items: [], total: 0, truncated: false, decisions_total: 0, decisions_read: 0 }),
  ),
  http.get("/api/queue/summary", () =>
    HttpResponse.json({
      proposals: 0, proposals_lower_bound: false, verdicts: 0, verdicts_lower_bound: false,
      truncated: false, decisions_total: 0, decisions_read: 0,
    }),
  ),
  // MCP OAuth is off unless a test turns it on.
  http.get("/api/oauth/status", () => HttpResponse.json({ enabled: false })),
  // The Findings Quick wins view fetches ?safe=true on mount; empty by
  // default so pages mount cleanly. Tests override with their own /api/findings.
  http.get("/api/findings", () => HttpResponse.json({ items: [], next_cursor: "" })),
  http.get("/api/findings/:id", () =>
    HttpResponse.json({ id: "f1", title: "test", severity: "high", score: 72, check_id: "test-01", resource_id: "r1", source: "cspm" }),
  ),
  http.post("/api/graph/cypher", () => HttpResponse.json({ nodes: [], edges: [], truncated: false })),
  http.get("/api/policy", () => HttpResponse.json({ id: "default", suggest_threshold: 70, action_rules: {}, updated_at: "2026-01-01T00:00:00Z", updated_by: "system" })),
  http.get("/api/decisions", () => HttpResponse.json({ items: [], next_cursor: "" })),
  http.get("/api/assets/summary", () => HttpResponse.json({ total: 0, by_provider: {}, by_type: {} })),
  http.get("/api/assets/kubernetes-coverage", () => HttpResponse.json({ clusters: [], total: 0, uncovered: 0, truncated: false })),
  // A graph result's table view reads finding counts for its nodes: none by default.
  http.post("/api/assets/finding-counts", async ({ request }) => {
    const { ids } = (await request.json()) as { ids: string[] };
    return HttpResponse.json({ known: true, counts: ids.map((id) => ({ id, finding_count: 0, max_score: 0, risk_known: true })) });
  }),
];
