import { http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";
import { findingsLinkNote } from "./Compliance";

type Ctl = {
  control: { id: string; title: string; check_ids: string[]; frameworks: string[] };
  state: string;
  passing: boolean;
  stale_clouds: string[];
  declared_checks: string[];
  failing_checks: {
    check_id: string; title: string; catalog_severity: string; remediation: string; resources: number | null;
    graded: { findings: number; by_severity: Record<string, number>; by_score_band: Record<string, number>; unscored: number; max_severity: string } | null;
  }[];
  failing_resources: number | null;
  exceptions: { control_id: string; check_id: string; resource_id: string; reason: string; created_by?: string; created_at: string; expires_at: string }[];
  intended_resources: number;
  unassessed_checks: { check_id: string; reason: string; cloud: string; resource_type: string; evidence_keys: string[]; assets?: number; asset_ids?: string[] }[];
};

function ctl(id: string, title: string, state: string, extra: Partial<Ctl> = {}): Ctl {
  return {
    control: { id, title, check_ids: [`${id}-check`], frameworks: ["SOC2"] },
    state, passing: state === "passing", stale_clouds: [], declared_checks: [], failing_checks: [], failing_resources: null,
    exceptions: [], intended_resources: 0, unassessed_checks: [],
    ...extra,
  };
}

const CONTROLS: Ctl[] = [
  ctl("CIS-AWS-5.2", "Subnets do not auto-assign public IPs", "failing", {
    control: { id: "CIS-AWS-5.2", title: "Subnets do not auto-assign public IPs", check_ids: ["aws-subnet-auto-assign-public-ip"], frameworks: [] },
    failing_checks: [{ check_id: "aws-subnet-auto-assign-public-ip", title: "Subnet auto-assigns public IPs", catalog_severity: "low", remediation: "Turn it off.", resources: 40,
      graded: { findings: 40, by_severity: { high: 2, low: 38 }, by_score_band: { pipeline: 40 }, unscored: 0, max_severity: "high" } }],
    failing_resources: 40,
  }),
  ctl("SOC2-CC6.3-AWS", "IAM principals hold no privesc", "failing", {
    control: { id: "SOC2-CC6.3-AWS", title: "IAM principals hold no privesc", check_ids: ["aws-privesc-18", "aws-privesc-02"], frameworks: ["SOC2", "HIPAA"] },
    failing_checks: [
      { check_id: "aws-privesc-18", title: "Privilege escalation: ec2:ModifyInstanceAttribute", catalog_severity: "high", remediation: "Scope the permissions.", resources: 96,
        graded: { findings: 96, by_severity: { medium: 60, high: 36 }, by_score_band: { monitor: 90, high: 4 }, unscored: 2, max_severity: "high" } },
      { check_id: "aws-privesc-02", title: "Privilege escalation: iam:SetDefaultPolicyVersion", catalog_severity: "critical", remediation: "", resources: null, graded: null },
    ],
    failing_resources: null,
  }),
  ctl("CIS-AWS-4.1", "EC2 not internet-exposed", "failing", {
    control: { id: "CIS-AWS-4.1", title: "EC2 not internet-exposed", check_ids: ["aws-ec2-public-ip"], frameworks: ["SOC2"] },
    failing_checks: [{ check_id: "aws-ec2-public-ip", title: "EC2 instance has a public IP", catalog_severity: "low", remediation: "Remove the public IP.", resources: 70,
      graded: { findings: 70, by_severity: { low: 70 }, by_score_band: { monitor: 70 }, unscored: 0, max_severity: "low" } }],
    failing_resources: 70,
  }),
  ctl("CIS-AWS-2.1", "S3 buckets not public", "not_assessed", {
    stale_clouds: ["aws"],
    unassessed_checks: [{ check_id: "aws-s3-public-bucket", reason: "stale_cloud", cloud: "aws", resource_type: "s3_bucket", evidence_keys: [] }],
  }),
  ctl("SEC-DNS-1.1", "DNS not dangling", "partial", {
    unassessed_checks: [{ check_id: "dns-cname-takeover-risk", reason: "missing_evidence", cloud: "aws", resource_type: "route53_record", evidence_keys: ["cname_target"] }],
  }),
  ctl("CIS-GH-2.1", "Branch protection", "passing"),
  ctl("CIS-GCP-4.1", "GCE no public IP", "out_of_scope", {
    control: { id: "CIS-GCP-4.1", title: "GCE no public IP", check_ids: ["gcp-gce-public-ip"], frameworks: ["CIS", "PCI-DSS"] },
  }),
];

const COMPLIANCE = {
  total: 7, passing: 1, failing: 3, partial: 1, not_assessed: 1, out_of_scope: 1,
  controls: CONTROLS,
  frameworks: [
    { framework: "CIS", total: 1, passing: 0, failing: 0, partial: 0, not_assessed: 0, out_of_scope: 1 },
    { framework: "SOC2", total: 5, passing: 1, failing: 2, partial: 1, not_assessed: 1, out_of_scope: 0 },
    { framework: "HIPAA", total: 1, passing: 0, failing: 1, partial: 0, not_assessed: 0, out_of_scope: 0 },
  ],
  clouds: [
    { provider: "aws", connectors: 9, has_inventory: true, evidence_as_of: "2026-12-20T00:00:00Z", stale: true, stale_connectors: [
      { id: "c7", name: "aws-sandbox", reason: "partial_streak", partial_streak: 5, last_success_at: new Date(Date.now() - 2 * 3600_000).toISOString(),
        latest_sync_failed: false, last_attempt_at: new Date(Date.now() - 2 * 3600_000).toISOString(),
        note: "bedrock agentcore service not fully read (il-central-1): access denied (AccessDeniedException): the connector's role lacks the permission" },
    ] },
    { provider: "github", connectors: 1, has_inventory: true, evidence_as_of: new Date(Date.now() - 3600_000).toISOString(), stale: false, stale_connectors: [] },
  ],
};

const CLUSTERS = {
  items: [{
    check_id: "aws-privesc-18", title: "Privilege escalation: ec2:ModifyInstanceAttribute", severity: "high", max_score: 54,
    worst_band: "high", instances: 997, resources: 96, known_exploited: false, last_detected: "2026-08-01T00:00:00Z",
    remediation: "Scope the permissions.", remediation_differs: false,
  }],
  total_checks: 1, truncated: false,
};

function mockCompliance(body: typeof COMPLIANCE = COMPLIANCE) {
  server.use(
    meHandler("admin"),
    http.get("/api/compliance", () => HttpResponse.json(body)),
    http.get("/api/compliance/frameworks", () => HttpResponse.json({ frameworks: [] })),
    http.get("/api/connectors", () => HttpResponse.json([{ id: "c1", type: "aws", name: "aws-1", sync_status: "ok" }])),
    http.get("/api/findings/clusters", () => HttpResponse.json(CLUSTERS)),
    http.get("/api/compliance/controls/:id/resources", ({ params, request }) => {
      const url = new URL(request.url);
      if (params.id !== "CIS-AWS-4.1") return HttpResponse.json({ control_id: params.id, check: {}, items: [] });
      if (url.searchParams.get("cursor") === "p2") {
        // i-1 again (a lower-scored finding on it) is not a second row.
        return HttpResponse.json({ control_id: "CIS-AWS-4.1", check: {}, items: [resource("f-1b", "i-1", { score: 25 }), resource("f-2", "i-2", { score: 20 })] });
      }
      return HttpResponse.json({ control_id: "CIS-AWS-4.1", check: {}, items: [resource("f-1", "i-1")], next_cursor: "p2" });
    }),
  );
}

function resource(id: string, resourceId: string, extra: Record<string, unknown> = {}) {
  return {
    finding_id: id, title: "EC2 instance has a public IP", severity: "medium", score: 44, score_band: "pipeline",
    must_fix_class: "elevated", must_fix_reason: "internet-reachable", known_exploited: false,
    resource_id: resourceId, resource_name: `bastion-${resourceId}`, resource_type: "ec2_instance", account_id: "123456789012",
    asset_known: true, region: "us-east-2", environment: "prod", owner_team: "platform", owner_source: "tag", owner_confidence: "high",
    evidence: [{ key: "public_ip", value: "203.0.113.7", source: "inventory" }],
    description: "", remediation: "Remove the public IP.", fix_target: "repo:org/infra", fix_in_code: true, intended: null,
    ...extra,
  };
}

function rowTitles(section: HTMLElement): string[] {
  return within(section).getAllByText(/./, { selector: "span.text-sm" }).map((e) => e.textContent ?? "");
}

test("the headline counts only controls that apply here and shows no score over unknowns", async () => {
  mockCompliance();
  renderApp("/compliance");

  const headline = await screen.findByTestId("posture-headline");
  expect(headline).toHaveTextContent("3 failing");
  expect(headline).toHaveTextContent("1 passing");
  expect(headline).toHaveTextContent("2 can't be assessed yet");
  expect(headline).toHaveTextContent("of the 6 controls that apply to this estate");
  expect(screen.queryByText(/fully covered/)).not.toBeInTheDocument();
  expect(screen.queryByText(/controls passing overall/)).not.toBeInTheDocument();
});

test("failing controls are ranked by graded severity, then resources, and say how many resources fail", async () => {
  mockCompliance();
  renderApp("/compliance");

  const section = await screen.findByTestId("failing-section");
  // The IAM control's catalog-critical check has no grading: unknown is not
  // severity 0, so it ranks at the worst its catalog says it can mean, ahead
  // of the subnets (graded up to high), which beat the low EC2 control.
  expect(rowTitles(section)).toEqual(["IAM principals hold no privesc", "Subnets do not auto-assign public IPs", "EC2 not internet-exposed"]);
  const counts = within(section).getAllByTestId("failing-resources").map((e) => e.textContent);
  expect(counts).toEqual(["resources unknown", "40 resources", "70 resources"]);
});

test("a failing check shows how its findings were graded, and its catalog severity only as the catalog's", async () => {
  mockCompliance();
  renderApp("/compliance");

  fireEvent.click(await screen.findByText("IAM principals hold no privesc"));
  const graded = await screen.findAllByTestId("graded-findings");
  expect(graded[0]).toHaveTextContent("96 findings graded 36 high · 60 medium; score band 4 high · 90 monitor · 2 not scored yet · catalog severity high");
  expect(graded[1]).toHaveTextContent("grading unknown · catalog severity critical");
  const cards = screen.getAllByTestId("failing-check");
  expect(within(cards[1]).queryByText("critical")).not.toBeInTheDocument();
});

test("expanding a failing control lists each failing check with its fix and a link to exactly that check", async () => {
  mockCompliance();
  renderApp("/compliance");

  fireEvent.click(await screen.findByText("IAM principals hold no privesc"));
  const cards = await screen.findAllByTestId("failing-check");
  expect(cards).toHaveLength(2);
  expect(cards[0]).toHaveTextContent("fails on 96 resources");
  expect(cards[0]).toHaveTextContent("Fix: Scope the permissions.");
  expect(cards[1]).toHaveTextContent("fails on resources unknown");
  const links = cards.map((c) => within(c).getByRole("link", { name: "View findings →" }));
  const qs = links.map((l) => new URL(l.getAttribute("href") ?? "", "http://localhost").searchParams);
  // The exact check's live evidence, as "fails on N resources" counts it:
  // a text search also listed IaC declarations of the same check.
  expect(qs.map((s) => s.get("checks"))).toEqual(["aws-privesc-18", "aws-privesc-02"]);
  expect(qs.every((s) => s.get("live") === "true" && !s.has("q"))).toBe(true);
  expect(qs.every((s) => s.get("view") === "all")).toBe(true);
  // The list counts findings, not the resources beside it: the card says so.
  expect(cards[0]).toHaveTextContent("View findings lists every live finding of the check, one or more per resource");
  // The cluster's 997 instances never appear as a control-level count that
  // links to a single check's findings.
  expect(screen.queryByText(/997/)).not.toBeInTheDocument();
});

test("a control held back by stale evidence names the connector, the reason and the action", async () => {
  mockCompliance();
  renderApp("/compliance");

  const scope = await screen.findByTestId("scope-aws");
  // A partial sync moves last_success_at, so under a partial streak it is the
  // newest partial sync: "last success" beside "5 partial in a row" contradicted
  // itself.
  expect(scope).toHaveTextContent("aws-sandbox finished partial 5 syncs in a row (the latest 2h ago)");
  expect(scope).not.toHaveTextContent("last success");
  expect(scope).toHaveTextContent("a failing finding still fails it");
  expect(screen.getByTestId("scope-github")).toHaveTextContent("assessed");

  const section = screen.getByTestId("unassessed-section");
  const reasons = within(section).getAllByTestId("unassessed-reason").map((e) => e.textContent ?? "");
  expect(reasons[0]).toContain("AWS evidence is stale — see What is assessed above for connector details");
  expect(reasons[0]).not.toContain("aws-sandbox");
  expect(within(section).getByRole("link", { name: "Open connectors →" })).toHaveAttribute("href", "/settings?sub=connectors");
  expect(reasons[1]).toContain("Only some of its checks could read the live estate");
  expect(within(section).getByText("partially assessed")).toBeInTheDocument();
});

test("controls for unconnected clouds are kept apart, collapsed, and never counted as gaps", async () => {
  mockCompliance();
  renderApp("/compliance");

  expect(await screen.findByTestId("scope-missing")).toHaveTextContent("Not connected: GCP — 1 control out of scope");
  const oos = screen.getByTestId("out-of-scope-section");
  expect(within(oos).queryByText("GCE no public IP")).not.toBeInTheDocument();
  fireEvent.click(within(oos).getByRole("button", { name: /Out of scope/ }));
  expect(await within(oos).findByText("GCE no public IP")).toBeInTheDocument();
  expect(within(screen.getByTestId("unassessed-section")).queryByText("GCE no public IP")).not.toBeInTheDocument();
});

test("a framework chip filters every section and the headline, and one with nothing in scope is hidden", async () => {
  mockCompliance();
  renderApp("/compliance");

  await screen.findByTestId("failing-section");
  expect(screen.queryByRole("button", { name: /^CIS/ })).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: /^HIPAA/ }));

  await waitFor(() => expect(rowTitles(screen.getByTestId("failing-section"))).toEqual(["IAM principals hold no privesc"]));
  const headline = screen.getByTestId("posture-headline");
  expect(headline).toHaveTextContent("1 failing");
  expect(headline).toHaveTextContent("0 passing");
  expect(headline).toHaveTextContent("of the 1 control that apply to this estate");
  expect(screen.queryByTestId("unassessed-section")).not.toBeInTheDocument();
});

test("a control with only IaC findings reads declared in code, never failing", async () => {
  mockCompliance({
    ...COMPLIANCE,
    controls: CONTROLS.map((c) => {
      const declaredBy: Record<string, string[]> = { "CIS-AWS-2.1": ["aws-s3-public-bucket"], "CIS-AWS-4.1": ["aws-ec2-public-ip"] };
      return { ...c, declared_checks: declaredBy[c.control.id] ?? [] };
    }),
  });
  renderApp("/compliance");

  expect(await screen.findByTestId("declared-only")).toHaveTextContent("1 declared in code only");
  const texts = screen.getAllByTestId("declared-checks").map((r) => r.textContent);
  expect(texts).toContain("also declared in code: aws-ec2-public-ip");
  expect(texts).toContain("declared in code; no live evidence: aws-s3-public-bucket");
  expect(screen.getByTestId("posture-headline")).toHaveTextContent("3 failing");
});

test("search filters by check_id, not just title", async () => {
  mockCompliance();
  renderApp("/compliance");

  await screen.findByTestId("failing-section");
  fireEvent.change(screen.getByLabelText("Filter controls by name or ID"), { target: { value: "aws-ec2-public-ip" } });
  await waitFor(() => expect(rowTitles(screen.getByTestId("failing-section"))).toEqual(["EC2 not internet-exposed"]));
});

test("an error loading finding clusters is shown, and the failing controls still render from the compliance read", async () => {
  mockCompliance();
  server.use(http.get("/api/findings/clusters", () => HttpResponse.json({ message: "boom" }, { status: 500 })));
  renderApp("/compliance");

  expect(await screen.findByText(/Could not load the finding data/)).toBeInTheDocument();
  expect(screen.getByText("EC2 not internet-exposed")).toBeInTheDocument();
});

test("with no connectors the page says nothing has been evaluated", async () => {
  mockCompliance();
  server.use(http.get("/api/connectors", () => HttpResponse.json([])));
  renderApp("/compliance");

  expect(await screen.findByText("Nothing is connected yet.")).toBeInTheDocument();
});

test("PCI-DSS and HIPAA appear only when the server reports them (COMPLIANCE_FRAMEWORKS)", async () => {
  mockCompliance({
    ...COMPLIANCE,
    controls: CONTROLS.map((c) => ({ ...c, control: { ...c.control, frameworks: c.control.frameworks.filter((f) => f === "CIS" || f === "SOC2") } })),
    frameworks: COMPLIANCE.frameworks.filter((f) => f.framework !== "HIPAA"),
  });
  renderApp("/compliance");

  await screen.findByTestId("failing-section");
  expect(screen.queryByRole("button", { name: /^HIPAA/ })).not.toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "what does this measure?" }));
  expect(screen.getByText(/AICPA Trust Services Criteria/)).toBeInTheDocument();
  expect(screen.queryByText(/protected health information/)).not.toBeInTheDocument();
  expect(screen.queryByText("HIPAA")).not.toBeInTheDocument();
});

const IN_30_DAYS = new Date(Date.now() + 30 * 24 * 3600_000).toISOString();

test("expanding a failing check lists each resource with account, evidence, fix, owner and urgency, paged", async () => {
  mockCompliance();
  renderApp("/compliance");

  fireEvent.click(await screen.findByText("EC2 not internet-exposed"));
  const rows = await screen.findAllByTestId("failing-resource");
  expect(rows).toHaveLength(1);
  const row = rows[0];
  expect(within(row).getByRole("link", { name: "bastion-i-1" }).getAttribute("href")).toBe("/investigate/assets/i-1");
  expect(within(row).getByRole("link", { name: "View finding →" }).getAttribute("href")).toBe("/investigate/findings/f-1");
  expect(row).toHaveTextContent("ec2_instance · account 123456789012 · us-east-2 · env prod");
  expect(row).toHaveTextContent("elevated");
  expect(within(row).getByTestId("resource-evidence")).toHaveTextContent("public_ip: 203.0.113.7");
  expect(within(row).getByTestId("resource-fix")).toHaveTextContent("Fix in code: org/infra: Remove the public IP.");
  expect(within(row).getByTestId("resource-owner")).toHaveTextContent("platform (tag, high confidence)");

  fireEvent.click(screen.getByRole("button", { name: "Load more resources" }));
  await waitFor(() => expect(screen.getAllByTestId("failing-resource")).toHaveLength(2));
  expect(screen.queryByRole("button", { name: "Load more resources" })).not.toBeInTheDocument();
});

// A control with many failing checks (privilege escalation has 23) fired one
// resource read per check on expand, all at once; they queued behind each
// other for 4s. Each check now loads its own list when asked.
test("expanding a multi-check control reads no resources until a check asks", async () => {
  mockCompliance();
  const reads: string[] = [];
  server.use(http.get("/api/compliance/controls/:id/resources", ({ request }) => {
    reads.push(new URL(request.url).searchParams.get("check_id") ?? "");
    return HttpResponse.json({ control_id: "SOC2-CC6.3-AWS", check: {}, items: [] });
  }));
  renderApp("/compliance");

  fireEvent.click(await screen.findByText("IAM principals hold no privesc"));
  const cards = await screen.findAllByTestId("failing-check");
  expect(cards).toHaveLength(2);
  expect(reads).toEqual([]);

  fireEvent.click(within(cards[0]).getByRole("button", { name: "Show failing resources" }));
  await waitFor(() => expect(reads).toEqual(["aws-privesc-18"]));
});

test("an admin marks a failing resource intended through a form with a reason and an expiry", async () => {
  mockCompliance();
  let posted: Record<string, string> | undefined;
  server.use(http.post("/api/compliance/exceptions", async ({ request }) => {
    posted = (await request.json()) as Record<string, string>;
    return HttpResponse.json({ ...posted, created_by: "admin@example.com", created_at: new Date().toISOString() }, { status: 201 });
  }));
  renderApp("/compliance");

  fireEvent.click(await screen.findByText("EC2 not internet-exposed"));
  const [row] = await screen.findAllByTestId("failing-resource");
  fireEvent.click(within(row).getByRole("button", { name: "Mark intended" }));

  const form = await screen.findByRole("form", { name: "Mark i-1 intended" });
  const save = within(form).getByRole("button", { name: "Save" });
  expect(save).toBeDisabled();
  expect(within(form).getByLabelText("exception expiry")).toHaveValue(new Date(Date.now() + 90 * 24 * 3600_000).toLocaleDateString("sv"));
  fireEvent.change(within(form).getByLabelText("reason"), { target: { value: "bastion, by design" } });
  fireEvent.click(save);

  await waitFor(() => expect(posted).toBeDefined());
  expect(posted?.control_id).toBe("CIS-AWS-4.1");
  expect(posted?.resource_id).toBe("i-1");
  expect(posted?.check_id).toBe("aws-ec2-public-ip");
  expect(posted?.reason).toBe("bastion, by design");
  expect(new Date(posted?.expires_at ?? "").getTime()).toBeGreaterThan(Date.now() + 89 * 24 * 3600_000);
  await waitFor(() => expect(screen.queryByRole("form", { name: "Mark i-1 intended" })).not.toBeInTheDocument());
});

test("a non-admin sees the failing resources but cannot mark one intended", async () => {
  mockCompliance();
  server.use(meHandler("viewer"));
  renderApp("/compliance");

  fireEvent.click(await screen.findByText("EC2 not internet-exposed"));
  expect(await screen.findAllByTestId("failing-resource")).toHaveLength(1);
  expect(screen.queryByRole("button", { name: "Mark intended" })).not.toBeInTheDocument();
});

test("a not-assessed control says, per check, what is missing and what unblocks it", async () => {
  mockCompliance();
  renderApp("/compliance");

  const section = await screen.findByTestId("unassessed-section");
  const reasons = within(section).getAllByTestId("unassessed-reason").map((e) => e.textContent ?? "");
  expect(reasons[0]).toContain("AWS evidence is stale — see What is assessed above");
  expect(reasons[0]).not.toContain("access denied");
  expect(screen.getByTestId("scope-aws")).toHaveTextContent("bedrock agentcore service not fully read (il-central-1): access denied");
  const gaps = within(section).getAllByTestId("unassessed-gaps").map((e) => e.textContent ?? "");
  expect(gaps[0]).toContain("aws-s3-public-bucket: read AWS, but its evidence is stale");
  expect(gaps[1]).toContain("dns-cname-takeover-risk: some route53_record lack cname_target");
});

test("a not-assessed control's reason comes from its checks: missing evidence on a stale cloud names the bucket, not the staleness", async () => {
  mockCompliance({
    ...COMPLIANCE,
    controls: CONTROLS.map((c) => (c.control.id === "CIS-AWS-2.1" ? {
      ...c,
      stale_clouds: ["aws"],
      unassessed_checks: [{ check_id: "aws-s3-public-bucket", reason: "missing_evidence", cloud: "aws", resource_type: "s3_bucket",
        evidence_keys: ["public_access"], assets: 1, asset_ids: ["arn:aws:s3:::old-logs"] }],
    } : c)),
  });
  renderApp("/compliance");

  const section = await screen.findByTestId("unassessed-section");
  const reasons = within(section).getAllByTestId("unassessed-reason").map((e) => e.textContent ?? "");
  expect(reasons[0]).toContain("Some resources lack the evidence a check reads");
  expect(reasons[0]).not.toContain("evidence is stale");
  const gaps = within(section).getAllByTestId("unassessed-gaps").map((e) => e.textContent ?? "");
  expect(gaps[0]).toContain("aws-s3-public-bucket: 1 s3_bucket lack public_access: arn:aws:s3:::old-logs.");
  expect(gaps[0]).toContain("or whether the resource still exists");
  expect(gaps[0]).not.toContain("give the connector read access");
});

test("an unread-regions gap names the regions and the resources nothing read, not an empty estate", async () => {
  mockCompliance({
    ...COMPLIANCE,
    controls: CONTROLS.map((c) => (c.control.id === "CIS-AWS-2.1" ? {
      ...c,
      unassessed_checks: [{ check_id: "aws-s3-public-bucket", reason: "unread_regions", cloud: "aws", resource_type: "s3_bucket",
        evidence_keys: [], assets: 3, asset_ids: ["b-1", "b-2"], regions: ["eu-west-1"] }],
    } : c)),
  });
  renderApp("/compliance");

  const section = await screen.findByTestId("unassessed-section");
  const reasons = within(section).getAllByTestId("unassessed-reason").map((e) => e.textContent ?? "");
  expect(reasons[0]).toContain("regions the connector does not read");
  expect(reasons[0]).not.toContain("found no live resource");
  const gaps = within(section).getAllByTestId("unassessed-gaps").map((e) => e.textContent ?? "");
  expect(gaps[0]).toContain("aws-s3-public-bucket: every s3_bucket it grades is in eu-west-1, which the connector does not read: b-1, b-2 and 1 more.");
});

test("a missing-evidence gap counts the assets it does not name", async () => {
  mockCompliance({
    ...COMPLIANCE,
    controls: CONTROLS.map((c) => (c.control.id === "SEC-DNS-1.1" ? {
      ...c,
      unassessed_checks: [{ check_id: "dns-cname-takeover-risk", reason: "missing_evidence", cloud: "aws", resource_type: "route53_record",
        evidence_keys: ["cname_target"], assets: 12, asset_ids: ["r-1", "r-2"] }],
    } : c)),
  });
  renderApp("/compliance");

  const section = await screen.findByTestId("unassessed-section");
  const gaps = within(section).getAllByTestId("unassessed-gaps").map((e) => e.textContent ?? "");
  expect(gaps[1]).toContain("12 route53_record lack cname_target: r-1, r-2 and 10 more.");
});

test("a control lists its intended resources with their expiry, and an admin can revoke one", async () => {
  const exceptions = [
    { control_id: "CIS-AWS-4.1", check_id: "aws-ec2-public-ip", resource_id: "i-bastion", reason: "bastion, by design", created_by: "a@x", created_at: "2026-12-01T00:00:00Z", expires_at: IN_30_DAYS },
    { control_id: "CIS-AWS-4.1", check_id: "aws-ec2-public-ip", resource_id: "i-vpn", reason: "vpn endpoint", created_at: "2026-12-01T00:00:00Z", expires_at: IN_30_DAYS },
  ];
  mockCompliance({
    ...COMPLIANCE,
    controls: CONTROLS.map((c) => (c.control.id === "CIS-AWS-4.1" ? { ...c, exceptions, intended_resources: 2 } : c)),
  });
  let revoked: string | undefined;
  server.use(http.delete("/api/compliance/exceptions", ({ request }) => {
    revoked = new URL(request.url).search;
    return new HttpResponse(null, { status: 204 });
  }));
  renderApp("/compliance");

  const note = await screen.findByTestId("intended-note");
  expect(note).toHaveTextContent("2 resources intended, expires in 30d");
  fireEvent.click(within(note).getByRole("button", { name: "2 resources intended" }));
  const items = within(note).getAllByTestId("intended-exception");
  expect(items[0]).toHaveTextContent("i-bastion");
  expect(items[0]).toHaveTextContent("bastion, by design");
  fireEvent.click(within(items[0]).getByRole("button", { name: "Revoke" }));
  await waitFor(() => expect(revoked).toBe("?control_id=CIS-AWS-4.1&check_id=aws-ec2-public-ip&resource_id=i-bastion"));
  expect(items[1]).not.toHaveTextContent("a@x");
});

test("a cloud with an excluded region reads assessed, and the scope statement names the region", async () => {
  mockCompliance({
    ...COMPLIANCE,
    clouds: [{
      provider: "aws", connectors: 1, has_inventory: true, evidence_as_of: new Date(Date.now() - 3600_000).toISOString(), stale: false,
      stale_connectors: [],
      excluded_regions: [{ connector_id: "c1", connector_name: "aws-staging", region: "me-south-1", reason: "unreachable" }],
    } as (typeof COMPLIANCE)["clouds"][number]],
  });
  renderApp("/compliance");

  const scope = await screen.findByTestId("scope-aws");
  expect(scope).toHaveTextContent("assessed");
  expect(within(scope).getByTestId("excluded-regions")).toHaveTextContent(
    "coverage gap: not assessed in me-south-1 (unreachable from the collector's network, never read; aws-staging)");
  expect(scope).toHaveTextContent("a pass does not cover these");
  expect(within(scope).queryByTestId("stale-clouds")).not.toBeInTheDocument();
});

// An exception sets a resource aside from the control, not its findings from
// the list, so the note names the intended resources the list still holds.
test("the findings link note names the intended resources it includes", () => {
  expect(findingsLinkNote({ intended: 2 })).toMatch(/the 2 marked intended included/);
  expect(findingsLinkNote({ intended: 0 })).not.toMatch(/intended/);
});
