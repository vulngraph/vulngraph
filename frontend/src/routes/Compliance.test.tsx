import { http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";

type Ctl = {
  control: { id: string; title: string; check_ids: string[]; frameworks: string[] };
  state: string;
  passing: boolean;
  stale_clouds: string[];
  declared_checks: string[];
  failing_checks: { check_id: string; title: string; severity: string; remediation: string; resources: number | null }[];
  failing_resources: number | null;
};

function ctl(id: string, title: string, state: string, extra: Partial<Ctl> = {}): Ctl {
  return {
    control: { id, title, check_ids: [`${id}-check`], frameworks: ["SOC2"] },
    state, passing: state === "passing", stale_clouds: [], declared_checks: [], failing_checks: [], failing_resources: null,
    ...extra,
  };
}

const CONTROLS: Ctl[] = [
  ctl("CIS-AWS-5.2", "Subnets do not auto-assign public IPs", "failing", {
    control: { id: "CIS-AWS-5.2", title: "Subnets do not auto-assign public IPs", check_ids: ["aws-subnet-auto-assign-public-ip"], frameworks: [] },
    failing_checks: [{ check_id: "aws-subnet-auto-assign-public-ip", title: "Subnet auto-assigns public IPs", severity: "low", remediation: "Turn it off.", resources: 40 }],
    failing_resources: 40,
  }),
  ctl("SOC2-CC6.3-AWS", "IAM principals hold no privesc", "failing", {
    control: { id: "SOC2-CC6.3-AWS", title: "IAM principals hold no privesc", check_ids: ["aws-privesc-18", "aws-privesc-02"], frameworks: ["SOC2", "HIPAA"] },
    failing_checks: [
      { check_id: "aws-privesc-18", title: "Privilege escalation: ec2:ModifyInstanceAttribute", severity: "high", remediation: "Scope the permissions.", resources: 96 },
      { check_id: "aws-privesc-02", title: "Privilege escalation: iam:SetDefaultPolicyVersion", severity: "critical", remediation: "", resources: null },
    ],
    failing_resources: null,
  }),
  ctl("CIS-AWS-4.1", "EC2 not internet-exposed", "failing", {
    control: { id: "CIS-AWS-4.1", title: "EC2 not internet-exposed", check_ids: ["aws-ec2-public-ip"], frameworks: ["SOC2"] },
    failing_checks: [{ check_id: "aws-ec2-public-ip", title: "EC2 instance has a public IP", severity: "low", remediation: "Remove the public IP.", resources: 70 }],
    failing_resources: 70,
  }),
  ctl("CIS-AWS-2.1", "S3 buckets not public", "not_assessed", { stale_clouds: ["aws"] }),
  ctl("SEC-DNS-1.1", "DNS not dangling", "partial"),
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
      { id: "c7", name: "pg-staging", reason: "partial_streak", partial_streak: 5, last_success_at: new Date(Date.now() - 2 * 3600_000).toISOString() },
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
  );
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

test("failing controls are ranked by severity, then resources, and say how many resources fail", async () => {
  mockCompliance();
  renderApp("/compliance");

  const section = await screen.findByTestId("failing-section");
  expect(rowTitles(section)).toEqual(["IAM principals hold no privesc", "EC2 not internet-exposed", "Subnets do not auto-assign public IPs"]);
  const counts = within(section).getAllByTestId("failing-resources").map((e) => e.textContent);
  expect(counts).toEqual(["resources unknown", "70 resources", "40 resources"]);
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
  expect(qs.map((s) => s.get("q"))).toEqual(["aws-privesc-18", "aws-privesc-02"]);
  expect(qs.every((s) => s.get("view") === "all")).toBe(true);
  // The cluster's 997 instances never appear as a control-level count that
  // links to a single check's findings.
  expect(screen.queryByText(/997/)).not.toBeInTheDocument();
});

test("a control held back by stale evidence names the connector, the reason and the action", async () => {
  mockCompliance();
  renderApp("/compliance");

  const scope = await screen.findByTestId("scope-aws");
  expect(scope).toHaveTextContent("pg-staging finished partial 5 syncs in a row (last success 2h ago)");
  expect(scope).toHaveTextContent("a failing finding still fails it");
  expect(screen.getByTestId("scope-github")).toHaveTextContent("assessed");

  const section = screen.getByTestId("unassessed-section");
  const reasons = within(section).getAllByTestId("unassessed-reason").map((e) => e.textContent ?? "");
  expect(reasons[0]).toContain("AWS evidence is stale: pg-staging finished partial 5 syncs in a row");
  expect(within(section).getAllByRole("link", { name: "Open connectors →" }).length).toBe(1);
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
