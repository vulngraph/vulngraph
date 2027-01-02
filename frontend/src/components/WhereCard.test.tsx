import { http, HttpResponse } from "msw";
import { fireEvent, render, screen, within } from "@testing-library/react";
import { RouterProvider, createMemoryHistory, createRootRoute, createRouter } from "@tanstack/react-router";
import { describe, expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";
import type { FindingContext, FindingWhere, FindingWhereLine } from "../lib/api";
import { WhereCard } from "./WhereCard";

// The Where card leads every finding page, whatever its kind, with the
// server's where summary: each line, each link, and "unknown — why" for
// missing evidence, never a blank.

const ACCOUNT = "123456789012";
const LONG_IMAGE = `${ACCOUNT}.dkr.ecr.us-east-2.amazonaws.com/team/api-with-a-very-long-repository-name-that-does-not-fit:2.4.1`;

function ln(state: FindingWhereLine["state"], text: string, links?: FindingWhereLine["links"]): FindingWhereLine {
  return links ? { state, text, links } : { state, text };
}

const unknown = (why: string) => ln("unknown", `unknown: ${why}`);

const base = {
  source: "cspm", type: "misconfiguration", severity: "high", title: "A finding", score: 60, score_band: "high",
  known_exploited: false, detected_at: "2026-06-14T00:00:00Z",
  exposure: { internet_facing: false, internet_reachable: false, peers_known: true, privesc_peer_finding: false },
  blast: { count: 0, known: false, truncated: false }, provenance: {}, impact: { dependents: 0, dependents_known: true },
  enrichment_state: "enriched", must_fix_class: "routine", safety_class: "", owner_source: "none", environment: "unknown",
  suppression_known: true, is_suppressed: false, exception_expired: false, notes_known: true, code_links_known: true,
  reasoning_known: true, factors_known: true,
};

const owner = unknown("unowned: no owner tag, CODEOWNERS rule or declaring repository names one");
const env = unknown("checked env/environment/stage/tier tags and metadata, the Kubernetes namespace, an environment declared on the connector or for the account, and a named account id; resource names are not read; none names one");

const kinds: Record<string, { finding: Record<string, unknown>; where: FindingWhere; expect: Record<string, string>; links: string[] }> = {
  package: {
    finding: { source: "supply_chain", type: "vulnerable_dependency", resource_type: "package", resource_id: "pkg:pypi/brotlicffi@1.2.0.1", known_exploited: true },
    where: {
      kind: "package",
      what: ln("known", "Python package brotlicffi 1.2.0.1", [{ label: "brotlicffi", kind: "asset", id: "pkg:pypi/brotlicffi@1.2.0.1" }]),
      location: ln("known", `in 12 container images (team/api 2.3.0–2.4.1) in account ${ACCOUNT}, us-east-2`,
        [{ label: "team/api:2.4.1", kind: "asset", id: "image/sha256:a" }]),
      running: unknown("5 container runtimes have no workload inventory (3 EKS clusters, 2 Lambda functions)"),
      exposure: unknown("no workload running it is known, so whether it is internet-exposed is not measured"),
      blast: unknown("a package has no blast radius of its own; its reach is that of the workloads running it; 12 container images ship it"),
      origin: unknown("no repository SBOM has been read (40 unread), and no image is linked to a repository"),
      owner, environment: env,
      fix: ln("known", "Rebuild the image with brotlicffi 1.2.1.0."),
    },
    expect: { location: "in 12 container images", running: "3 EKS clusters", blast: "no blast radius of its own" },
    links: ["team/api:2.4.1 →"],
  },
  cspm: {
    finding: { resource_type: "iam_user", resource_id: `arn:aws:iam::${ACCOUNT}:root` },
    where: {
      kind: "cloud",
      what: ln("known", "IAM user root", [{ label: "root", kind: "asset", id: `arn:aws:iam::${ACCOUNT}:root` }]),
      location: ln("known", `in AWS account ${ACCOUNT}, global (not tied to a region)`, [{ label: "root", kind: "asset", id: `arn:aws:iam::${ACCOUNT}:root` }]),
      running: ln("not_applicable", "does not apply: an IAM user is not a workload"),
      exposure: ln("possible", "possibly: its settings allow internet access, but no path is confirmed"),
      blast: unknown("the root user holds every permission in its account, so its reach is the whole account, which the blast radius does not count"),
      origin: unknown("no repository is linked to it: no IaC state or deploy link names one"),
      owner, environment: env,
      fix: ln("known", "Enable MFA on the root user."),
    },
    expect: { location: `AWS account ${ACCOUNT}`, running: "not a workload", exposure: "possibly:" },
    links: ["root →"],
  },
  exposure: {
    finding: { type: "exposure", resource_type: "lambda_function", resource_id: "arn:fn", blast: { count: 4, known: true, truncated: false } },
    where: {
      kind: "cloud",
      what: ln("known", "Lambda function webhook", [{ label: "webhook", kind: "asset", id: "arn:fn" }]),
      location: ln("known", `in AWS account ${ACCOUNT}, eu-central-1`),
      running: ln("yes", "yes: it was present in the latest sync"),
      exposure: ln("yes", "yes: internet-exposed (confirmed)", [{ label: "webhook", kind: "asset", id: "arn:fn" }]),
      blast: ln("yes", "reaches at least 4 other assets (3 IAM roles, 1 S3 bucket)", [{ label: "role-a", kind: "asset", id: "arn:role-a" }]),
      origin: unknown("no repository is linked to it: no IaC state or deploy link names one"),
      owner, environment: env,
      fix: ln("known", "Remove the public statement."),
    },
    expect: { exposure: "internet-exposed (confirmed)", blast: "reaches at least 4" },
    links: ["role-a →", "graph →"],
  },
  iac: {
    finding: { source: "iac", resource_type: "github_repo", resource_id: "org/storage" },
    where: {
      kind: "iac",
      what: ln("known", "Kubernetes pod Pod/web declared in code", [{ label: "storage", kind: "asset", id: "org/storage" }]),
      location: ln("known", "in repository org/storage, file k8s/pod.yaml line 12", [{ label: "storage", kind: "asset", id: "org/storage" }]),
      running: ln("yes", "yes: deployed as 1 resource, 1 still with the same finding open", [{ label: "arn:pod", kind: "finding", id: "live-1" }]),
      exposure: unknown("it is code, not a deployed resource; exposure is measured on what is deployed"),
      blast: ln("yes", "reaches 24 other assets"),
      origin: ln("known", "the repository's own code: org/storage"),
      owner, environment: env,
      fix: ln("known", "Remove the privileged: true flag."),
    },
    expect: { location: "k8s/pod.yaml line 12", running: "deployed as 1 resource" },
    links: ["arn:pod →"],
  },
  ciem: {
    finding: { type: "ciem_privesc", resource_type: "iam_role", resource_id: "arn:role" },
    where: {
      kind: "cloud",
      what: ln("known", "IAM role deploy-role"),
      location: ln("known", `in AWS account ${ACCOUNT}, global (not tied to a region)`),
      running: ln("not_applicable", "does not apply: an IAM role is not a workload"),
      exposure: ln("yes", "yes: reachable from an internet-exposed asset"),
      blast: ln("yes", "reaches at least 1 other asset (1 EC2 instance); a lower bound: AWS grants are not modelled"),
      origin: ln("known", "org/infra, the repository that deploys it (medium confidence)", [{ label: "org/infra", kind: "asset", id: "org/infra" }]),
      owner: ln("known", "@platform (from an owner tag on the resource)"), environment: ln("known", "prod"),
      fix: ln("known", "Scope the permissions."),
    },
    expect: { exposure: "reachable from an internet-exposed asset", origin: "org/infra", owner: "@platform" },
    links: ["org/infra →"],
  },
  github: {
    finding: { resource_type: "github_workflow", resource_id: "wf-1" },
    where: {
      kind: "github",
      what: ln("known", "GitHub workflow org/app/.github/workflows/ci.yml"),
      location: ln("known", "in GitHub repository org/app, .github/workflows/ci.yml"),
      running: ln("not_applicable", "does not apply: a repository or workflow setting, not a running workload"),
      exposure: ln("no", "no: no internet exposure was found"),
      blast: ln("yes", "reaches 80 other assets"),
      origin: ln("known", "the repository itself: org/app", [{ label: "org/app", kind: "asset", id: "org/app" }]),
      owner, environment: env,
      fix: ln("known", "Use GitHub-hosted runners."),
    },
    expect: { location: "in GitHub repository org/app", origin: "the repository itself" },
    links: ["org/app →"],
  },
  code: {
    finding: { source: "ghas_code_scanning", type: "code_vulnerability", resource_type: "github_repo", resource_id: "org/app" },
    where: {
      kind: "code",
      what: ln("known", "A flaw in source code: SQL injection", [{ label: "app", kind: "asset", id: "org/app" }]),
      location: ln("known", "in GitHub repository org/app"),
      running: unknown("the alert is in source code, and no deployed workload is linked to that code"),
      exposure: unknown("it is code, not a deployed resource; exposure is measured on what is deployed"),
      blast: ln("yes", "reaches 3 other assets"),
      origin: ln("known", "the repository itself: org/app", [{ label: "org/app", kind: "asset", id: "org/app" }]),
      owner, environment: env,
      fix: unknown("the source of this finding gave no fix"),
    },
    expect: { running: "source code", exposure: "it is code" },
    links: ["org/app →"],
  },
  secret: {
    finding: { source: "ghas_secrets", type: "exposure", resource_type: "github_repo", resource_id: "org/app" },
    where: {
      kind: "secret",
      what: ln("known", "A leaked AWS Access Key secret"),
      location: ln("known", "in GitHub repository org/app"),
      running: ln("yes", "yes: GitHub reports the secret still works"),
      exposure: ln("not_applicable", "does not apply: a leaked secret is exposed to whoever can read the repository"),
      blast: unknown("what a leaked secret unlocks is not recorded, so its reach cannot be measured"),
      origin: ln("known", "the repository itself: org/app"),
      owner, environment: env,
      fix: unknown("the source of this finding gave no fix"),
    },
    expect: { running: "still works", fix: "gave no fix" },
    links: [],
  },
};

function mount(finding: Record<string, unknown>) {
  server.use(
    meHandler("viewer"),
    http.get("/api/findings/f1", () => HttpResponse.json({ ...base, id: "f1", ...finding })),
    http.get("/api/beliefs/f1", () => new HttpResponse(null, { status: 404 })),
    http.get("/api/assets/:id/blast-radius", () => HttpResponse.json({ seed_id: "x", max_depth: 2, reachable: 0, truncated: false, sentinels: [], assets: [], edges: [] })),
    http.get("/api/assets/:id/locations", () => HttpResponse.json({ asset_id: "x", image_count: 0, running_image_count: 0, accounts: [], truncated: false, running_truncated: false, other_runner_count: 0, other_runners_known: true, other_runners_at_least: false, images: [] })),
    http.get("/api/assets/:id/escalation-paths", () => HttpResponse.json({ chains: 0, truncated: false, paths: [] })),
    http.post("/api/graph/cypher", () => HttpResponse.json({ nodes: [], edges: [], truncated: false })),
  );
  renderApp("/investigate/findings/f1");
}

const LINES = ["location", "running", "exposure", "blast", "origin", "owner", "environment", "fix"] as const;

describe("Where card, per finding type", () => {
  test.each(Object.entries(kinds))("%s: every line, with its state, text and links", async (_kind, c) => {
    mount({ ...c.finding, where: c.where });
    const card = await screen.findByTestId("where-card");
    const disclosure = within(card).queryByText("Why these are unknown");
    if (disclosure) fireEvent.click(disclosure);
    expect(within(card).getByText(c.where.what.text)).toBeInTheDocument();
    for (const key of LINES) {
      const row = within(card).getByTestId(`where-${key}`);
      // `contents` rows: read the dd the row wraps.
      expect(row).toHaveAttribute("data-state", c.where[key].state);
      expect(within(card).getByText(c.where[key].text)).toBeInTheDocument();
    }
    for (const [key, has] of Object.entries(c.expect)) {
      expect(c.where[key as (typeof LINES)[number]].text).toContain(has);
    }
    for (const label of c.links) {
      expect(within(card).getByRole("link", { name: label })).toBeInTheDocument();
    }
    // An unknown line says why, never a bare "unknown"; a possible one says "possibly".
    for (const key of LINES) {
      if (c.where[key].state === "unknown") expect(c.where[key].text).toMatch(/^unknown: .+/);
      if (c.where[key].state === "possible") expect(c.where[key].text).toMatch(/^possibly: .+/);
      // Uncertain answers read amber, whatever line they are on.
      const text = within(card).getByText(c.where[key].text);
      if (c.where[key].state === "unknown" || c.where[key].state === "possible") expect(text).toHaveClass("text-amber");
    }
  });

  test("the verdict comes before the Where card and score factors", async () => {
    mount({ ...kinds.package.finding, where: kinds.package.where, factors: [{ source: "kev", points: 30, detail: "known exploited" }] });
    const card = await screen.findByTestId("where-card");
    const verdict = screen.getByTestId("verdict");
    const how = screen.getByTestId("how-decided");
    expect(verdict.compareDocumentPosition(card) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(verdict.compareDocumentPosition(screen.getByText("Why score 60")) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    expect(how.tagName).toBe("DETAILS");
    expect(how).not.toHaveAttribute("open");
  });

  test("links open the asset and finding pages they name", async () => {
    mount({ ...kinds.iac.finding, where: kinds.iac.where });
    const card = await screen.findByTestId("where-card");
    expect(within(card).getByRole("link", { name: "arn:pod →" })).toHaveAttribute("href", "/investigate/findings/live-1");
    expect(within(card).getByRole("link", { name: kinds.iac.where.what.text })).toHaveAttribute("href", "/investigate/assets/org%2Fstorage");
  });

  test("an older server without a where block renders no card, and the page still renders", async () => {
    mount(kinds.cspm.finding);
    expect(await screen.findByText("A finding")).toBeInTheDocument();
    expect(screen.queryByTestId("where-card")).not.toBeInTheDocument();
  });
});

// jsdom has no layout, so containment is checked by the rule that guarantees
// it in a browser: every text in the card sits in an element that wraps
// anywhere (overflow-wrap: anywhere), and nothing in it refuses to wrap.
describe("Where card text stays inside its box", () => {
  test("a long image name and every line wrap anywhere", async () => {
    const where = { ...kinds.package.where, location: ln("known", `in 1 container image (${LONG_IMAGE})`, [{ label: LONG_IMAGE, kind: "asset", id: "image/x" }]) };
    mount({ ...kinds.package.finding, where });
    const card = await screen.findByTestId("where-card");
    expect(card).toHaveClass("min-w-0");
    const walker = document.createTreeWalker(card, NodeFilter.SHOW_TEXT);
    let checked = 0;
    for (let n = walker.nextNode(); n; n = walker.nextNode()) {
      if (!n.textContent?.trim()) continue;
      checked++;
      let el = n.parentElement;
      let wraps = false;
      while (el && el !== card.parentElement) {
        expect(el.className).not.toMatch(/whitespace-nowrap|shrink-0/);
        if (/wrap-anywhere/.test(el.className)) wraps = true;
        el = el.parentElement;
      }
      expect(wraps, `"${n.textContent}" is not in a wrap-anywhere element`).toBe(true);
    }
    expect(checked).toBeGreaterThan(10);
  });
});

// The slide-over has no #blast-radius or #fix section, so it draws no link to one.
describe("Where card in the slide-over", () => {
  test("links only to sections that exist where it is drawn", async () => {
    const f = { ...base, id: "f1", ...kinds.exposure.finding, remediation: "Remove the public statement. Then check the logs.", where: kinds.exposure.where };
    const root = createRootRoute({ component: () => <WhereCard finding={f as unknown as FindingContext} /> });
    const router = createRouter({ routeTree: root, history: createMemoryHistory({ initialEntries: ["/"] }) });
    render(<RouterProvider router={router} />);
    const card = await screen.findByTestId("where-card");
    expect(within(card).queryByRole("link", { name: "graph →" })).not.toBeInTheDocument();
    expect(within(card).queryByRole("link", { name: "details →" })).not.toBeInTheDocument();
    expect(card.querySelector('a[href^="#"]')).toBeNull();
  });
});

test("unknown explanations and declarations remain available in the disclosure", async () => {
  const f = { ...base, id: "f1", ...kinds.cspm.finding, where: kinds.cspm.where };
  const root = createRootRoute({ component: () => <WhereCard finding={f as unknown as FindingContext} isAdmin /> });
  const router = createRouter({ routeTree: root, history: createMemoryHistory({ initialEntries: ["/"] }) });
  render(<RouterProvider router={router} />);
  const card = await screen.findByTestId("where-card");
  expect(within(card).getByText(/Not established:/)).toHaveTextContent("owner");
  fireEvent.click(within(card).getByText("Why these are unknown"));
  expect(within(card).getByRole("link", { name: "+ Declare owner" })).toHaveAttribute("href", "/settings?sub=ownership");
  expect(within(card).getByRole("link", { name: "+ Declare repo" })).toHaveAttribute("href", "/settings?sub=knowledge");
});
