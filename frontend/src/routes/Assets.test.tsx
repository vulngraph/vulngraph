import { delay, http, HttpResponse } from "msw";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";

const facets = {
  total: 6,
  kinds: [
    { id: "resource", label: "Cloud & infrastructure", definition: "Deployed things in a cloud account or cluster.", count: 3 },
    { id: "code", label: "Code", definition: "Source repositories and their CI workflows.", count: 1 },
    { id: "software", label: "Software", definition: "Software versions found installed.", count: 2 },
    { id: "identity", label: "Identities", definition: "Who or what can act.", count: 0 },
  ],
  by_provider: { aws: 3, github: 1, unattributed: 2 },
  by_type: { ec2_instance: 2, github_repo: 1, package: 2 },
  by_region: { "eu-west-1": 2 },
  accounts: [{ id: "123456789012", name: "payments-prod", count: 2 }],
  tag_keys: { known: true, truncated: false, items: [{ value: "team", count: 2 }] },
  owners: { known: true, truncated: false, items: [{ value: "payments", count: 2 }] },
  unknown_counts: ["environment", "running"],
};

// The facets answer within the kind asked for, and say which.
function facetsFor(request: Request) {
  return { ...facets, kind: new URL(request.url).searchParams.get("kind") ?? "" };
}

const base = {
  graph_base_score: 0, risk_known: true, finding_count: 0, max_score: 0, last_seen: "2026-06-14T00:00:00Z",
  environment: "unknown", environment_source: "", owner_known: false, why_known: true, exposure_known: true,
};
const ec2 = {
  ...base, id: "i-1", name: "web", type: "ec2_instance", kind: "resource", provider: "aws", region: "eu-west-1",
  public_ip: "203.0.113.3", account_id: "123456789012", account_name: "payments-prod", finding_count: 4, max_score: 86,
  risk_band: "page", environment: "prod", environment_source: "tag:env", exposure_tier: "possible",
  owner_known: true, owner: { team: "payments", source: "tag", evidence: "tag:team" },
  why: { finding_id: "f-1", title: "OpenSSH regreSSHion", check_id: "CVE-2024-6387", score: 86, kev: true,
    must_fix_class: "must_fix", must_fix_reason: "internet-reachable · KEV · blast 12", any_kev: true, must_fix_count: 1, issues: 4, issues_at_least: false },
};
const repo = { ...base, id: "org/app", name: "app", type: "github_repo", kind: "code", provider: "github", region: "global" };
const footprint = { known: true, images: 3, hosts: 1, repos: 0, workloads: 0, running_images: 0, running: "unknown",
  running_why: "installed on 1 host; whether a process loads it is not collected", top: [{ id: "image/sha256:aa", name: "registry.example/app:v1", type: "container_image" }] };
const libssl = { ...base, id: "pkg:deb/debian/libssl3t64@3.5.6", name: "libssl3t64", type: "package", kind: "software", provider: "", region: "global",
  finding_count: 12, max_score: 97, risk_band: "page", footprint, why: { ...ec2.why, title: "OpenSSL overflow", check_id: "CVE-2025-1", issues: 9 } };
const openssl = {
  ...libssl, id: "pkg:deb/debian/openssl@3.5.6", name: "openssl",
  group: { label: "openssl 3.5.6", packages: ["openssl", "libssl3t64"], issues: 9, issues_known: true, issues_at_least: false },
  members: [libssl],
};

function serve(list: (url: URL) => Record<string, unknown>) {
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/facets", ({ request }) => HttpResponse.json(facetsFor(request))),
    http.get("/api/assets", ({ request }) => HttpResponse.json(list(new URL(request.url)))),
  );
}

test("keyboard navigation highlights and opens an asset", async () => {
  serve(() => ({ items: [ec2, { ...ec2, id: "asset-two", name: "other asset" }] }));
  renderApp("/investigate/assets");
  const first = (await screen.findByText("web")).closest("tr")!;
  const second = screen.getByText("other asset").closest("tr")!;
  fireEvent.keyDown(document.body, { key: "j" });
  expect(first).toHaveClass("ring-1");
  fireEvent.keyDown(document.body, { key: "j" });
  expect(second).toHaveClass("ring-1");
  fireEvent.keyDown(document.body, { key: "Enter" });
  expect(await screen.findByRole("dialog")).toBeInTheDocument();
});

test("shows table skeletons while assets load", async () => {
  server.use(meHandler("viewer"), http.get("/api/assets", async () => { await delay(200); return HttpResponse.json({ items: [ec2] }); }));
  renderApp("/investigate/assets");
  expect(await screen.findByLabelText("Loading assets")).toHaveAttribute("aria-busy", "true");
  expect(await screen.findByText("web")).toBeInTheDocument();
});

test("the page opens on cloud resources, defines each kind, and switches kind", async () => {
  const kinds: string[] = [];
  serve((u) => {
    const k = u.searchParams.get("kind") ?? "";
    kinds.push(k);
    return { items: k === "code" ? [repo] : [ec2], sort: "last_seen" };
  });

  renderApp("/investigate/assets");

  expect(await screen.findByText("web")).toBeInTheDocument();
  expect(kinds[0]).toBe("resource");
  expect(screen.getByText("Deployed things in a cloud account or cluster.")).toBeInTheDocument();
  const tabs = screen.getByRole("tablist", { name: "Asset kind" });
  fireEvent.click(within(tabs).getByRole("tab", { name: /Code/ }));
  expect(await screen.findByText("app")).toBeInTheDocument();
  expect(kinds).toContain("code");
  expect(screen.getByText("Source repositories and their CI workflows.")).toBeInTheDocument();
});

test("a row explains its risk, owner, account, environment and exposure", async () => {
  serve(() => ({ items: [ec2], sort: "last_seen" }));

  renderApp("/investigate/assets");

  const row = (await screen.findByText("web")).closest("tr")!;
  const cells = within(row);
  expect(cells.getByText("86")).toBeInTheDocument();
  // What the number means is said once, on the header, not on every row.
  expect(cells.queryByText(/worst finding/i)).not.toBeInTheDocument();
  expect(screen.getByRole("columnheader", { name: "Risk" })).toHaveAttribute("title", expect.stringMatching(/worst open finding/));
  expect(cells.getByText("4 findings")).toBeInTheDocument();
  expect(cells.getByText("OpenSSH regreSSHion")).toBeInTheDocument();
  expect(cells.getByText("CVE-2024-6387")).toBeInTheDocument();
  expect(cells.getByText("must fix")).toBeInTheDocument();
  expect(cells.getByText("internet-reachable · KEV · blast 12")).toBeInTheDocument();
  expect(cells.getByText("payments")).toBeInTheDocument();
  expect(cells.getByText("from tag")).toBeInTheDocument();
  expect(cells.getByText("payments-prod")).toBeInTheDocument();
  expect(cells.getByText("prod")).toBeInTheDocument();
  expect(cells.getAllByText("Possibly internet-exposed").length).toBe(2); // the why factor and the exposure column
  expect(cells.queryByText("internet?")).not.toBeInTheDocument();
});

// A long owner is cut inside its narrow column, never drawn over ENV and
// EXPOSURE, and its title still gives the whole name.
test("a long owner is truncated with its full name in the title", async () => {
  const team = "repo:example-org/a-very-long-security-automation-repository";
  serve(() => ({ items: [{ ...ec2, owner: { team, source: "iac", evidence: "declared in example-org/infra" } }], sort: "last_seen" }));
  renderApp("/investigate/assets");
  const name = await screen.findByText(team);
  expect(name).toHaveClass("truncate");
  expect(name.parentElement).toHaveAttribute("title", `${team} — declared in example-org/infra`);
  expect(name.closest("td")).toHaveClass("overflow-hidden");
});

// A Kubernetes type's list says which clusters no Kubernetes connector reads
// inside: an empty list there is not "none".
test("a Kubernetes type's list names the clusters nothing reads inside", async () => {
  serve(() => ({ items: [], sort: "last_seen" }));
  server.use(http.get("/api/assets/kubernetes-coverage", () => HttpResponse.json({
    clusters: [{ cluster_id: "arn:aws:eks:eu-west-1:111111111111:cluster/example", name: "example", type: "eks_cluster", account_id: "111111111111",
      region: "eu-west-1", covered: false, state: "no_connector", reason: "no Kubernetes connector for this cluster", detail: "d", guidance: "g" }],
    total: 1, uncovered: 1, truncated: false,
  })));
  renderApp("/investigate/assets?kind=all&type=k8s_deployment");
  expect(await screen.findByText(/1 of 1 managed Kubernetes cluster has/)).toBeInTheDocument();
});

test("an unread part says unknown, never zero or none", async () => {
  const unread = { ...ec2, id: "i-2", name: "db", risk_known: false, owner_known: false, owner: undefined, why_known: false, why: undefined, exposure_tier: undefined, exposure_known: false };
  const pkg = { ...libssl, id: "pkg:x", name: "zlib", footprint: { known: false, unknown_reason: "where it is installed could not be read", images: 0, hosts: 0, repos: 0, workloads: 0, running_images: 0, running: "unknown", top: [] } };
  serve(() => ({ items: [unread, pkg], sort: "last_seen" }));

  renderApp("/investigate/assets?kind=all");

  const db = within((await screen.findByText("db")).closest("tr")!);
  expect(db.getAllByText("unknown").length).toBeGreaterThanOrEqual(3);
  expect(db.getByTitle("The exposure claims could not be read")).toBeInTheDocument();
  expect(db.getByText("unknown (finding read failed)")).toBeInTheDocument();
  const zlib = within(screen.getByText("zlib").closest("tr")!);
  expect(zlib.getByText("unknown (where it is installed could not be read)")).toBeInTheDocument();
  expect(zlib.queryByText(/0 images/)).not.toBeInTheDocument();
});

test("an asset whose findings are all unscored reads not scored yet, never a risk", async () => {
  const vol = { ...ec2, id: "vol-1", name: "data-vol", type: "ebs_volume", risk_known: false, finding_count: 0, max_score: 0, risk_band: undefined,
    risk_unknown_reason: "no open finding on it is scored yet, so its risk is unmeasured" };
  const img = { ...base, id: "image/sha256:bb", name: "app-image", type: "container_image", kind: "software", provider: "", region: "global",
    risk_known: false, risk_unknown_reason: "an image's findings are keyed to the packages it ships" };
  serve(() => ({ items: [vol, img], sort: "last_seen" }));

  renderApp("/investigate/assets?kind=all");

  const row = within((await screen.findByText("data-vol")).closest("tr")!);
  expect(row.getByText("not scored yet")).toBeInTheDocument();
  expect(row.queryByText("see packages")).not.toBeInTheDocument();
  // The unmeasured count is unknown, never the 0 the server sends for it.
  expect(row.getByText("unknown")).toHaveAttribute("title", vol.risk_unknown_reason);
  expect(row.queryByText(/0 findings/)).not.toBeInTheDocument();
  expect(row.queryByText("none")).not.toBeInTheDocument();
  expect(within(screen.getByText("app-image").closest("tr")!).getByText("see packages")).toBeInTheDocument();
});

// An image is ranked by its own findings, so its row shows that count, marked
// as not including its packages, never "unknown" beside a ranking it drove.
test("an image row shows its own finding count, not its packages'", async () => {
  const img = { ...base, id: "image/sha256:bb", name: "app-image", type: "container_image", kind: "software", provider: "", region: "global",
    risk_known: false, risk_unknown_reason: "an image's findings are keyed to the packages it ships", own_finding_count: 3 };
  serve(() => ({ items: [img], sort: "last_seen" }));

  renderApp("/investigate/assets?kind=all");

  const row = within((await screen.findByText("app-image")).closest("tr")!);
  expect(row.getByText("3 own, not packages")).toBeInTheDocument();
  expect(row.getByText("see packages")).toBeInTheDocument();
  expect(row.queryAllByText("unknown").filter((el) => el.getAttribute("title") === img.risk_unknown_reason)).toHaveLength(0);
});

// The counts sat under the badge in a narrow column, so "·" wrapped onto a
// line of its own. Each unit is now unbreakable and owns its separator.
test("the finding counts are their own column, each unit unbroken, with the floor marker", async () => {
  const floor = { ...ec2, id: "i-3", name: "big", finding_count: 24572, why: { ...ec2.why, issues: 10881, issues_at_least: true } };
  serve(() => ({ items: [floor], sort: "last_seen" }));

  renderApp("/investigate/assets");

  const row = within((await screen.findByText("big")).closest("tr")!);
  const findings = row.getByText("24,572 findings");
  const cves = row.getByText("· 10,881+ CVEs");
  expect(findings).toHaveClass("whitespace-nowrap");
  expect(cves).toHaveClass("whitespace-nowrap");
  expect(findings.closest("td")).toBe(cves.closest("td"));
  expect(findings.closest("td")).not.toBe(row.getByText("86").closest("td"));
  expect(row.queryByText("·")).not.toBeInTheDocument();
  expect(screen.getByRole("columnheader", { name: "Findings" })).toHaveClass("text-right");
});

test("a long urgency reason is clamped to two lines with all of it on hover", async () => {
  serve(() => ({ items: [ec2], sort: "last_seen" }));

  renderApp("/investigate/assets");

  const row = within((await screen.findByText("web")).closest("tr")!);
  const detail = row.getByTestId("why-detail");
  expect(detail).toHaveClass("line-clamp-2");
  expect(detail).toHaveAttribute("title", "CVE-2024-6387 · KEV · must fix · Possibly internet-exposed · internet-reachable · KEV · blast 12");
});

test("a package says where it is installed and folds its source package's binaries", async () => {
  serve(() => ({ items: [openssl], sort: "risk", rank_window: 1, rank_truncated: false }));

  renderApp("/investigate/assets?kind=software&sort=risk");

  const row = within((await screen.findByText("openssl 3.5.6")).closest("tr")!);
  expect(row.getByText("2 packages: openssl, libssl3t64")).toBeInTheDocument();
  expect(row.getByText("In 3 images · 1 host · 0 repos")).toBeInTheDocument();
  expect(row.getByText(/running: unknown \(installed on 1 host/)).toBeInTheDocument();
  expect(row.getByText("registry.example/app:v1")).toBeInTheDocument();
  expect(row.getByText(/9 CVEs/)).toBeInTheDocument();
  expect(screen.queryByText("libssl3t64")).not.toBeInTheDocument();
  fireEvent.click(row.getByRole("button", { name: /Show the source package's other binaries/ }));
  expect(await screen.findByText("libssl3t64")).toBeInTheDocument();
});

test("filters and the search live in the URL and reach the request, in every sort", async () => {
  const seen: URLSearchParams[] = [];
  serve((u) => {
    seen.push(u.searchParams);
    return { items: [{ ...ec2, matched_on: "matched private IP 10.1.2.3 in 10.1.0.0/16" }], sort: u.searchParams.get("sort") ?? "last_seen", rank_window: 1 };
  });

  renderApp("/investigate/assets?sort=risk&provider=aws&account_id=123456789012");

  expect(await screen.findByText("web")).toBeInTheDocument();
  const first = seen[0]!;
  expect(first.get("sort")).toBe("risk");
  expect(first.get("provider")).toBe("aws");
  expect(first.getAll("account_id")).toEqual(["123456789012"]);
  expect(first.get("kind")).toBe("resource");

  fireEvent.change(screen.getByLabelText("Search assets"), { target: { value: "10.1.0.0/16" } });
  fireEvent.submit(screen.getByLabelText("Search assets").closest("form")!);
  await waitFor(() => expect(seen.some((s) => s.get("q") === "10.1.0.0/16" && s.get("provider") === "aws")).toBe(true));
  expect(await screen.findByText("matched private IP 10.1.2.3 in 10.1.0.0/16")).toBeInTheDocument();

  fireEvent.click(screen.getByRole("button", { name: "KEV" }));
  await waitFor(() => expect(seen.some((s) => s.get("kev") === "true" && s.get("q") === "10.1.0.0/16")).toBe(true));
});

// The filter counts were estate-wide inside a kind tab (an account larger than
// the tab). They are asked for within the tab's kind, and a tab's counts are
// not shown under another tab while its own load.
test("the filter counts are the kind tab's own", async () => {
  const asked: string[] = [];
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/facets", ({ request }) => {
      const kind = new URL(request.url).searchParams.get("kind") ?? "";
      asked.push(kind);
      return HttpResponse.json({ ...facets, kind, by_provider: kind === "code" ? { github: 1 } : { aws: 3 } });
    }),
    http.get("/api/assets", ({ request }) => HttpResponse.json({ items: new URL(request.url).searchParams.get("kind") === "code" ? [repo] : [ec2], sort: "last_seen" })),
  );
  renderApp("/investigate/assets");
  await screen.findByText("web");
  expect(asked[0]).toBe("resource");
  fireEvent.click(screen.getByRole("button", { name: /Provider: all/ }));
  // The menu shows provider ids as stored (aws, github), so match either case.
  expect(screen.getByRole("menuitemradio", { name: /aws/i })).toBeInTheDocument();
  expect(screen.queryByRole("menuitemradio", { name: /github/i })).not.toBeInTheDocument();
  fireEvent.keyDown(document, { key: "Escape" });
  fireEvent.click(within(screen.getByRole("tablist", { name: "Asset kind" })).getByRole("tab", { name: /Code/ }));
  await screen.findByText("app");
  await waitFor(() => expect(asked).toContain("code"));
  fireEvent.click(screen.getByRole("button", { name: /Provider: all/ }));
  expect(await screen.findByRole("menuitemradio", { name: /github/i })).toBeInTheDocument();
  expect(screen.queryByRole("menuitemradio", { name: /aws/i })).not.toBeInTheDocument();
});

// While the kinds loaded, the page drew only "All kinds" and its definition
// over a list of one kind. It draws a placeholder instead.
test("the kind tabs are a placeholder until the kinds arrive", async () => {
  let release: () => void = () => {};
  const gate = new Promise<void>((r) => { release = r; });
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/facets", async ({ request }) => { await gate; return HttpResponse.json(facetsFor(request)); }),
    http.get("/api/assets", () => HttpResponse.json({ items: [ec2], sort: "last_seen" })),
  );
  renderApp("/investigate/assets");
  await screen.findByText("web");
  expect(screen.getByText("Loading kinds…")).toBeInTheDocument();
  expect(screen.queryByRole("tab", { name: /All kinds/ })).not.toBeInTheDocument();
  expect(screen.queryByText(/Every kind of asset together/)).not.toBeInTheDocument();
  release();
  expect(await screen.findByRole("tab", { name: /Cloud & infrastructure/ })).toHaveAttribute("aria-selected", "true");
});

// A failed facets read is not a load that never ends: the tabs still switch
// the list, with no counts, and the page says the counts were not read.
test("a failed facets read keeps the kind tabs, with no counts", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/facets", () => HttpResponse.json({ title: "boom" }, { status: 500 })),
    http.get("/api/assets", () => HttpResponse.json({ items: [ec2], sort: "last_seen" })),
  );
  renderApp("/investigate/assets");
  await screen.findByText("web");
  expect(await screen.findByText(/The kind counts could not be read/)).toBeInTheDocument();
  expect(screen.queryByText("Loading kinds…")).not.toBeInTheDocument();
  expect(screen.getByRole("tab", { name: "Cloud & infrastructure" })).toHaveAttribute("aria-selected", "true");
  expect(screen.getByRole("tab", { name: "All kinds" })).toBeInTheDocument();
});

// The owner menu offered only tag owners: a CODEOWNERS or IaC team the filter
// matches could not be picked. A typed team is offered as itself.
test("the owner menu takes a team it does not list", async () => {
  const owners: (string | null)[] = [];
  serve((u) => { owners.push(u.searchParams.get("owner")); return { items: [ec2], sort: "last_seen" }; });
  renderApp("/investigate/assets");
  await screen.findByText("web");
  fireEvent.click(screen.getByRole("button", { name: /Owner: any/ }));
  fireEvent.change(screen.getByLabelText("filter…"), { target: { value: "repo:example-org/infra" } });
  fireEvent.click(screen.getByRole("menuitemradio", { name: /Owner: repo:example-org\/infra/ }));
  await waitFor(() => expect(owners).toContain("repo:example-org/infra"));
});

test("the provider menu names assets tied to no cloud account", async () => {
  serve(() => ({ items: [ec2], sort: "last_seen" }));
  renderApp("/investigate/assets");
  await screen.findByText("web");
  fireEvent.click(screen.getByRole("button", { name: /Provider: all/ }));
  expect(screen.getByRole("menuitemradio", { name: /no cloud account/ })).toBeInTheDocument();
  expect(screen.queryByText("unattributed")).not.toBeInTheDocument();
});

test("CSV export reads every page with the view's filters", async () => {
  const exports: URLSearchParams[] = [];
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/facets", ({ request }) => HttpResponse.json(facetsFor(request))),
    http.get("/api/assets", ({ request }) => {
      const u = new URL(request.url);
      if (u.searchParams.get("limit") === "100") exports.push(u.searchParams);
      const second = u.searchParams.get("cursor") === "p2";
      return HttpResponse.json({ items: [second ? { ...ec2, id: "i-9", name: "web-9" } : ec2], next_cursor: second ? "" : "p2", sort: "last_seen" });
    }),
  );
  const downloads: string[] = [];
  const origClick = HTMLAnchorElement.prototype.click;
  HTMLAnchorElement.prototype.click = function (this: HTMLAnchorElement) { downloads.push(this.href); };
  try {
    renderApp("/investigate/assets?provider=aws");
    await screen.findByText("web");
    fireEvent.click(screen.getByRole("button", { name: /Export CSV/ }));
    await waitFor(() => expect(exports).toHaveLength(2));
    expect(exports.every((s) => s.get("provider") === "aws")).toBe(true);
    await waitFor(() => expect(downloads).toHaveLength(1));
    const text = decodeURIComponent(downloads[0]!.replace(/^data:text\/csv;charset=utf-8,/, ""));
    expect(text).toContain("web-9");
    expect(text.split("\n")[0]).toContain("risk_worst_finding");
  } finally {
    HTMLAnchorElement.prototype.click = origClick;
  }
});

// A cursor the server refuses (one cut before an upgrade changed the list
// order) is not resent: the list restarts from its first page.
test("a refused cursor restarts the list instead of resending it", async () => {
  const cursors: string[] = [];
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/facets", ({ request }) => HttpResponse.json(facetsFor(request))),
    http.get("/api/assets", ({ request }) => {
      const c = new URL(request.url).searchParams.get("cursor") ?? "";
      cursors.push(c);
      if (c === "old") {
        return HttpResponse.json({ title: "Bad Request", status: 400, detail: "invalid cursor" }, { status: 400 });
      }
      return HttpResponse.json({ items: [ec2], next_cursor: "old", sort: "last_seen" });
    }),
  );

  renderApp("/investigate/assets");

  fireEvent.click(await screen.findByRole("button", { name: "Load more" }));
  await waitFor(() => expect(cursors).toEqual(["", "old", ""]));
  expect(await screen.findByText("web")).toBeInTheDocument();
  expect(cursors.filter((c) => c === "old")).toHaveLength(1);
});

// Two DNS records with one name (an A and an AAAA) read as duplicate rows;
// each row names its record type.
test("DNS records with one name show their record type", async () => {
  const rec = (id: string, type: string) => ({ ...ec2, id, name: "*.app.example.com", type: "dns_record", public_ip: undefined, metadata: { type } });
  serve(() => ({ items: [rec("r-a", "A"), rec("r-aaaa", "AAAA")], sort: "last_seen" }));

  renderApp("/investigate/assets");

  expect(await screen.findAllByText("*.app.example.com")).toHaveLength(2);
  expect(screen.getByText("A")).toBeInTheDocument();
  expect(screen.getByText("AAAA")).toBeInTheDocument();
});

// Sibling workflows share a long prefix, so a phone truncating the name shows
// every row as "ClickHouse/zli…". The name wraps there instead.
test("a row shows the whole name on a phone", async () => {
  const wf = { ...repo, id: "wf-1", type: "github_workflow", name: "ClickHouse/zlib-ng/.github/workflows/release.yml" };
  serve(() => ({ items: [wf], sort: "last_seen" }));

  renderApp("/investigate/assets?kind=code");

  const name = await screen.findByText(wf.name);
  expect(name).toHaveClass("max-md:wrap-anywhere", "md:truncate");
  expect(screen.getByText("GitHub workflow")).toBeInTheDocument();
});

test("row actions are reachable from a keyboard-focusable menu", async () => {
  serve(() => ({ items: [ec2], sort: "last_seen" }));

  renderApp("/investigate/assets");

  await screen.findByText("web");
  const actions = screen.getByRole("button", { name: "Actions for web" });
  expect(actions).toHaveAttribute("aria-expanded", "false");
  fireEvent.click(actions);
  expect(screen.getByRole("menuitemradio", { name: /Detail/ })).toBeInTheDocument();
  expect(screen.getByRole("menuitemradio", { name: /Ask AI/ })).toBeInTheDocument();
});

test("the kind tabs move with the arrow keys and label their panel", async () => {
  const kinds: string[] = [];
  serve((u) => { kinds.push(u.searchParams.get("kind") ?? ""); return { items: [ec2], sort: "last_seen" }; });

  renderApp("/investigate/assets");

  await screen.findByText("web");
  const tabs = screen.getByRole("tablist", { name: "Asset kind" });
  const resource = within(tabs).getByRole("tab", { name: /Cloud & infrastructure/ });
  expect(resource).toHaveAttribute("aria-selected", "true");
  expect(screen.getByRole("tabpanel")).toHaveAttribute("aria-labelledby", resource.id);
  fireEvent.keyDown(resource, { key: "ArrowRight" });
  await waitFor(() => expect(kinds).toContain("code"));
  fireEvent.keyDown(resource, { key: "End" });
  await waitFor(() => expect(within(tabs).getByRole("tab", { name: /All kinds/ })).toHaveAttribute("aria-selected", "true"));
});

test("a finding filter says it is cut from its kind's top 2,000", async () => {
  serve(() => ({ items: [ec2], sort: "risk", rank_window: 2000, rank_truncated: true }));
  renderApp("/investigate/assets?sort=risk&provider=aws&kev=true");
  expect(await screen.findByText(/Limited to the top 2,000 cloud and infrastructure resources with open findings/)).toBeInTheDocument();
});

test("the plain page opens worst risk first, and says the unscored assets follow", async () => {
  const sorts: (string | null)[] = [];
  serve((u) => { sorts.push(u.searchParams.get("sort")); return { items: [ec2], sort: "risk", rank_window: 1, rank_truncated: false }; });
  renderApp("/investigate/assets");
  expect(await screen.findByText("web")).toBeInTheDocument();
  expect(sorts[0]).toBe("risk");
  expect(screen.getByText(/Assets with no open findings follow, by stored risk, highest first, with unscored assets last/)).toBeInTheDocument();
});

// The caption says the order the server gives each ranked sort: only the
// findings order's tail is newest first, and it ranks by count, not "worst".
test("the ranking caption names each ranked sort's own order", async () => {
  const { rankTailCaption } = await import("./Assets");
  const risk = rankTailCaption("risk", "the top 2,000", true);
  expect(risk).toContain("riskiest first");
  expect(risk).toContain("follows by stored risk, highest first, with unscored assets last");
  expect(risk).not.toContain("newest first");
  const findings = rankTailCaption("findings", "the top 2,000", true);
  expect(findings).toContain("most open findings first");
  expect(findings).toContain("follows newest first");
  expect(findings).not.toContain("worst");
});

test("the URL sort param still picks another order", async () => {
  const sorts: (string | null)[] = [];
  serve((u) => { sorts.push(u.searchParams.get("sort")); return { items: [ec2], sort: "last_seen" }; });
  renderApp("/investigate/assets?sort=last_seen");
  expect(await screen.findByText("web")).toBeInTheDocument();
  expect(sorts[0]).toBeNull();
  expect(screen.queryByText(/Ranked from the/)).not.toBeInTheDocument();
});

test("a tag's empty value is a tag of its own, not any value", async () => {
  const tags: string[][] = [];
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/facets", ({ request }) => HttpResponse.json(facetsFor(request))),
    http.get("/api/assets/tag-values", () => HttpResponse.json({ key: "team", truncated: false, values: [{ value: "", count: 1 }, { value: "payments", count: 2 }] })),
    http.get("/api/assets", ({ request }) => {
      tags.push(new URL(request.url).searchParams.getAll("tag"));
      return HttpResponse.json({ items: [ec2], sort: "last_seen" });
    }),
  );
  renderApp("/investigate/assets");
  await screen.findByText("web");
  fireEvent.click(screen.getByRole("button", { name: "Add tag" }));
  fireEvent.click(screen.getByRole("menuitemradio", { name: /team/ }));
  fireEvent.click(await screen.findByRole("button", { name: /Tag: team=/ }));
  fireEvent.click(await screen.findByRole("menuitemradio", { name: /\(empty value\)/ }));
  await waitFor(() => expect(tags.some((t) => t.includes("team="))).toBe(true));
  expect(tags.some((t) => t.includes("team"))).toBe(false);
});

test("an export that hits its request bound says it is incomplete and why", async () => {
  server.use(
    meHandler("viewer"),
    http.get("/api/assets/facets", ({ request }) => HttpResponse.json(facetsFor(request))),
    http.get("/api/assets", ({ request }) => {
      const c = new URL(request.url).searchParams.get("cursor") ?? "0";
      // An environment-filtered page can be empty and still continue.
      return HttpResponse.json({ items: c === "0" ? [ec2] : [], next_cursor: String(Number(c) + 1), sort: "last_seen", scan_partial: true });
    }),
  );
  const origClick = HTMLAnchorElement.prototype.click;
  HTMLAnchorElement.prototype.click = () => {};
  try {
    renderApp("/investigate/assets?environment=prod");
    await screen.findByText("web");
    fireEvent.click(screen.getByRole("button", { name: /Export CSV/ }));
    expect(await screen.findByText(/The export is incomplete: it stopped after 100 requests: the environment filter/)).toBeInTheDocument();
  } finally {
    HTMLAnchorElement.prototype.click = origClick;
  }
});

test("a row in an admin-excluded region says it is last known", async () => {
  serve(() => ({ items: [{ ...ec2, excluded_region: true }, { ...ec2, id: "i-2", name: "web-2" }], sort: "last_seen" }));
  renderApp("/investigate/assets?sort=last_seen");
  expect(await screen.findByText("web-2")).toBeInTheDocument();
  const marks = screen.getAllByTestId("excluded-region");
  expect(marks).toHaveLength(1);
  expect(marks[0]).toHaveTextContent("region excluded · last known");
});
