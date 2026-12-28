import { http, HttpResponse } from "msw";
import { fireEvent, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import { server } from "../test/setup";
import { meHandler } from "../test/handlers";
import { renderApp } from "../test/render";
import { countFederatedEdges, federationPaths, iamLastUsedDays } from "./Identity";

// The census the backend returns for an estate. Representative fixture
// numbers exercising the shape: humans behind IAM console principal rows,
// account roots and key-only service users excluded, workload identities
// across multiple providers, and IAM roles split between workload identities
// and the human SSO federation surface.
const censusHumans = {
  distinct: 150,
  distinct_known: true,
  with_corporate_email: 100,
  console_principals: 400,
  by_provider: { aws: 150 },
  excluded: {
    root_principals: 40,
    programmatic: 300,
    programmatic_distinct: 250,
    console_access_unknown: 0,
    inactive_principals: 50,
  },
  federation: {
    directory_identities: 0,
    directory_by_provider: {},
    sso_permission_sets: 250,
    sso_groups: 150,
    sso_group_assignments: 100,
    sso_user_assignments: 0,
    sso_federation_roles: 300,
    saml_federation_roles: 0,
  },
};

function censusHandler(overrides: Record<string, unknown> = {}) {
  return http.get("/api/identity/summary", () =>
    HttpResponse.json({
      humans: censusHumans,
      workloads: {
        total: 5000,
        by_provider: { aws: 3000, gcp: 1700, kubernetes: 280, azure: 20 },
        by_type: {
          iam_role: 3000,
          gcp_service_account: 1700,
          k8s_service_account: 280,
          azure_service_principal: 20,
        },
        gcp_default_service_accounts: 250,
        programmatic_iam_users: 250,
        roles_referenced_not_collected: 5,
      },
      roles: {
        total: 10000,
        by_class: { unattributed: 6000, workload: 3000, platform: 700, human_federation: 300 },
        stale_by_class: { unattributed: 1500, workload: 1000, platform: 100, human_federation: 20 },
        unlisted_by_class: {},
        roles_known: true,
        accounts_unread: [],
      },
      admins: { confirmed: 0, unconfirmed: 0, unconfirmed_by_reason: {}, principals: [], principals_truncated: false, unknown: 0, unknown_by_reason: {} },
      staleness: {
        threshold_days: 30,
        stale_by_type: { iam_role: 2500, iam_user: 5 },
        total_by_type: { iam_role: 10000, iam_user: 800 },
        stale_accounts: [
          { account_id: "999900001111", provider: "aws", count: 2500, last_seen: "2026-06-19T19:50:53Z", age_days: 60 },
        ],
        stale_accounts_total: 1,
        stale_accounts_truncated: false,
      },
      generated_at: "2026-08-21T12:00:00Z",
      ...overrides,
    }),
  );
}

// The page's list tabs page through /api/assets independently of the census.
// Stubbed empty so the tile assertions are about the census alone.
function emptyAssetsHandler() {
  return http.get("/api/assets", () => HttpResponse.json({ items: [], next_cursor: "" }));
}

// The three headline tiles must come from the census endpoint, not from
// arithmetic on /api/assets/summary. If they ever regress to by_type math the
// people tile shows 800 instead of 150 and this test fails.
test("Identity tiles report the backend census, not asset-row arithmetic", async () => {
  server.use(meHandler("viewer"), censusHandler(), emptyAssetsHandler());

  renderApp("/investigate/identity");

  // People: the deduplicated headcount, with the raw row count still visible.
  expect(await screen.findByText("150")).toBeInTheDocument();
  expect(screen.getByText("People with cloud access")).toBeInTheDocument();
  expect(screen.getByText(/400 IAM users with console sign-in, counted once per account \(roles are not counted here\)/)).toBeInTheDocument();

  // Every narrowed-away population is named rather than silently dropped.
  expect(screen.getByText(/40 account root/)).toBeInTheDocument();
  expect(screen.getByText(/250 programmatic \(key-only\)/)).toBeInTheDocument();

  // Workloads: cross-cloud, and it says which clouds.
  expect(screen.getByText("5,000")).toBeInTheDocument();
  expect(screen.getByText("Workload identities (all clouds)")).toBeInTheDocument();
  expect(screen.getByText(/3000 AWS · 1700 GCP · 280 K8s · 20 Azure/)).toBeInTheDocument();

  // Roles: the count was always right, the label wasn't.
  expect(screen.getByText("10,000")).toBeInTheDocument();
  expect(screen.getByText("AWS IAM roles by purpose")).toBeInTheDocument();
  expect(screen.getByText(/300 SSO \(human\)/)).toBeInTheDocument();
});

// With no identity source collected the people count was never measured: the
// tile says unknown and why, never "0 people".
test("Identity people tile shows unknown when the count was not measured", async () => {
  const reason = "no identity source is collected: no AWS IAM users and no directory identities";
  server.use(
    meHandler("viewer"),
    censusHandler({ humans: { ...censusHumans, distinct: 0, distinct_known: false, unknown_reason: reason } }),
    emptyAssetsHandler(),
  );

  renderApp("/investigate/identity");

  expect(await screen.findByText("unknown")).toBeInTheDocument();
  expect(screen.getByText(new RegExp(`not measured: ${reason}`))).toBeInTheDocument();
  expect(screen.queryByText(/with a corporate email/)).not.toBeInTheDocument();
  expect(screen.getByText(/the people count above is not measured/)).toBeInTheDocument();
  expect(screen.queryByText(/above are IAM console users only/)).not.toBeInTheDocument();
});

// Zero confirmed admins with unread SCPs is "admin unknown", never "no admins":
// the page names the principals, what is missing and how to read it.
test("Identity lists admin grants left unconfirmed by unread SCPs", async () => {
  const admins = {
    confirmed: 0,
    unconfirmed: 51,
    unconfirmed_by_reason: { scps_unread: 51 },
    summary: "51 principals: admin-wide grant, unconfirmed: SCPs unread",
    unknown_reason: "the organization's SCPs that may cap them were not read",
    remedy: "connect the AWS Organizations management account",
    principals: [
      { id: "arn:aws:iam::111122223333:role/OrganizationAccountAccessRole", name: "OrganizationAccountAccessRole", type: "iam_role", account_id: "111122223333", reason: "scps_unread" },
    ],
    principals_truncated: true,
  };
  server.use(meHandler("viewer"), censusHandler({ admins }), emptyAssetsHandler());

  renderApp("/investigate/identity");

  expect(await screen.findByText(/51 principals: admin-wide grant, unconfirmed: SCPs unread/)).toBeInTheDocument();
  expect(screen.getByText(/0 confirmed admins/)).toBeInTheDocument();
  expect(screen.getByText(/To confirm: connect the AWS Organizations management account/)).toBeInTheDocument();
  expect(screen.getByText("Show the first 1 of 51")).toBeInTheDocument();
  expect(screen.getByText(/OrganizationAccountAccessRole/)).toBeInTheDocument();
});

// No grant seen is still not "no admins" when some policies were never read.
test("Identity says admin status is unknown where policies were not read", async () => {
  const admins = {
    confirmed: 0, unconfirmed: 0, unconfirmed_by_reason: {}, principals: [], principals_truncated: false,
    unknown: 7, unknown_by_reason: { policies_unread: 7 },
    summary: "admin status unknown for 7 principals: policies unread",
    unknown_reason: "their permission sets were not fully read, so an admin grant may be in the unread part",
  };
  server.use(meHandler("viewer"), censusHandler({ admins }), emptyAssetsHandler());

  renderApp("/investigate/identity");

  expect(await screen.findByText(/admin status unknown for 7 principals: policies unread/)).toBeInTheDocument();
  expect(screen.getByText(/0 confirmed admins/)).toBeInTheDocument();
  expect(screen.getByText(/Missing: their permission sets were not fully read/)).toBeInTheDocument();
});

test("Identity shows no admin note when every admin grant is confirmed", async () => {
  server.use(meHandler("viewer"), censusHandler(), emptyAssetsHandler());

  renderApp("/investigate/identity");

  expect(await screen.findByText("People with cloud access")).toBeInTheDocument();
  expect(screen.queryByText(/admin-wide grant, unconfirmed/)).not.toBeInTheDocument();
});

test("Identity names accounts whose role listing was not read", async () => {
  server.use(meHandler("viewer"), censusHandler({
    roles: { total: 0, by_class: {}, stale_by_class: {}, unlisted_by_class: {}, roles_known: false, accounts_unread: ["111122223333"] },
  }), emptyAssetsHandler());
  renderApp("/investigate/identity");
  expect(await screen.findByText(/Role and workload counts are a lower bound/)).toHaveTextContent("111122223333");
});

// Roles an EKS cluster may assume with no connected cluster are named as such,
// not lost in "unattributed".
test("Identity names EKS trust-only roles and why their workload is unknown", async () => {
  const reason = "3 roles trust an EKS cluster's OIDC provider, but no Kubernetes cluster is connected";
  server.use(
    meHandler("viewer"),
    censusHandler({
      roles: { total: 10, by_class: { workload_trust_only: 3, unattributed: 7 }, stale_by_class: {}, roles_known: true, accounts_unread: [] },
      workloads: {
        total: 0, by_provider: {}, by_type: { iam_role: 0 }, gcp_default_service_accounts: 0,
        programmatic_iam_users: 0, roles_referenced_not_collected: 0,
        trust_only_roles: 3, trust_only_unknown_reason: reason,
      },
    }),
    emptyAssetsHandler(),
  );

  renderApp("/investigate/identity");

  expect(await screen.findByText(/3 workload \(trust only, cluster not connected\)/)).toBeInTheDocument();
  expect(screen.getByText(/3 roles trusted by an EKS cluster, workload unknown/)).toBeInTheDocument();
  expect(screen.getByText(new RegExp(reason))).toBeInTheDocument();
});

// A 60-day-stale account cannot silently inflate a figure the page calls current.
test("Identity warns that a stale account's identities are last-known state", async () => {
  server.use(meHandler("viewer"), censusHandler(), emptyAssetsHandler());

  renderApp("/investigate/identity");

  expect(await screen.findByText(/stopped being collected/)).toBeInTheDocument();
  expect(screen.getByText("999900001111")).toBeInTheDocument();
  expect(screen.getByText(/last seen 60d ago/)).toBeInTheDocument();
});

// Zero collected federated humans alongside 150 SSO groups is the
// understatement the old tile had no way to express.
test("Identity flags that federated humans are not collected", async () => {
  server.use(meHandler("viewer"), censusHandler(), emptyAssetsHandler());

  renderApp("/investigate/identity");

  expect(await screen.findByText(/Federated humans are not collected/)).toBeInTheDocument();
  expect(screen.getByText(/0 direct to a user/)).toBeInTheDocument();
});

// The tab badge must not add workload identities to the role total: a chunk of
// the roles ARE the AWS workload identities, so summing them double-counted every
// AWS workload.
test("Machine roles tab badge does not double-count overlapping populations", async () => {
  server.use(meHandler("viewer"), censusHandler(), emptyAssetsHandler());

  renderApp("/investigate/identity");

  expect(await screen.findByText("(5,000 workload identities)")).toBeInTheDocument();
  // The old badge summed gcp_service_account + iam_role = 11,700.
  expect(screen.queryByText(/11,?700/)).not.toBeInTheDocument();
});

// The admin chip and count read the server's admin verdict, never a policy
// name: a role holding only AmazonEC2ContainerRegistryFullAccess was labelled
// admin while the server said it is not.
test("Machine roles admin chips and count come from the server admin verdict", async () => {
  const role = (id: string, verdict: Record<string, boolean>, policies: string) => ({
    id, type: "iam_role", name: id, provider: "aws", account_id: "111111111111",
    metadata: { policies }, ...verdict,
  });
  server.use(
    meHandler("viewer"),
    censusHandler({ roles: { total: 4, by_class: { workload: 4 }, stale_by_class: {}, roles_known: true, accounts_unread: [] } }),
    http.get("/api/assets", ({ request }) => {
      const type = new URL(request.url).searchParams.get("type");
      if (type === "gcp_service_account") {
        // No server admin verdict: unknown, never clean.
        return HttpResponse.json({
          items: [{ id: "sa:deployer", type: "gcp_service_account", name: "deployer-sa", provider: "gcp", account_id: "example-project", metadata: { roles: "roles/owner" } }],
          next_cursor: "",
        });
      }
      if (type !== "iam_role") {
        return HttpResponse.json({ items: [], next_cursor: "" });
      }
      return HttpResponse.json({
        items: [
          role("ecr-pusher", { admin_known: true, is_admin: false }, '[{"name":"AmazonEC2ContainerRegistryFullAccess"}]'),
          role("break-glass", { admin_known: true, is_admin: true }, '[{"name":"custom-all"}]'),
          role("scp-gated", { admin_known: false, admin_grant: true, admin_unless_scp: true }, '[{"name":"AdministratorAccess"}]'),
          role("unread", { admin_known: false }, ""),
        ],
        next_cursor: "",
      });
    }),
  );

  renderApp("/investigate/identity");
  fireEvent.click(await screen.findByRole("button", { name: /Machine/ }));
  fireEvent.click(await screen.findByRole("button", { name: /IAM Roles/ }));

  const row = async (name: string) => (await screen.findByText(name)).closest("button") as HTMLElement;
  expect(await row("ecr-pusher")).not.toHaveTextContent(/admin/i);
  expect(await row("break-glass")).toHaveTextContent(/admin/i);
  expect(await row("break-glass")).not.toHaveTextContent(/admin (unconfirmed|unknown)/i);
  expect(await row("scp-gated")).toHaveTextContent(/admin unconfirmed/i);
  expect(await row("unread")).toHaveTextContent(/admin unknown/i);
  expect(await row("deployer-sa")).toHaveTextContent(/admin unknown/i);
  expect(screen.getByText("1 admin")).toBeInTheDocument();
  expect(screen.getByText("1 admin unconfirmed")).toBeInTheDocument();
  expect(screen.queryByText(/admin policy/)).not.toBeInTheDocument();
});

// A directory identity (Google Workspace) carries an is_admin of its own,
// not the CIEM verdict, and its chip reads it.
test("People rows show a Workspace identity's own admin flag", async () => {
  server.use(
    meHandler("viewer"),
    censusHandler(),
    http.get("/api/assets", ({ request }) => {
      if (new URL(request.url).searchParams.get("type") !== "human_identity") {
        return HttpResponse.json({ items: [], next_cursor: "" });
      }
      return HttpResponse.json({
        items: [
          { id: "p:admin", type: "human_identity", name: "admin@example.com", provider: "google_workspace", metadata: { is_admin: "true", full_name: "Admin Person" } },
          { id: "p:user", type: "human_identity", name: "user@example.com", provider: "google_workspace", metadata: { is_admin: "false", full_name: "Plain Person" } },
        ],
        next_cursor: "",
      });
    }),
  );

  renderApp("/investigate/identity");
  fireEvent.click(await screen.findByRole("button", { name: /People/ }));

  const row = async (name: string) => (await screen.findByText(name)).closest("button") as HTMLElement;
  expect(await row("Admin Person")).toHaveTextContent(/admin/i);
  expect(await row("Plain Person")).not.toHaveTextContent(/admin/i);
});

// sort=risk ranks the whole estate and the API answers 400 when it is combined
// with a type filter, so the machine-identity lists must use the inventory path.
test("Machine identity lists never combine type with sort=risk", async () => {
  const seen: string[] = [];
  server.use(
    meHandler("viewer"),
    censusHandler(),
    http.get("/api/assets", ({ request }) => {
      const q = new URL(request.url).searchParams;
      seen.push(q.toString());
      if (q.get("sort") === "risk" && q.get("type")) {
        return HttpResponse.json({ title: "invalid" }, { status: 400 });
      }
      return HttpResponse.json({ items: [], next_cursor: "" });
    }),
  );

  renderApp("/investigate/identity");

  expect(await screen.findByText("(5,000 workload identities)")).toBeInTheDocument();
  expect(seen.some((q) => q.includes("type=iam_role"))).toBe(true);
  expect(seen.some((q) => q.includes("type=gcp_service_account"))).toBe(true);
  expect(seen.filter((q) => q.includes("sort=risk"))).toEqual([]);
});

// A root with no password has no console sign-in for MFA to protect; one
// whose credential report was not read is unknown, never shown as clean.
test("People rows tell no MFA, no console and unread console access apart", async () => {
  const iamUser = (id: string, name: string, metadata: Record<string, string>) => ({
    id, type: "iam_user", name, provider: "aws", account_id: "111122223333", metadata,
  });
  server.use(
    meHandler("viewer"),
    censusHandler(),
    http.get("/api/assets", ({ request }) => {
      if (new URL(request.url).searchParams.get("type") !== "iam_user") {
        return HttpResponse.json({ items: [], next_cursor: "" });
      }
      return HttpResponse.json({
        items: [
          iamUser("u:console", "console-user", { console_access: "true", mfa_enabled: "false" }),
          iamUser("u:root-nopw", "root-no-password", { root: "true", console_access: "false", mfa_enabled: "false" }),
          iamUser("u:root-unread", "root-unread", { root: "true", mfa_enabled: "false" }),
        ],
        next_cursor: "",
      });
    }),
  );

  renderApp("/investigate/identity");
  fireEvent.click(await screen.findByRole("button", { name: /People/ }));

  const row = async (name: string) => (await screen.findByText(name)).closest("button") as HTMLElement;
  expect(await row("console-user")).toHaveTextContent("no MFA");
  expect(await row("root-no-password")).not.toHaveTextContent(/MFA/);
  expect(await row("root-unread")).toHaveTextContent("MFA unknown");
  expect(await row("root-unread")).not.toHaveTextContent("no MFA");
});

// An EC2 instance reaches its role through HasRole, not ExecutesAs: both are
// machine edges, so the breakdown counts the instance profile too.
test("Identity graph counts HasRole edges as machine identities", async () => {
  const node = (id: string, type: string) => ({ id, type, name: id, provider: "aws", account_id: "111122223333" });
  server.use(
    meHandler("viewer"),
    censusHandler(),
    emptyAssetsHandler(),
    http.post("/api/graph/cypher", () =>
      HttpResponse.json({
        nodes: [node("fn", "lambda_function"), node("i-web", "ec2_instance"), node("repo", "github_repo"), node("role", "iam_role")],
        edges: [
          { src_id: "fn", dst_id: "role", edge_type: "ExecutesAs" },
          { src_id: "i-web", dst_id: "role", edge_type: "HasRole" },
          { src_id: "repo", dst_id: "role", edge_type: "FederatedAccess" },
        ],
        truncated: false,
      }),
    ),
  );

  renderApp("/investigate/identity");

  // The repo's OIDC trust is a pipeline, not a person.
  expect(await screen.findByText("1 CI/OIDC")).toBeInTheDocument();
  expect(screen.getByText("2 machine")).toBeInTheDocument();
  expect(screen.queryByText(/\d+ human$/)).not.toBeInTheDocument();
});

test("countFederatedEdges counts a federated edge as human only from a human identity", () => {
  const node = (id: string, type: string) => ({ id, type, name: id, provider: "aws", account_id: "1" });
  const got = countFederatedEdges({
    nodes: [node("p", "human_identity"), node("repo", "github_repo"), node("wf", "github_workflow"), node("role", "iam_role")],
    edges: [
      { src_id: "p", dst_id: "role", edge_type: "FederatedAccessAsset" },
      { src_id: "wf", dst_id: "role", edge_type: "FederatedAccessAsset" },
      { src_id: "repo", dst_id: "role", edge_type: "FederatedAccess" },
      { src_id: "repo", dst_id: "role", edge_type: "ExecutesAs" },
    ],
    truncated: false,
  } as unknown as Parameters<typeof countFederatedEdges>[0]);
  expect(got).toEqual({ humanEdges: 1, oidcEdges: 2 });
});

// People who sign in through SSO are invisible to the IAM-user count: with no
// identity provider collected the tile says unknown, with the IAM console
// users only as a lower bound.
test("Identity people tile is unknown when people sign in through SSO", async () => {
  const reason = "people sign in through SSO (40 AWSReservedSSO_* roles) and no identity provider or directory is collected to name them; connect the identity provider (Identity Center, Okta or Google Workspace) to count them";
  server.use(
    meHandler("viewer"),
    censusHandler({ humans: { ...censusHumans, distinct: 3, distinct_known: false, unknown_reason: reason } }),
    emptyAssetsHandler(),
  );

  renderApp("/investigate/identity");

  expect(await screen.findByText("unknown")).toBeInTheDocument();
  expect(screen.getByText(/connect the identity provider/)).toBeInTheDocument();
  expect(screen.getByText(/at least 3 named by the sources read/)).toBeInTheDocument();
});

// Identity Center itself unread: no permission sets or groups, but 40 landing
// roles in the accounts. The note must still say federated people are missing.
test("Identity flags uncollected federated humans from landing roles alone", async () => {
  server.use(
    meHandler("viewer"),
    censusHandler({
      humans: {
        ...censusHumans, distinct_known: false, unknown_reason: "people sign in through SSO",
        federation: { ...censusHumans.federation, sso_permission_sets: 0, sso_groups: 0, sso_group_assignments: 0, sso_federation_roles: 40 },
      },
    }),
    emptyAssetsHandler(),
  );

  renderApp("/investigate/identity");

  expect(await screen.findByText(/Federated humans are not collected/)).toBeInTheDocument();
  expect(screen.getByText(/People sign in through 40 AWSReservedSSO_\* roles,/)).toBeInTheDocument();
  expect(screen.queryByText(/permission sets/)).not.toBeInTheDocument();
});

// Phrased by what exists: a SAML-only estate never reads "0 AWSReservedSSO_* roles".
test("federationPaths names only the evidence that exists", () => {
  const none = { ...censusHumans.federation, sso_permission_sets: 0, sso_groups: 0, sso_group_assignments: 0, sso_federation_roles: 0, saml_federation_roles: 0 };
  expect(federationPaths({ ...none, saml_federation_roles: 3 })).toBe("3 roles trusting a SAML provider");
  expect(federationPaths({ ...none, sso_federation_roles: 40, saml_federation_roles: 2 })).toBe("40 AWSReservedSSO_* roles, 2 roles trusting a SAML provider");
  expect(federationPaths(none)).toBe("");
});

// The account root has no password_last_used_days; its last use is
// root_last_used. Reading only the former called every root "never logged in".
test("iamLastUsedDays reads the root's last use and keeps unknown apart from never", () => {
  const now = Date.parse("2026-12-24T00:00:00Z");
  expect(iamLastUsedDays({ root: "true", root_last_used: "2026-12-14T00:00:00Z" }, now)).toBe(10);
  expect(iamLastUsedDays({ root: "true", root_last_used: "" }, now)).toBeNull();
  expect(iamLastUsedDays({ root: "true" }, now)).toBeUndefined();
  expect(iamLastUsedDays({ password_last_used_days: "-1" }, now)).toBeNull();
  expect(iamLastUsedDays({ password_last_used_days: "3" }, now)).toBe(3);
  expect(iamLastUsedDays({}, now)).toBeUndefined();
});

// The landscape's statements cut themselves with LIMIT 60 and LIMIT 40, which
// the engine does not flag, and it was labelled "the complete picture" while
// showing 60 of 2,400 machine links. A cut statement is now counted.
function landscapeHandler(opts: { federationFails?: boolean } = {}) {
  const node = (id: string, type: string) => ({ id, type, name: id, provider: "aws", account_id: "111122223333" });
  return http.post("/api/graph/cypher", async ({ request }) => {
    const { query } = (await request.json()) as { query: string };
    if (query.includes("count(*)")) return HttpResponse.json({ nodes: [], edges: [], truncated: false, columns: ["n"], rows: [{ n: 2400 }] });
    if (query.includes("FederatedAccess]")) {
      if (opts.federationFails) return HttpResponse.json({ type: "/errors/internal", title: "Internal", status: 500, detail: "boom" }, { status: 500 });
      return HttpResponse.json({ nodes: [node("repo", "github_repo"), node("role-0", "iam_role")], edges: [{ src_id: "repo", dst_id: "role-0", edge_type: "FederatedAccess" }], truncated: false });
    }
    const ids = Array.from({ length: 60 }, (_, i) => i);
    return HttpResponse.json({
      nodes: [...ids.map((i) => node(`fn-${i}`, "lambda_function")), node("role-0", "iam_role")],
      edges: ids.map((i) => ({ src_id: `fn-${i}`, dst_id: "role-0", edge_type: "ExecutesAs" })),
      truncated: false,
    });
  });
}

test("the identity landscape says how much of the estate it shows", async () => {
  server.use(meHandler("viewer"), censusHandler(), emptyAssetsHandler(), landscapeHandler());
  renderApp("/investigate/identity");
  // 60 shown of 2,400 machine links, plus the one federation link the
  // uncut statement returned in full.
  expect(await screen.findByText(/top 61 of 2,401 by role score/)).toBeInTheDocument();
  expect(screen.queryByText(/complete picture/)).not.toBeInTheDocument();
});

test("a failed landscape statement is named, not dropped silently", async () => {
  server.use(meHandler("viewer"), censusHandler(), emptyAssetsHandler(), landscapeHandler({ federationFails: true }));
  renderApp("/investigate/identity");
  expect(await screen.findByText(/1 of 2 queries failed, so their links are missing/)).toBeInTheDocument();
});
