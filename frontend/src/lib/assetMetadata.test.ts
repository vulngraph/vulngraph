import { describe, expect, test } from "vitest";
import { changeFieldLabel, jsonFieldDiff, metaValue, presentMetadata } from "./assetMetadata";
import { formatDateTime } from "./format";

describe("presentMetadata", () => {
  test("bookkeeping and recorded documents go to raw, facts get labels", () => {
    const { rows, raw } = presentMetadata({
      prov_connector_id: "59d61eac-81f6-4261-88d0-1cee3ea80811",
      prov_connector_type: "aws",
      workflow_snapshot: '{"workflows":null,"coverage":"unknown"}',
      organization_membership: '{"observed_at":"2026-12-23T18:58:11Z"}',
      trust_policy: '{"Version":"2012-10-17"}',
      privilege_tier_source: "no_permission_data",
      mfa_required_to_assume: "false",
      permission_boundary_arn: "arn:aws:iam::1:policy/b",
      policies: '[{"name":"assume-connector-roles"},{"name":"read"}]',
      handler: "",
    });
    expect(raw.map(([k]) => k).sort()).toEqual([
      "organization_membership", "prov_connector_id", "prov_connector_type", "trust_policy", "workflow_snapshot",
    ]);
    const byKey = Object.fromEntries(rows.map((r) => [r.key, r]));
    expect(byKey.privilege_tier_source).toMatchObject({ label: "Privilege tier evidence", value: "no permission data" });
    expect(byKey.mfa_required_to_assume.label).toBe("MFA required to assume");
    expect(byKey.permission_boundary_arn).toMatchObject({ label: "Permission boundary", mono: true });
    expect(byKey.policies.value).toBe("assume-connector-roles, read");
    expect(byKey.handler).toBeUndefined();
  });

  test("group policies read as their names, like the user's own", () => {
    const { rows } = presentMetadata({
      group_policies: '[{"name":"group admins: AdministratorAccess","document":"{}"},{"name":"group admins: deny-billing"}]',
      group_policies_complete: "true",
    });
    const byKey = Object.fromEntries(rows.map((r) => [r.key, r]));
    expect(byKey.group_policies).toMatchObject({ label: "Group policies", value: "group admins: AdministratorAccess, group admins: deny-billing" });
    expect(byKey.group_policies.items).toBeUndefined();
    expect(byKey.group_policies_complete.label).toBe("Group policies read");
    expect(presentMetadata({ group_policies: "[]" }).rows[0].value).toBe("none");
  });

  test("the CIEM admin signal is bookkeeping, a Workspace identity's is_admin a fact", () => {
    const aws = presentMetadata({ admin_known: "true", is_admin: "true", admin_denies: "s3:DeleteBucket" });
    expect(aws.rows).toEqual([]);
    expect(aws.raw.map(([k]) => k).sort()).toEqual(["admin_denies", "admin_known", "is_admin"]);
    const workspace = presentMetadata({ is_admin: "true" });
    expect(workspace.raw).toEqual([]);
    expect(workspace.rows.map((r) => r.key)).toEqual(["is_admin"]);
  });

  test("structured facts stay visible, one readable line per entry", () => {
    const { rows, raw } = presentMetadata({
      ingress: '[{"protocol":"tcp","from_port":22,"to_port":22,"cidrs":["0.0.0.0/0"]},{"protocol":"tcp","from_port":8000,"to_port":8100,"cidrs":["10.0.0.0/8","10.1.0.0/16"],"access":"allow","priority":100}]',
      egress: "[]",
      tunnel_routes: '[{"hostname":"app.example.com","service":"http://localhost:9090","access_coverage":"covered"}]',
      network_interfaces: '[{"network":"default","external_ip":"203.0.113.7"}]',
    });
    expect(raw).toEqual([]);
    const byKey = Object.fromEntries(rows.map((r) => [r.key, r]));
    expect(byKey.ingress).toMatchObject({ label: "Ingress rules", items: ["tcp 22 from 0.0.0.0/0", "allow tcp 8000-8100 from 10.0.0.0/8, 10.1.0.0/16 priority 100"] });
    expect(byKey.egress).toMatchObject({ value: "none", items: [] });
    expect(byKey.tunnel_routes.items).toEqual(["hostname app.example.com · service http://localhost:9090 · access coverage covered"]);
    expect(byKey.network_interfaces).toMatchObject({ label: "Network interfaces", items: ["network default · external IP 203.0.113.7"] });
  });

  test("the caller's hidden keys are dropped from both halves", () => {
    const { rows, raw } = presentMetadata({ in_registry: "true", prov_x: "1", image_ref: "web:1" }, new Set(["in_registry", "prov_x"]));
    expect(rows.map((r) => r.key)).toEqual(["image_ref"]);
    expect(raw).toEqual([]);
  });

  test("values read as words and dates", () => {
    expect(metaValue("pushed_at", "2026-09-24T09:55:10Z")).toBe(formatDateTime("2026-09-24T09:55:10Z"));
    expect(metaValue("pushed_at", "2026-09-24T09:55:10Z")).not.toContain("T09");
    expect(metaValue("password_last_used_days", "-1")).toBe("never logged in");
    expect(metaValue("trust_entry", "service")).toBe("service");
    expect(metaValue("url_auth_type", "NONE")).toBe("NONE");
    expect(metaValue("version", "v0.0.0-20210813160813-60bcf6d5ab4a")).toBe("v0.0.0");
  });
});

describe("changeFieldLabel", () => {
  test("a metadata change names its key, without the meta: prefix", () => {
    expect(changeFieldLabel("meta:package_type")).toBe("Package type");
    expect(changeFieldLabel("meta:url_qualifiers")).toBe("Function URL qualifiers");
    expect(changeFieldLabel("public_ip")).toBe("Public IP");
  });
});

// A change between two organization documents rendered both raw. It shows the
// fields that differ, without the read time beside a real change.
describe("jsonFieldDiff", () => {
  test("lists the leaves that differ", () => {
    const before = JSON.stringify({ observed_at: "2026-11-25T10:00:00Z", management_account_id: "456", levels: [{ target_id: "a" }] });
    const after = JSON.stringify({ observed_at: "2026-11-25T11:00:00Z", management_account_id: "789", levels: [{ target_id: "a" }, { target_id: "b" }] });
    expect(jsonFieldDiff(before, after)).toEqual([
      { path: "levels[1].target_id", old: "", new: "b" },
      { path: "management_account_id", old: "456", new: "789" },
    ]);
  });

  test("keeps observed_at when it is all that changed", () => {
    expect(jsonFieldDiff('{"observed_at":"a"}', '{"observed_at":"b"}')).toEqual([{ path: "observed_at", old: "a", new: "b" }]);
  });

  test("is null for a value that is not a JSON object", () => {
    expect(jsonFieldDiff("t3.micro", "t3.large")).toBeNull();
    expect(jsonFieldDiff("[1]", "[2]")).toBeNull();
    expect(jsonFieldDiff('{"a":1}', "")).toBeNull();
  });
});
