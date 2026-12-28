import { describe, expect, test } from "vitest";
import { changeCountLabel, changeFieldLabel, isFirstRecorded, jsonFieldDiff, metaValue, presentMetadata } from "./assetMetadata";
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

  // An RDS master_username "app_admin" read as "app admin": an
  // identifier changed on screen. Only our own enum values lose underscores.
  test("snake_case identifiers stay verbatim, enum values read as words", () => {
    expect(metaValue("master_username", "app_admin")).toBe("app_admin");
    expect(metaValue("db_name", "app_primary")).toBe("app_primary");
    expect(metaValue("privilege_tier_source", "no_permission_data")).toBe("no permission data");
  });

  // An IAM user with no access keys read "Access key age < 1 day" and raw -1
  // for last use and idle time.
  test("an IAM user with no active key shows no key age or -1 sentinels", () => {
    const { rows } = presentMetadata({
      active_key_count: "0",
      access_key_age_days: "0",
      access_key_last_used_days: "-1",
      access_key_max_idle_days: "-1",
    });
    const byKey = Object.fromEntries(rows.map((r) => [r.key, r]));
    expect(byKey.active_key_count.value).toBe("none");
    for (const k of ["access_key_age_days", "access_key_last_used_days", "access_key_max_idle_days"]) {
      expect(byKey[k].value).toBe("no active key");
    }
    expect(rows.map((r) => r.value).join(" ")).not.toMatch(/-1|< 1 day/);
  });

  test("an active key's last use and idle time read in words", () => {
    const { rows } = presentMetadata({
      active_key_count: "1",
      access_key_age_days: "0",
      access_key_last_used_days: "-1",
      access_key_max_idle_days: "0",
    });
    const byKey = Object.fromEntries(rows.map((r) => [r.key, r]));
    expect(byKey.access_key_age_days.value).toBe("< 1 day");
    expect(byKey.access_key_last_used_days).toMatchObject({ label: "Access key last used", value: "never used" });
    expect(byKey.access_key_max_idle_days.value).toBe("0 days");
  });
});

// An EC2 instance's image_id is its AMI, not a digest: the label follows the
// asset's type.
describe("image_id label", () => {
  test("is the AMI on an instance, the digest on an image, neutral otherwise", () => {
    const label = (type?: string) => presentMetadata({ image_id: "x" }, new Set(), type).rows[0].label;
    expect(label("ec2_instance")).toBe("AMI");
    expect(label("container_image")).toBe("Image digest");
    expect(label("ecs_task_definition")).toBe("Image ID");
    expect(label()).toBe("Image ID");
    expect(changeFieldLabel("meta:image_id")).toBe("Image ID");
  });
});

// "Created at ∅ → 2026-10-07" on an instance created in October read as a
// change: the collector had only begun to gather the field.
describe("first-recorded fields", () => {
  test("a row is first recorded as the server marks it, whatever its field", () => {
    expect(isFirstRecorded({ first_recorded: true })).toBe(true);
    expect(isFirstRecorded({ first_recorded: false })).toBe(false);
  });

  test("the count names changes and first-recorded fields apart", () => {
    const first = { field: "meta:package_type", first_recorded: true };
    const real = { field: "meta:instance_type", first_recorded: false };
    expect(changeCountLabel([real])).toBe("1 recent change");
    expect(changeCountLabel([first])).toBe("1 field first recorded");
    expect(changeCountLabel([real, real, first, first])).toBe("2 recent changes · 2 fields first recorded");
  });

  // Six tags read for the first time by a new collector call counted as "6
  // recent changes" on a load balancer created two weeks before.
  test("a tag read for the first time is not counted as a change", () => {
    const tag = { field: "tag:Environment", first_recorded: true };
    expect(changeCountLabel([tag, tag])).toBe("2 fields first recorded");
  });

  // A sweep that changed more assets than it diffed left the newest rows
  // stale with nothing saying so; its gap row is not a change and marks the
  // history incomplete.
  test("a history gap is counted as incomplete, not as a change", () => {
    const gap = { field: "history_gap", first_recorded: false };
    const real = { field: "meta:admin_known", first_recorded: false };
    expect(changeCountLabel([gap, real])).toBe("1 recent change · history incomplete");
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
