import { expect, test } from "vitest";
import { canAssumeText, detectionRows, emptyBlastText, escalationAnswers, factorsAsOfLabel, identityRiskNote, regionRows } from "./findingSignals";

// The role line counts distinct roles over every privilege edge, never the
// capped edge list's length, and says when that list was cut.
test("can assume counts distinct roles, and says when the list is capped", () => {
  const edges = ["wl -> a", "wl -> b", "b -> a", "wl -> c"];
  expect(canAssumeText({ can_assume: edges, can_assume_roles: 3 })).toBe("Can assume 3 roles");
  expect(canAssumeText({ can_assume: edges.slice(0, 2), can_assume_roles: 12, can_assume_truncated: true })).toBe("Can assume 12 roles (2 of their grants listed)");
  expect(canAssumeText({ can_assume: ["wl -> a", "b -> a"] }), "an older response without the count").toBe("Can assume 1 role");
  expect(canAssumeText({ can_assume: [] })).toBeNull();
  expect(canAssumeText({ can_assume: ["wl -> a"], can_assume_roles: 1 }, "IAM role")).toBe("Can assume 1 IAM role");
});

test("no assumable high-risk roles is an answer only for an Asset-labelled resource", () => {
  const cases: [string | undefined, string, boolean][] = [
    ["ec2_instance", "i-0abc", true],
    ["lambda_function", "arn:aws:lambda:eu-west-1:1:function:f", true],
    ["package", "pkg:pypi/brotli@1.0.9", false],
    [undefined, "pkg:pypi/brotli@1.0.9", false],
    ["github_repo", "org/repo", false],
    ["iam_role", "arn:aws:iam::1:role/r", false],
    ["k8s_pod", "pod/1", false],
    [undefined, "i-0abc", false],
    // No ExecutesAs or HasRole edge leaves these: their workloads hold the role.
    ["container_image", "sha256:abc", false],
    ["security_group", "sg-1", false],
    ["s3_bucket", "arn:aws:s3:::b", false],
  ];
  for (const [type, id, want] of cases) expect(escalationAnswers(type, id), `${type} ${id}`).toBe(want);
});

test("an empty blast radius is isolated only when measured and nothing points at it", () => {
  const cases: [Parameters<typeof emptyBlastText>[0], string][] = [
    [{ known: false }, "Blast radius unmeasured"],
    [{}, "Blast radius unmeasured"],
    [{ known: false, unmeasuredReason: "a package has no blast radius of its own", installs: 10 }, "Blast radius unmeasured: a package has no blast radius of its own"],
    [{ known: true, dependents: 1, installs: 1 }, "Nothing reachable from it, but not isolated: 1 dependent, installed in 1 image"],
    [{ known: true, dependents: 0, installs: 10 }, "Nothing reachable from it, but not isolated: installed in 10 images"],
    [{ known: true, dependents: 3 }, "Nothing reachable from it, but not isolated: 3 dependents"],
    // A security group's members are a floor: "at least", never an exact count.
    [{ known: true, dependents: 3, dependentsLowerBound: true }, "Nothing reachable from it, but not isolated: at least 3 dependents"],
    [{ known: true, dependentsKnown: false }, "Nothing reachable from it; what depends on it is unknown"],
    [{ known: true, dependents: 0, dependentsKnown: true }, "Isolated — no reachable assets"],
    // An AWS identity's walk is a floor: its zero is never "isolated".
    [{ known: true, dependentsKnown: true, lowerBoundReason: "assume grants are not modelled" },
      "Nothing modelled is reachable from it, but that is a lower bound: assume grants are not modelled"],
  ];
  for (const [input, want] of cases) expect(emptyBlastText(input).text, JSON.stringify(input)).toBe(want);
  expect(emptyBlastText({ known: false }).tone).toBe("amber");
});

test("a global resource's finding shows the resource's region, and where a regional detector saw it", () => {
  // GuardDuty in us-west-2 on an IAM role: the role is global.
  expect(regionRows("us-west-2", "global")).toEqual([
    { label: "Region", value: "global" },
    { label: "Detected in", value: "us-west-2" },
  ]);
  expect(regionRows("eu-west-1", "eu-west-1")).toEqual([{ label: "Region", value: "eu-west-1" }]);
  expect(regionRows("eu-west-1", undefined)).toEqual([{ label: "Region", value: "eu-west-1" }]);
  expect(regionRows(undefined, "global")).toEqual([{ label: "Region", value: "global" }]);
  expect(regionRows(undefined, undefined)).toEqual([{ label: "Region", value: "—" }]);
});

test("an identity names privilege-escalation findings only when it has one", () => {
  expect(identityRiskNote([{ type: "ciem_privesc" }, { type: "misconfiguration" }], 2)).toBe("Its privilege-escalation finding is listed above.");
  expect(identityRiskNote([{ type: "ciem_privesc" }, { type: "ciem_privesc" }], 2)).toBe("Its privilege-escalation findings are listed above.");
  const none = identityRiskNote([{ type: "threat" }], 1);
  expect(none).not.toMatch(/paths? shown above/);
  expect(none).toContain("none is a privilege-escalation path");
  // Only part of the findings listed: no claim about the rest.
  expect(identityRiskNote([{ type: "threat" }], 300)).not.toContain("none is");
  expect(identityRiskNote([], 0)).toBe("It has no findings.");
  expect(identityRiskNote(undefined, 0)).toBe("");
});

test("score factors are labelled with when they were recorded", () => {
  expect(factorsAsOfLabel(undefined)).toBe("scored at an unrecorded time");
  expect(factorsAsOfLabel(new Date(Date.now() - 2 * 3600 * 1000).toISOString())).toBe("as scored 2h ago");
});

// detected_at is re-stamped by each evaluation, so it is "Last evaluated";
// "First detected" is first_detected_at. One row when they are the same.
test("detection rows name the first detection and the latest evaluation apart", () => {
  const fmt = (d: Date) => d.toISOString();
  expect(detectionRows({ detected_at: "2026-06-11T09:30:00Z", first_detected_at: "2026-06-10T07:00:00Z" }, fmt)).toEqual([
    { label: "First detected", value: "2026-06-10T07:00:00.000Z" },
    { label: "Last evaluated", value: "2026-06-11T09:30:00.000Z" },
  ]);
  expect(detectionRows({ detected_at: "2026-06-11T09:30:00Z", first_detected_at: "2026-06-11T09:30:00Z" }, fmt)).toEqual([
    { label: "First detected", value: "2026-06-11T09:30:00.000Z" },
  ]);
  expect(detectionRows({ detected_at: "2026-06-11T09:30:00Z" }, fmt)).toEqual([
    { label: "Last evaluated", value: "2026-06-11T09:30:00.000Z" },
  ]);
});
