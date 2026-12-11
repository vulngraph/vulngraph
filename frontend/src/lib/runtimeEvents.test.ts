import { expect, test } from "vitest";
import {
  activityCells,
  agoWords,
  expectedKind,
  expectedLast,
  impactLines,
  ruleTitle,
  seenBeforeLine,
  severityTone,
  signalContext,
  stripFalcoPrefix,
  whatHappened,
} from "./runtimeEvents";
import type { RuntimeEventSummary } from "./api";

test("severityTone maps Falco priorities onto the app's severity colours", () => {
  expect(severityTone("critical")).toBe("critical");
  expect(severityTone("Emergency")).toBe("critical");
  expect(severityTone("error")).toBe("high");
  expect(severityTone("warning")).toBe("medium");
  expect(severityTone("notice")).toBe("low");
  expect(severityTone("debug")).toBe("info");
  expect(severityTone("")).toBeUndefined();
  expect(severityTone(undefined)).toBeUndefined();
  expect(severityTone("spicy")).toBeUndefined();
});

test("ruleTitle rewrites only Tetragon event kinds", () => {
  expect(ruleTitle("tetragon", "process_exec")).toEqual({ title: "Process started", raw: "process_exec" });
  expect(ruleTitle("tetragon", "process_kprobe")).toEqual({ title: "Kernel probe", raw: "process_kprobe" });
  expect(ruleTitle("tetragon", "network-egress-watch")).toEqual({ title: "network-egress-watch" });
  expect(ruleTitle("falco", "process_exec")).toEqual({ title: "process_exec" });
  expect(ruleTitle("vulngraph_drift", "Executable not in image")).toEqual({
    title: "Container drift: executable not in its image",
    raw: "Executable not in image",
  });
});

test("stripFalcoPrefix drops the leading time and priority only when both are there", () => {
  expect(stripFalcoPrefix("14:06:03.502144871: Critical Outbound connection (a=b)")).toBe("Outbound connection (a=b)");
  expect(stripFalcoPrefix("9:02:11: Warning Shell spawned")).toBe("Shell spawned");
  expect(stripFalcoPrefix("Shell spawned: Warning here")).toBe("Shell spawned: Warning here");
  expect(stripFalcoPrefix("14:06:03: Shell spawned")).toBe("14:06:03: Shell spawned");
  expect(stripFalcoPrefix("")).toBe("");
});

test.each([
  ["tetragon", "process_kprobe", { dest_addr: "203.0.113.9", dest_port: 80, protocol: "IPPROTO_TCP" }, "Connection to 203.0.113.9:80 (TCP)"],
  ["tetragon", "p", { dest_addr: "203.0.113.9", dest_port: 53, protocol: "IPPROTO_UDP" }, "Connection to 203.0.113.9:53 (UDP)"],
  ["tetragon", "p", { dest_addr: "2001:db8::1", dest_port: 443 }, "Connection to [2001:db8::1]:443"],
  ["tetragon", "p", { dest_addr: "10.0.0.1", dest_port: 80, protocol: "IPPROTO_FOO" }, "Connection to 10.0.0.1:80 (FOO)"],
  ["tetragon", "p", { dest_addr: "10.0.0.1" }, "Connection to 10.0.0.1"],
  ["tetragon", "p", { path: "/etc/shadow" }, "File access: /etc/shadow"],
  ["tetragon", "p", { path: "/etc/my file" }, "File access: /etc/my file"],
  ["tetragon", "p", { dest_addr: "198.51.100.7", dest_port: 22, path: "/tmp/x" }, "Connection to 198.51.100.7:22"],
  ["tetragon", "process_exec", { message: "" }, "Process started"],
  ["tetragon", "process_exit", undefined, "Process exited"],
  ["tetragon", "process_kprobe", { message: "something unexpected happened" }, "something unexpected happened"],
  ["tetragon", "process_exec", { message: "starting nginx" }, "starting nginx"],
  // Text is never parsed: a message spelling out a destination or a path is only a message.
  ["tetragon", "p", { message: "tcp_connect daddr=203.0.113.9 dport=80 protocol=IPPROTO_TCP" }, "tcp_connect daddr=203.0.113.9 dport=80 protocol=IPPROTO_TCP"],
  ["tetragon", "p", { message: 'probe path="/tmp/a daddr=203.0.113.9 dport=443"' }, 'probe path="/tmp/a daddr=203.0.113.9 dport=443"'],
  ["tetragon", "p", { path: "/tmp/a daddr=203.0.113.9 dport=443", message: 'probe path="/tmp/a daddr=203.0.113.9 dport=443"' }, "File access: /tmp/a daddr=203.0.113.9 dport=443"],
  ["falco", "r", { message: "14:06:03.5: Critical Outbound connection to C2 server (c2_domain=a.example command=curl -s x)" }, "Outbound connection to C2 server"],
  ["falco", "r", { message: "Warning Shell spawned (user=root)" }, "Warning Shell spawned"],
  ["falco", "r", { message: "A shell was spawned" }, "A shell was spawned"],
  ["falco", "r", { message: "Shell spawned (user=root cmd=sh) and the attacker then deleted /var/log (really)" }, "Shell spawned (user=root cmd=sh) and the attacker then deleted /var/log (really)"],
  ["falco", "r", { message: "Shell spawned (user=root cmd=sh) and the attacker then deleted /var/log" }, "Shell spawned (user=root cmd=sh) and the attacker then deleted /var/log"],
  ["falco", "r", { message: "Shell spawned (user=root) (pid=4 cmd=sh -c ls)" }, "Shell spawned (user=root)"],
  ["falco", "r", { message: "Shell spawned (really)" }, "Shell spawned (really)"],
  ["falco", "r", { message: "Shell spawned (user=root (nested))" }, "Shell spawned (user=root (nested))"],
  ["falco", "r", { message: "(user=root)" }, "(user=root)"],
  ["falco", "r", { message: "Opened /etc/x (no such file)" }, "Opened /etc/x (no such file)"],
  ["falco", "r", undefined, ""],
])("whatHappened(%s, %s, %j)", (source, rule, latest, want) => {
  expect(whatHappened(source as string, rule as string, latest as RuntimeEventSummary["latest"] | undefined)).toBe(want);
});

test("activityCells buckets a week of hours into 28 six-hour cells, oldest first", () => {
  const now = Date.parse("2026-12-08T10:30:00Z");
  expect(activityCells([], now)).toHaveLength(28);
  expect(activityCells(undefined, now).every((n) => n === 0)).toBe(true);

  const cells = activityCells(
    [
      "2026-12-08T10:00:00Z", // current hour: last cell
      "2026-12-08T06:00:00Z", // same six-hour cell as 10:00 (window ends 11:00, cells end at 11, 05, ...)
      "2026-12-08T04:00:00Z", // the cell before
      "2026-12-01T11:00:00Z", // first hour of the window: first cell
      "2026-12-01T10:00:00Z", // before the window
      "2026-12-08T11:00:00Z", // after the window
      "not a time",
    ],
    now,
  );
  expect(cells[27]).toBe(2);
  expect(cells[26]).toBe(1);
  expect(cells[0]).toBe(1);
  expect(cells.reduce((a, b) => a + b, 0)).toBe(4);
});

const NOW = Date.parse("2026-12-08T12:00:00Z");
const before = (ms: number) => new Date(NOW - ms).toISOString();
const H = 3_600_000;

test("the strip covers exactly the 168 hour buckets the server reads, whatever minute it is", () => {
  const now = Date.parse("2026-12-08T10:59:59Z");
  const oldestInWindow = "2026-12-01T11:00:00Z"; // 167 hours before the current hour, the server's window start
  const justBefore = "2026-12-01T10:00:00Z";
  const cells = activityCells([oldestInWindow, justBefore, "2026-12-08T10:00:00Z"], now);
  expect(cells[0]).toBe(1);
  expect(cells[27]).toBe(1);
  expect(cells.reduce((a, b) => a + b, 0)).toBe(2);
});

test("agoWords uses whole units with the right plural", () => {
  expect(agoWords(before(5_000), NOW)).toBe("just now");
  expect(agoWords(before(60_000), NOW)).toBe("1 minute ago");
  expect(agoWords(before(59 * 60_000), NOW)).toBe("59 minutes ago");
  expect(agoWords(before(H), NOW)).toBe("1 hour ago");
  expect(agoWords(before(23 * H), NOW)).toBe("23 hours ago");
  expect(agoWords(before(24 * H), NOW)).toBe("1 day ago");
  expect(agoWords(before(6 * 24 * H + H), NOW)).toBe("6 days ago");
  expect(agoWords(before(-H), NOW)).toBe("just now");
  expect(agoWords("not a date", NOW)).toBe("at an unknown time");
});

test("seenBeforeLine counts days when there is more than one, else only the first sighting", () => {
  const first = before(6 * 24 * H);
  expect(seenBeforeLine({ first_seen: first, active_days: 4 }, NOW)).toBe("Seen on 4 days in the last week · first seen 6 days ago");
  expect(seenBeforeLine({ first_seen: first, active_days: 2 }, NOW)).toBe("Seen on 2 days in the last week · first seen 6 days ago");
  expect(seenBeforeLine({ first_seen: before(2 * H), active_days: 1 }, NOW)).toBe("First seen 2 hours ago");
  expect(seenBeforeLine({ first_seen: before(H), active_days: 1 }, NOW)).toBe("First seen 1 hour ago");
  expect(seenBeforeLine({ first_seen: first, active_days: undefined as unknown as number }, NOW)).toBe("First seen 6 days ago");
});

const exp = (over: Record<string, unknown> = {}) =>
  ({
    status: "confirmed",
    reason: "r",
    set_by: "a@x.example",
    author_kind: "person",
    set_at: "2026-12-01T00:00:00Z",
    expires_at: "2026-12-20T00:00:00Z",
    expired: false,
    ...over,
  }) as NonNullable<RuntimeEventSummary["expected"]>;

test("expectedKind: only a confirmed, unlapsed mark is expected, and a lapsed mark keeps what it was", () => {
  expect(expectedKind({}, NOW)).toBeUndefined();
  expect(expectedKind({ expected: exp() }, NOW)).toBe("expected");
  expect(expectedKind({ expected: exp({ status: "proposed" }) }, NOW)).toBe("suggested");
  const past = { expires_at: new Date(NOW - H).toISOString() };
  expect(expectedKind({ expected: exp(past) }, NOW)).toBe("lapsed");
  expect(expectedKind({ expected: exp({ ...past, status: "proposed" }) }, NOW)).toBe("lapsed-suggestion");
});

test("expectedKind decides expiry from expires_at at the given clock, not from the response's expired flag", () => {
  const at = new Date(NOW + 5 * 60_000).toISOString();
  const row = { expected: exp({ expires_at: at, expired: true }) };
  expect(expectedKind(row, NOW)).toBe("expected");
  expect(expectedKind(row, NOW + 5 * 60_000 - 1)).toBe("expected");
  expect(expectedKind(row, NOW + 5 * 60_000)).toBe("lapsed");
  expect(expectedKind({ expected: exp({ expires_at: "garbage" }) }, NOW)).toBe("lapsed");
});

test("expectedLast moves expected rules after the rest and keeps each group's order", () => {
  const rows: { id: string; expected?: ReturnType<typeof exp> }[] = [
    { id: "a", expected: exp() },
    { id: "b" },
    { id: "c", expected: exp({ status: "proposed" }) },
    { id: "d", expected: exp() },
    { id: "e", expected: exp({ expires_at: new Date(NOW - H).toISOString() }) },
  ];
  expect(expectedLast(rows, NOW).map((r) => r.id)).toEqual(["b", "c", "e", "a", "d"]);
  expect(rows.map((r) => r.id)).toEqual(["a", "b", "c", "d", "e"]);
});

const sample = (over: Record<string, unknown> = {}) =>
  ({
    source: "falco",
    rule: "Terminal shell in container",
    severity: "notice",
    first_seen: "2026-12-02T10:00:00Z",
    last_seen: "2026-12-08T09:00:00Z",
    active_hours: 6,
    active_days: 4,
    active_hour_starts: [],
    latest: { message: "RAW EVENT MESSAGE" },
    ...over,
  }) as unknown as RuntimeEventSummary;

test("signalContext names the workload, the signal and the expected state, never the raw message", () => {
  const base = { assetId: "lab/deployment/shop/checkout", assetName: "checkout", command: "/bin/sh -i", marksKnown: true, nowMs: NOW };
  const none = signalContext({ ...base, event: sample() });
  expect(none).toContain("workload checkout (asset id lab/deployment/shop/checkout)");
  expect(none).toContain("rule: Terminal shell in container");
  expect(none).toContain("sensor: falco; severity: notice");
  expect(none).toContain("last seen: 2026-12-08T09:00:00Z");
  expect(none).toContain("seen on 4 days in the last week, 6 active hours (samples, not counts)");
  expect(none).toContain("sample command: /bin/sh -i");
  expect(none).toContain("expected: no mark");
  expect(none).not.toContain("RAW EVENT MESSAGE");

  expect(signalContext({ ...base, event: sample({ expected: exp({ reason: "release job" }) }) })).toMatch(
    /expected: marked expected until .* by a@x\.example: release job/,
  );
  expect(signalContext({ ...base, event: sample({ expected: exp({ status: "proposed" }) }) })).toContain(
    "expected: suggested as expected by an agent, not confirmed by a person: r",
  );
  const past = { expires_at: new Date(NOW - H).toISOString() };
  expect(signalContext({ ...base, event: sample({ expected: exp(past) }) })).toMatch(
    /expected: a person's mark that was expected until .* has lapsed, so the rule is not expected now: r/,
  );
  const lapsedSuggestion = signalContext({ ...base, event: sample({ expected: exp({ ...past, status: "proposed", reason: "SECRET REASON" }) }) });
  expect(lapsedSuggestion).toMatch(/expected: an agent's suggestion that no person confirmed expired on .*; it was never a person's judgement/);
  expect(lapsedSuggestion).not.toContain("SECRET REASON");
  expect(lapsedSuggestion).not.toContain("marked expected");
  expect(signalContext({ ...base, marksKnown: false, event: sample() })).toContain("expected: not known");
  expect(signalContext({ ...base, event: sample({ severity: undefined }) })).toContain("severity: none stated");
});

test("signalContext clips a long command and a long reason", () => {
  const ctx = signalContext({
    assetId: "a",
    command: "x".repeat(400),
    marksKnown: true,
    nowMs: NOW,
    event: sample({ expected: exp({ reason: "y".repeat(300) }) }),
  });
  expect(ctx).toContain(`sample command: ${"x".repeat(300)}…`);
  expect(ctx).toContain(`${"y".repeat(200)}…`);
  expect(ctx).not.toContain("y".repeat(201));
});

test("impactLines says what was hit and what was not measured", () => {
  expect(impactLines(undefined)).toEqual([]);
  expect(
    impactLines({
      images_known: true,
      unresolved_containers: 2,
      omitted_images: 1,
      exposure_known: true,
      internet_exposure: "possible",
      images: [
        {
          image_id: "image/sha256:a",
          name: "registry.example.test/payments:1.2",
          containers: ["c"],
          findings_known: true,
          open_findings: 3,
          critical: 1,
          high: 1,
          known_exploited: 1,
        },
        { image_id: "image/sha256:b", containers: ["d"], findings_known: false, open_findings: 0, critical: 0, high: 0, known_exploited: 0 },
      ],
    }),
  ).toEqual([
    "2 sampled containers could not be matched to an image; what they run is not shown.",
    "1 more image is not shown.",
    "Runs registry.example.test/payments:1.2: 3 open findings, 1 critical, 1 high, 1 known exploited.",
    "Runs image/sha256:b: findings not measured.",
    "Internet exposure: possible, not confirmed.",
  ]);
  expect(impactLines({ images_known: false, images: [], unresolved_containers: 0, omitted_images: 0, exposure_known: false })).toEqual([
    "The images these containers run could not be read.",
    "Internet exposure not measured.",
  ]);
});
