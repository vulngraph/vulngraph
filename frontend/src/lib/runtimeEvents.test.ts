import { expect, test } from "vitest";
import { activityCells, ruleTitle, severityTone, stripFalcoPrefix, whatHappened } from "./runtimeEvents";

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
});

test("stripFalcoPrefix drops the leading time and priority only when both are there", () => {
  expect(stripFalcoPrefix("14:06:03.502144871: Critical Outbound connection (a=b)")).toBe("Outbound connection (a=b)");
  expect(stripFalcoPrefix("9:02:11: Warning Shell spawned")).toBe("Shell spawned");
  expect(stripFalcoPrefix("Shell spawned: Warning here")).toBe("Shell spawned: Warning here");
  expect(stripFalcoPrefix("14:06:03: Shell spawned")).toBe("14:06:03: Shell spawned");
  expect(stripFalcoPrefix("")).toBe("");
});

test.each([
  ["tetragon", "process_kprobe", "tcp_connect daddr=203.0.113.9 dport=80 protocol=IPPROTO_TCP family=AF_INET", "Connection to 203.0.113.9:80 (TCP)"],
  ["tetragon", "p", "tcp_connect daddr=203.0.113.9 dport=53 protocol=IPPROTO_UDP", "Connection to 203.0.113.9:53 (UDP)"],
  ["tetragon", "p", "tcp_connect daddr=2001:db8::1 dport=443", "Connection to [2001:db8::1]:443"],
  ["tetragon", "p", "tcp_connect daddr=10.0.0.1 dport=80 protocol=IPPROTO_FOO", "Connection to 10.0.0.1:80 (FOO)"],
  ["tetragon", "p", "security_file_permission path=/etc/shadow arg1=4", "File access: /etc/shadow"],
  ["tetragon", "process_exec", "", "Process started"],
  ["tetragon", "process_exit", undefined, "Process exited"],
  ["tetragon", "p", "security_file_permission path=/etc/my file arg1=4", "security_file_permission path=/etc/my file arg1=4"],
  ["tetragon", "p", "tcp_connect daddr=x dport=notaport", "tcp_connect daddr=x dport=notaport"],
  ["tetragon", "process_kprobe", "something unexpected happened", "something unexpected happened"],
  ["tetragon", "process_exec", "starting nginx", "starting nginx"],
  ["falco", "r", "14:06:03.5: Critical Outbound connection to C2 server (c2_domain=a.example command=curl -s x)", "Outbound connection to C2 server"],
  ["falco", "r", "Warning Shell spawned (user=root)", "Warning Shell spawned"],
  ["falco", "r", "A shell was spawned", "A shell was spawned"],
  ["falco", "r", undefined, ""],
])("whatHappened(%s, %s, %j)", (source, rule, message, want) => {
  expect(whatHappened(source as string, rule as string, message as string | undefined)).toBe(want);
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
