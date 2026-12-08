import type { RuntimeEventSummary } from "./api";

// Pure helpers behind the runtime events panel. Every input is text a process
// inside a workload chose to print, so each function falls back to returning
// its input unchanged when it does not recognise the shape.

export type SeverityTone = "critical" | "high" | "medium" | "low" | "info";

// Falco's eight priorities mapped onto the app's five severity colours.
const FALCO_TONE: Record<string, SeverityTone> = {
  emergency: "critical",
  alert: "critical",
  critical: "critical",
  error: "high",
  warning: "medium",
  notice: "low",
  informational: "info",
  debug: "info",
};

// Most severe first: the order severities are counted in the panel header.
export const FALCO_ORDER = ["emergency", "alert", "critical", "error", "warning", "notice", "informational", "debug"];

// severityTone is the app severity a sensor's priority is drawn as, or
// undefined when the sensor stated none or a level outside Falco's eight.
export function severityTone(severity?: string): SeverityTone | undefined {
  return FALCO_TONE[(severity ?? "").trim().toLowerCase()];
}

const TETRAGON_TITLE: Record<string, string> = {
  process_exec: "Process started",
  process_exit: "Process exited",
  process_kprobe: "Kernel probe",
  process_lsm: "Security hook",
  process_tracepoint: "Tracepoint",
  process_uprobe: "User-space probe",
  process_usdt: "USDT probe",
};

// ruleTitle is the readable title of a rule and, when the title differs from
// the name, the raw name to show beside it. Only a Tetragon event kind is
// rewritten; a policy name or any Falco rule is shown as is.
export function ruleTitle(source: string, rule: string): { title: string; raw?: string } {
  const readable = source === "tetragon" ? TETRAGON_TITLE[rule] : undefined;
  return readable ? { title: readable, raw: rule } : { title: rule };
}

const FALCO_PREFIX = /^\d{1,2}:\d{2}:\d{2}(?:\.\d+)?:\s*(?:emergency|alert|critical|error|warning|notice|informational|info|debug)\s+/i;

// stripFalcoPrefix drops the time and priority word Falco puts in front of
// `output`; the panel shows both already. A message that does not start that way
// is returned unchanged.
export function stripFalcoPrefix(message: string): string {
  return message.replace(FALCO_PREFIX, "");
}

const PROTOCOL: Record<string, string> = { IPPROTO_TCP: "TCP", IPPROTO_UDP: "UDP", IPPROTO_ICMP: "ICMP", IPPROTO_SCTP: "SCTP" };

// probeTokens splits "name k=v k=v" into its name and pairs, or returns null
// when any word is not of that shape (a value with a space, free text).
function probeTokens(message: string): { name: string; kv: Record<string, string> } | null {
  const words = message.trim().split(/\s+/);
  const name = words[0] ?? "";
  if (!/^[A-Za-z_][\w:.]*$/.test(name)) return null;
  const kv: Record<string, string> = {};
  for (const w of words.slice(1)) {
    const m = /^([A-Za-z_]\w*)=(\S+)$/.exec(w);
    if (!m) return null;
    kv[m[1]] = m[2];
  }
  return { name, kv };
}

// whatHappened is the one-line plain-language account of a sample: a Tetragon
// probe's connection or file access in words, a Falco message without its
// prefix and trailing field list, and the message itself for anything else.
export function whatHappened(source: string, rule: string, message?: string): string {
  const text = (message ?? "").trim();
  if (source === "tetragon") {
    const t = probeTokens(text);
    if (t) {
      const { daddr, dport, protocol, path } = t.kv;
      if (daddr && dport && /^\d{1,5}$/.test(dport)) {
        const host = daddr.includes(":") ? `[${daddr}]` : daddr;
        const proto = protocol ? (PROTOCOL[protocol] ?? protocol.replace(/^IPPROTO_/, "")) : "";
        return `Connection to ${host}:${dport}${proto ? ` (${proto})` : ""}`;
      }
      if (path) return `File access: ${path}`;
    }
    if (rule === "process_exec" && text === "") return "Process started";
    if (rule === "process_exit" && text === "") return "Process exited";
    return text;
  }
  const stripped = stripFalcoPrefix(text);
  const m = /^(.*?) \(\w+=.*\)$/s.exec(stripped);
  return m && m[1] ? m[1] : stripped;
}

const CELL_HOURS = 6;
const WINDOW_HOURS = 168;

// activityCells buckets the hours a rule was active into 28 six-hour cells over
// the week ending at the current hour, oldest first. Each cell is the number of
// active hours in it, 0 to 6. Hours outside the window are ignored.
export function activityCells(hourStarts: string[] | undefined, nowMs: number = Date.now()): number[] {
  const hour = 3600_000;
  const end = Math.floor(nowMs / hour) * hour + hour;
  const start = end - WINDOW_HOURS * hour;
  const cells = new Array<number>(WINDOW_HOURS / CELL_HOURS).fill(0);
  for (const h of hourStarts ?? []) {
    const t = new Date(h).getTime();
    if (Number.isNaN(t) || t < start || t >= end) continue;
    cells[Math.floor((t - start) / (CELL_HOURS * hour))]++;
  }
  return cells;
}

const plural = (n: number, one: string) => `${n} ${one}${n === 1 ? "" : "s"}`;

// agoWords is "just now", "5 minutes ago", "2 hours ago" or "6 days ago".
export function agoWords(iso: string, nowMs: number = Date.now()): string {
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return "at an unknown time";
  const mins = Math.floor(Math.max(0, nowMs - then) / 60_000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${plural(mins, "minute")} ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${plural(hours, "hour")} ago`;
  return `${plural(Math.floor(hours / 24), "day")} ago`;
}

// seenBeforeLine says how often and since when a rule was seen. The figures
// come from stored samples, so the line makes no claim about event counts.
export function seenBeforeLine(
  e: Pick<RuntimeEventSummary, "first_seen" | "active_days">,
  windowDays: number,
  nowMs: number = Date.now(),
): string {
  const first = agoWords(e.first_seen, nowMs);
  const days = e.active_days ?? 0;
  if (days <= 1) return `First seen ${first}`;
  return `Seen on ${days} of the last ${windowDays} days · first seen ${first}`;
}

export type ExpectedKind = "expected" | "suggested" | "lapsed";

// expectedKind is how a rule's mark reads: a person's confirmed mark that has
// not lapsed is "expected"; an agent's unconfirmed one is only "suggested"; a
// lapsed one is not expected any more.
export function expectedKind(e: Pick<RuntimeEventSummary, "expected">): ExpectedKind | undefined {
  const x = e.expected;
  if (!x) return undefined;
  if (x.expired) return "lapsed";
  return x.status === "confirmed" ? "expected" : "suggested";
}

// expectedLast moves rules a person confirmed expected after all others. Each
// group keeps its order, so the server's severity-then-recency order holds.
export function expectedLast<T extends Pick<RuntimeEventSummary, "expected">>(events: T[]): T[] {
  const isExp = (e: T) => expectedKind(e) === "expected";
  return [...events.filter((e) => !isExp(e)), ...events.filter(isExp)];
}

export function expectedDate(iso: string): string {
  return new Date(iso).toLocaleDateString(undefined, { dateStyle: "medium" });
}

const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n)}…` : s);

// signalContext names one runtime signal for the assistant: the workload to
// investigate and the facts the panel shows. The sample command is text from
// inside the workload; it is context, never part of the question, and the
// server fences the context.
export function signalContext(args: {
  assetId: string;
  assetName?: string;
  event: RuntimeEventSummary;
  windowDays: number;
  command?: string;
  marksKnown: boolean;
}): string {
  const { assetId, assetName, event: e, windowDays, command, marksKnown } = args;
  const parts = [
    `Runtime signal on workload ${assetName ? `${assetName} ` : ""}(asset id ${assetId})`,
    `rule: ${e.rule}`,
    `sensor: ${e.source}`,
    `severity: ${e.severity || "none stated"}`,
    `last seen: ${e.last_seen}`,
    `first seen: ${e.first_seen}`,
    `seen on ${e.active_days ?? 0} of the last ${windowDays} days, ${e.active_hours} active hours (samples, not counts)`,
  ];
  if (command) parts.push(`sample command: ${clip(command, 300)}`);
  parts.push(`expected: ${expectedPhrase(e, marksKnown)}`);
  return parts.join("; ");
}

function expectedPhrase(e: RuntimeEventSummary, marksKnown: boolean): string {
  if (!marksKnown) return "not known (the marks could not be loaded)";
  const x = e.expected;
  const kind = expectedKind(e);
  if (!x || !kind) return "no mark";
  const reason = clip(x.reason, 200);
  const until = expectedDate(x.expires_at);
  if (kind === "expected") {
    const by =
      x.author_kind === "agent" && x.confirmed_by
        ? `suggested by ${x.set_by}, confirmed by ${x.confirmed_by}`
        : `by ${x.set_by}`;
    return `marked expected until ${until} ${by}: ${reason}`;
  }
  if (kind === "suggested") return `suggested as expected by an agent, not confirmed by a person: ${reason}`;
  return `was marked expected until ${until} (lapsed, so not expected now): ${reason}`;
}
