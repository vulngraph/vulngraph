import type { AssetRuntimeEvents, RuntimeEventSummary } from "./api";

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

// DRIFT_SOURCE is the source of a sample Vulngraph derived itself: an exec
// a sensor reported of a path the container's image does not hold.
export const DRIFT_SOURCE = "vulngraph_drift";

// ruleTitle is the readable title of a rule and, when the title differs from
// the name, the raw name to show beside it. A Tetragon event kind and
// Vulngraph's drift rule are rewritten; a policy name or any Falco rule is
// shown as is.
export function ruleTitle(source: string, rule: string): { title: string; raw?: string } {
  if (source === DRIFT_SOURCE) return { title: "Container drift: executable not in its image", raw: rule };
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

// whatHappened is the one-line plain-language account of a sample. A Tetragon
// probe's connection or file access is built from the sample's typed fields
// (dest_addr, dest_port, protocol, path) only: the message is display text and is
// never parsed, because anything inside a workload can write "daddr=..." into a
// path or an argument. A Falco message loses its prefix and trailing field list.
export function whatHappened(source: string, rule: string, latest?: RuntimeEventSummary["latest"]): string {
  const text = (latest?.message ?? "").trim();
  if (source === "tetragon") {
    if (latest?.dest_addr) {
      const addr = latest.dest_addr;
      const host = addr.includes(":") ? `[${addr}]` : addr;
      const port = latest.dest_port ? `:${latest.dest_port}` : "";
      const p = latest.protocol ?? "";
      const proto = p ? (PROTOCOL[p] ?? p.replace(/^IPPROTO_/, "")) : "";
      return `Connection to ${host}${port}${proto ? ` (${proto})` : ""}`;
    }
    if (latest?.path) return `File access: ${latest.path}`;
    if (rule === "process_exec" && text === "") return "Process started";
    if (rule === "process_exit" && text === "") return "Process exited";
    return text;
  }
  return stripFieldList(stripFalcoPrefix(text));
}

// A key=value list: a key, "=", and no parentheses.
const FIELD_LIST = /^[A-Za-z_][\w.]*=[^()]*$/;

// stripFieldList drops the one parenthesised field list Falco ends a message
// with. Only the last " (" counts and only when the message ends in ")" and the
// group is a key=value list; anything else, including text after an earlier
// "(k=v", is shown whole.
function stripFieldList(text: string): string {
  if (!text.endsWith(")")) return text;
  const at = text.lastIndexOf(" (");
  if (at <= 0 || !FIELD_LIST.test(text.slice(at + 2, -1))) return text;
  return text.slice(0, at);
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
// come from stored samples, so the line makes no claim about event counts. The
// window holds 168 hour buckets, which can touch 8 UTC dates, so days are not
// given against a total.
export function seenBeforeLine(
  e: Pick<RuntimeEventSummary, "first_seen" | "active_days">,
  nowMs: number = Date.now(),
): string {
  const first = agoWords(e.first_seen, nowMs);
  const days = e.active_days ?? 0;
  if (days <= 1) return `First seen ${first}`;
  return `Seen on ${days} days in the last week · first seen ${first}`;
}

// "expected" is a person's confirmed mark that has not lapsed; "suggested" an
// agent's unconfirmed one; "lapsed" a confirmed mark whose date passed (a person
// once judged it expected); "lapsed-suggestion" an agent's suggestion nobody
// confirmed before it expired, which is no one's judgement.
export type ExpectedKind = "expected" | "suggested" | "lapsed" | "lapsed-suggestion";

// hasLapsed is the one place expiry is decided: from expires_at against the
// caller's clock, never from the response's snapshot flag. An unreadable date
// counts as lapsed.
export function hasLapsed(expiresAt: string, nowMs: number): boolean {
  const at = new Date(expiresAt).getTime();
  return Number.isNaN(at) || nowMs >= at;
}

// expectedKind is how a rule's mark reads at nowMs. Status decides what a
// lapsed mark was; an expired suggestion never reads as expected history.
export function expectedKind(e: Pick<RuntimeEventSummary, "expected">, nowMs: number): ExpectedKind | undefined {
  const x = e.expected;
  if (!x) return undefined;
  const confirmed = x.status === "confirmed";
  if (hasLapsed(x.expires_at, nowMs)) return confirmed ? "lapsed" : "lapsed-suggestion";
  return confirmed ? "expected" : "suggested";
}

// expectedLast moves rules a person confirmed expected after all others. Each
// group keeps its order, so the server's severity-then-recency order holds.
export function expectedLast<T extends Pick<RuntimeEventSummary, "expected">>(events: T[], nowMs: number): T[] {
  const isExp = (e: T) => expectedKind(e, nowMs) === "expected";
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
  command?: string;
  marksKnown: boolean;
  nowMs: number;
}): string {
  const { assetId, assetName, event: e, command, marksKnown, nowMs } = args;
  const parts = [
    `Runtime signal on workload ${assetName ? `${assetName} ` : ""}(asset id ${assetId})`,
    `rule: ${e.rule}`,
    `sensor: ${e.source}`,
    `severity: ${e.severity || "none stated"}`,
    `last seen: ${e.last_seen}`,
    `first seen: ${e.first_seen}`,
    `seen on ${e.active_days ?? 0} days in the last week, ${e.active_hours} active hours (samples, not counts)`,
  ];
  if (command) parts.push(`sample command: ${clip(command, 300)}`);
  parts.push(`expected: ${expectedPhrase(e, marksKnown, nowMs)}`);
  return parts.join("; ");
}

function expectedPhrase(e: RuntimeEventSummary, marksKnown: boolean, nowMs: number): string {
  if (!marksKnown) return "not known (the marks could not be loaded)";
  const x = e.expected;
  const kind = expectedKind(e, nowMs);
  if (!x || !kind) return "no mark";
  const until = expectedDate(x.expires_at);
  if (kind === "lapsed-suggestion") {
    return `an agent's suggestion that no person confirmed expired on ${until}; it was never a person's judgement and is not evidence that the rule is expected`;
  }
  const reason = clip(x.reason, 200);
  if (kind === "expected") {
    const by =
      x.author_kind === "agent" && x.confirmed_by
        ? `suggested by ${x.set_by}, confirmed by ${x.confirmed_by}`
        : `by ${x.set_by}`;
    return `marked expected until ${until} ${by}: ${reason}`;
  }
  if (kind === "suggested") return `suggested as expected by an agent, not confirmed by a person: ${reason}`;
  return `a person's mark that was expected until ${until} has lapsed, so the rule is not expected now: ${reason}`;
}

const EXPOSURE_TEXT: Record<string, string> = {
  confirmed: "Internet exposure: confirmed.",
  possible: "Internet exposure: possible, not confirmed.",
  none: "No internet route found.",
};

// impactLines is the plain account of what the sampled containers run and how
// exposed the asset is. Every part the server could not measure says so: an
// empty image list or a missing exposure is never read as none.
export function impactLines(impact: AssetRuntimeEvents["impact"]): string[] {
  if (!impact) return [];
  const out: string[] = [];
  if (!impact.images_known) out.push("The images these containers run could not be read.");
  if (impact.unresolved_containers > 0) {
    const n = impact.unresolved_containers;
    out.push(`${n} sampled ${n === 1 ? "container" : "containers"} could not be matched to an image; what ${n === 1 ? "it runs" : "they run"} is not shown.`);
  }
  if (impact.omitted_images > 0) out.push(`${impact.omitted_images} more ${impact.omitted_images === 1 ? "image is" : "images are"} not shown.`);
  for (const img of impact.images) {
    const name = img.name || img.image_id;
    if (!img.findings_known) {
      out.push(`Runs ${name}: findings not measured.`);
      continue;
    }
    const parts = [`${img.open_findings} open ${img.open_findings === 1 ? "finding" : "findings"}`];
    if (img.critical) parts.push(`${img.critical} critical`);
    if (img.high) parts.push(`${img.high} high`);
    if (img.known_exploited) parts.push(`${img.known_exploited} known exploited`);
    out.push(`Runs ${name}: ${parts.join(", ")}.`);
  }
  const exposure = impact.exposure_known || impact.internet_exposure ? EXPOSURE_TEXT[impact.internet_exposure ?? ""] : undefined;
  out.push(exposure ?? "Internet exposure not measured.");
  return out;
}
