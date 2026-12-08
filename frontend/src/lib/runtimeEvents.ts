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
