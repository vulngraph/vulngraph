import type { AssetLocations, InstalledImage } from "./api";

export type BlastDir = "out" | "in" | "both";

// A package's id is "pkg:<ecosystem>/<name>@<version>".
export function isPackageId(id: string): boolean {
  return id.startsWith("pkg:");
}

function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}

// installedSummary says where a package is installed. A truncated list is a
// prefix, so its counts are lower bounds ("at least").
export function installedSummary(loc: AssetLocations): string {
  const n = loc.image_count;
  if (n === 0) {
    return loc.other_runner_count > 0
      ? `Not installed in any container image; ${plural(loc.other_runner_count, "other runner")} ship it`
      : "No container image ships this package";
  }
  const atLeast = loc.truncated ? "at least " : "";
  const accounts = loc.accounts.length;
  const running = loc.running_truncated ? `${loc.running_image_count}+ running` : `${loc.running_image_count} running`;
  const across = accounts > 0 ? ` across ${plural(accounts, "account")}` : "";
  return `Installed in ${atLeast}${plural(n, "image")}${across} (${running})`;
}

// digest12 shortens "sha256:<hex>" to its first twelve hex digits.
export function digest12(digest: string): string {
  const hex = digest.replace(/^sha256:/, "");
  return hex.length > 12 ? hex.slice(0, 12) : hex;
}

export function imageLabel(im: InstalledImage): string {
  return im.tag ? `${im.repository}:${im.tag}` : im.repository;
}

// runningLabel is the running state of an image: a count, "registry only" for
// an image seen only in a registry listing, "unknown" when the workload read
// was cut short.
export function runningLabel(im: InstalledImage): string {
  if (im.running_count > 0) return `running: ${im.running_count} workload${im.running_count === 1 ? "" : "s"}`;
  if (!im.running_known) return "unknown";
  return im.in_registry ? "registry only" : "no running workload seen";
}

export type ProbeStatus = "loading" | "error" | "ready";
export interface Probe {
  status: ProbeStatus;
  count: number;
}

export type EmptyBlast =
  | { kind: "isolated"; message: string }
  | { kind: "incoming"; message: string }
  | { kind: "unknown"; message: string }
  | { kind: "pending"; message: string };

// emptyBlastNotice decides what an empty blast-radius walk says. "Isolated" is
// a claim that nothing connects to the asset, so it needs evidence of absence
// on the incoming side: the reached-by walk (the current walk when dir is in
// or both, a probe otherwise) and, for a package, its install locations. A
// read that failed or is pending is never absence.
export function emptyBlastNotice(dir: BlastDir, incoming: Probe, installs?: Probe): EmptyBlast {
  const probes = installs ? [incoming, installs] : [incoming];
  const found = probes.find((p) => p.status === "ready" && p.count > 0);
  if (found) {
    const what = installs && installs.status === "ready" && installs.count > 0
      ? `Installed in ${plural(installs.count, "image")} (listed above)`
      : `${plural(incoming.count, "asset")} reach${incoming.count === 1 ? "es" : ""} this asset`;
    return {
      kind: "incoming",
      message: dir === "out"
        ? `Nothing is reachable from this asset, but it is not isolated: ${what}. Switch to “Reached by”.`
        : `${what}, but the walk drew no graph.`,
    };
  }
  if (probes.some((p) => p.status === "error")) {
    return { kind: "unknown", message: "Unknown — what reaches this asset could not be read, so it is not shown as isolated." };
  }
  if (probes.some((p) => p.status === "loading")) {
    return { kind: "pending", message: "Checking what reaches this asset…" };
  }
  return {
    kind: "isolated",
    message: dir === "in" ? "Isolated — nothing can reach this asset."
      : dir === "both" ? "Isolated — no connections to this asset."
      : "Isolated — nothing reachable from this asset.",
  };
}
