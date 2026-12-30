import type { AssetLocations, InstalledImage, PackageFindingsRollup } from "./api";

// attack is the blast radius, the walk every surface counts (MCP's
// blast_radius included); in and both are the structural walks.
export type BlastDir = "attack" | "in" | "both";

// A package's id is "pkg:<ecosystem>/<name>@<version>".
export function isPackageId(id: string): boolean {
  return id.startsWith("pkg:");
}

function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}

function otherRunnersText(loc: AssetLocations): string {
  const at = loc.other_runners_at_least ? "at least " : "";
  return `${at}${plural(loc.other_runner_count, "other runner")} (not container images)`;
}

// installedSummary says where a package is installed. A truncated list is a
// prefix, so every count in it is a lower bound ("at least"), and an empty
// truncated list is unknown, never "none".
export function installedSummary(loc: AssetLocations): string {
  const n = loc.image_count;
  const hasOthers = loc.other_runners_known && loc.other_runner_count > 0;
  if (n === 0) {
    if (loc.truncated) return "Unknown — no image was found in the part of the list that was read; more may exist";
    return hasOthers
      ? `Not installed in any container image; ${otherRunnersText(loc)} ship it`
      : "No container image ships this package";
  }
  const atLeast = loc.truncated ? "at least " : "";
  const accounts = loc.accounts.length;
  const across = accounts > 0 ? ` across ${atLeast}${plural(accounts, "account")}` : "";
  const others = hasOthers ? `; also ${otherRunnersText(loc)}` : "";
  return `Installed in ${atLeast}${plural(n, "image")}${across} (${runningSummary(loc)})${others}`;
}

// runningSummary counts the running images. An image with no workload and
// running_known false is unmeasured (a cut workload read, or runtimes with no
// workload inventory), so the count is then a lower bound, and "0 running" is
// "running: unknown", never a measurement.
function runningSummary(loc: AssetLocations): string {
  const unmeasured = loc.images.some((im) => im.running_count === 0 && !im.running_known);
  const why = unmeasured && loc.running_gap ? ` — ${loc.running_gap}` : "";
  if (unmeasured && loc.running_image_count === 0) return `running: unknown${why}`;
  const atLeast = loc.truncated || loc.running_truncated || unmeasured ? "at least " : "";
  return `${atLeast}${loc.running_image_count} running${why}`;
}

// Mirrors packageHostTypes in internal/app/asset/packages_of.go (TestFrontendVMTypesMatch pins them).
const VM_TYPES = new Set(["ec2_instance", "gce_instance", "azure_vm", "oci_instance"]);

// BLAST_UNWALKABLE_TYPES mirrors blastSinkTypes and non-exit types in
// internal/graphschema/blast.go: asset types where an outgoing attack walk
// (direction=attack) has no modelled attack steps and returns HTTP 422.
export const BLAST_UNWALKABLE_TYPES = new Set([
  "package",
  "elastic_ip",
  "iam_policy",
  "dns_zone",
  "vpc",
  "subnet",
  "k8s_role",
  "k8s_cluster_role",
  "container_image",
  "container",
  "github_workflow_reference",
  "exposed_secret",
  "secretsmanager_secret",
  "ssm_parameter",
  "gcp_secret",
  "s3_bucket",
  "gcs_bucket",
  "cloudsql_instance",
  "azure_sql_server",
  "azure_sql_database",
  "azure_public_ip",
  "azure_managed_identity",
  "azure_service_principal",
  "api_gateway",
  "eks_cluster",
  "ecs_cluster",
  "rds_cluster",
  "docdb_cluster",
  "cloudfront_distribution",
  "cloud_account",
  "data_class",
  "internet",
  "dynamodb_table",
  "efs_file_system",
  "azure_blob_container",
  "firestore_collection",
]);

export function isAWSAccountRoot(id?: string): boolean {
  if (!id || !id.startsWith("arn:")) return false;
  const parts = id.split(":");
  return parts.length === 6 && parts[2] === "iam" && parts[3] === "" && parts[4] !== "" && parts[5] === "root";
}

// canAttackWalk reports whether an asset can perform an outgoing attack walk
// (direction=attack). If false, the server returns 422 for direction=attack,
// so the UI must default to incoming ("in") and avoid firing direction=attack.
export function canAttackWalk(type?: string, id?: string): boolean {
  if (id && (isPackageId(id) || isAWSAccountRoot(id))) return false;
  if (!type) return false;
  return !BLAST_UNWALKABLE_TYPES.has(type);
}

export const BLAST_UNWALKED_REASONS: Record<string, string> = {
  package: "a package has no blast radius of its own; its reach is that of the workloads running it",
  elastic_ip: "an Elastic IP has no blast radius of its own",
  iam_policy: "a policy has no blast radius of its own; its reach is that of the users and roles holding it",
  dns_zone: "a DNS zone has no blast radius of its own; it only groups its records",
  vpc: "a network has no blast radius of its own",
  subnet: "none of its relationships is a step an attacker can take",
  k8s_role: "a Kubernetes role has no blast radius of its own; its reach is that of the accounts bound to it",
  k8s_cluster_role: "a Kubernetes cluster role has no blast radius of its own; its reach is that of the accounts bound to it",
  container_image: "an image has no identity of its own; its reach is that of the workloads running it",
  container: "a container has no identity of its own; its reach is that of the workload running it",
  github_workflow_reference: "a workflow reference has no blast radius of its own; its reach is that of the workflows calling it",
  exposed_secret: "what a leaked secret unlocks is not recorded, so its reach cannot be measured",
  secretsmanager_secret: "what a secret unlocks is not recorded, so its reach cannot be measured",
  ssm_parameter: "what a parameter unlocks is not recorded, so its reach cannot be measured",
  gcp_secret: "what a secret unlocks is not recorded, so its reach cannot be measured",
  s3_bucket: "what a bucket's contents unlock is not recorded, so its reach cannot be measured",
  gcs_bucket: "what a bucket's contents unlock is not recorded, so its reach cannot be measured",
  cloudsql_instance: "what a database's contents unlock is not recorded, so its reach cannot be measured",
  azure_sql_server: "what a database server's contents unlock is not recorded, so its reach cannot be measured",
  azure_sql_database: "what a database's contents unlock is not recorded, so its reach cannot be measured",
  azure_public_ip: "what a public IP address fronts is not recorded, so its reach cannot be measured",
  azure_managed_identity: "an Azure identity's role assignments are not recorded, so what it can reach cannot be measured",
  azure_service_principal: "an Azure identity's role assignments are not recorded, so what it can reach cannot be measured",
  api_gateway: "the functions and services an API gateway integrates with are not recorded, so its reach cannot be measured",
  eks_cluster: "a cluster's node groups, nodes, workloads and cluster role are not recorded as its edges, so its reach cannot be measured",
  ecs_cluster: "a cluster's services and tasks are not recorded as its edges, so its reach cannot be measured",
  rds_cluster: "a database cluster's security groups and what its contents unlock are not recorded, so its reach cannot be measured",
  docdb_cluster: "a database cluster's security groups and what its contents unlock are not recorded, so its reach cannot be measured",
  cloudfront_distribution: "the origins a distribution serves are not recorded, so its reach cannot be measured",
  cloud_account: "an account's reach is every resource in it, held by ownership, which the blast radius does not count",
  dynamodb_table: "what a table's contents unlock is not recorded, so its reach cannot be measured",
  efs_file_system: "what a file system's contents unlock is not recorded, so its reach cannot be measured",
  azure_blob_container: "what a blob container's contents unlock is not recorded, so its reach cannot be measured",
  firestore_collection: "what a collection's contents unlock is not recorded, so its reach cannot be measured",
};

export function blastUnwalkedReason(type?: string, id?: string): string {
  if (id && isAWSAccountRoot(id)) {
    return "the root user holds every permission in its account, so its reach is the whole account, which the blast radius does not count";
  }
  if (!type) return "";
  return BLAST_UNWALKED_REASONS[type] ?? (BLAST_UNWALKABLE_TYPES.has(type) ? "this asset type has no blast radius of its own" : "");
}

// hasPackageList is true for the assets whose packages carry findings of their
// own: container images and virtual machines.
export function hasPackageList(type: string | undefined): boolean {
  return type === "container_image" || isVM(type);
}

export function isVM(type: string | undefined): boolean {
  return type !== undefined && VM_TYPES.has(type);
}

// HOST_OVERLAP_NOTE says how a host's package findings relate to its own: the
// host's vulnerability findings (vm_vuln) are derived from the same advisories
// on the same packages, so the two counts are two views of one set.
export const HOST_OVERLAP_NOTE =
  "These overlap the host's own findings: each host vulnerability finding (vm_vuln) is one of these advisories placed on the host or its fleet, so do not add the two counts. This view groups them by package, where the fix lands.";

const BOUND_WORDS: Record<string, string> = {
  packages_truncated: "its package list was cut short",
  inventory_unknown: "no complete package inventory is recorded",
  coverage_gap: "some of its packages were not matched or inventoried",
};

// CVE_GAP_WORDS name each package_cve_gap behind cve_not_matchable: the gaps
// call for different fixes, so one sentence for all of them pointed at the
// wrong one. Mirrors cveGapPhrases in internal/app/assetctx/package_findings.go
// (TestFrontendCVEGapWordsMatch pins them).
const CVE_GAP_WORDS: Record<string, string> = {
  no_source_package_names: "its inventory lists binary package names only, and the advisory feed is keyed by source package",
  eol_distro: "its OS release is past end of life, so no further advisories are published",
  no_advisory_source: "its OS has no advisory feed that matches its packages",
  unknown_release: "its OS release could not be read, so no advisory set applies",
  advisory_source_disabled: "the advisory feed for its OS is switched off in this deployment",
  package_db_unread: "its OS package database could not be read in full",
  scan_incomplete: "the scan stopped before reading every layer",
};
const CVE_GAP_UNNAMED = "its packages cannot all be matched against an advisory feed";

function boundReasonWord(b: string, cveGap?: string): string {
  if (b === "cve_not_matchable") {
    return cveGap && Object.hasOwn(CVE_GAP_WORDS, cveGap) ? CVE_GAP_WORDS[cveGap] : CVE_GAP_UNNAMED;
  }
  return Object.hasOwn(BOUND_WORDS, b) ? BOUND_WORDS[b] : b;
}

// boundReasons says in words why a package-findings count is a lower bound.
export function boundReasons(r: PackageFindingsRollup): string[] {
  return r.lower_bound_reasons.map((b) => boundReasonWord(b, r.cve_gap));
}

// formatBoundReasons turns risk_lower_bound_reasons codes into human-readable text.
export function formatBoundReasons(reasons: string[], cveGap?: string): string {
  const seen = new Set<string>();
  const parts: string[] = [];
  for (const b of reasons) {
    const text = boundReasonWord(b, cveGap);
    if (text && !seen.has(text)) {
      seen.add(text);
      parts.push(text);
    }
  }
  return parts.join(", ");
}

// packageFindingsSummary says what a package-findings rollup found. A lower
// bound reads "at least", and a total of 0 with any reason for a lower bound is
// unknown, never "no findings".
export function packageFindingsSummary(r: PackageFindingsRollup): string {
  if (r.total === 0 && r.count_at_least) {
    return `Unknown — the findings on its packages were not measured: ${boundReasons(r).join("; ")}`;
  }
  const atLeast = r.count_at_least ? "at least " : "";
  const kev = r.kev_known ? `${r.known_exploited_count} KEV` : "KEV not checked";
  return `${atLeast}${plural(r.total, "finding")} on its packages (${kev})`;
}

// digest12 shortens "sha256:<hex>" to its first twelve hex digits.
export function digest12(digest: string): string {
  const hex = digest.replace(/^sha256:/, "");
  return hex.length > 12 ? hex.slice(0, 12) : hex;
}

// imageLabel is repository:tag, falling back to the short digest so a link is never blank.
export function imageLabel(im: InstalledImage): string {
  if (!im.repository) return digest12(im.digest) || im.id;
  return im.tag ? `${im.repository}:${im.tag}` : im.repository;
}

// runningLabel is the running state of an image: a count, "registry only" for
// an image seen only in a registry listing, "running: unknown" when no
// workload was found but that is not a measurement (the workload read was cut
// short, or a container runtime has no workload inventory).
export function runningLabel(im: InstalledImage, runningTruncated = false): string {
  if (im.running_count > 0) {
    const atLeast = runningTruncated ? "at least " : "";
    return `running: ${atLeast}${im.running_count} workload${im.running_count === 1 ? "" : "s"}`;
  }
  if (!im.running_known) return "running: unknown";
  return im.in_registry ? "registry only" : "no running workload seen";
}

export type ProbeStatus = "loading" | "error" | "ready";
export interface Probe {
  status: ProbeStatus;
  count: number;
  // floor: why a ready count is only a lower bound of what reaches the asset
  // (the walk's lower_bound_reason). An empty floor is not absence.
  floor?: string;
}

// blastWalkDirection is the walk a page direction asks the server for. A
// package's incoming walk is its dependents along the stored edges; every
// other asset's "Reached by" is the attack walk backwards (reached_by), which
// finds the internet behind an exposed asset and the security groups an
// ingress rule admits, both stored pointing away from it.
export function blastWalkDirection(dir: BlastDir, isPackage: boolean): BlastDir | "reached_by" {
  return dir === "in" && !isPackage ? "reached_by" : dir;
}

// reachers counts what reaches the asset in a reached-by walk: the assets
// besides the seed, and the internet when it is among the sentinels.
export function reachers(d: { assets: unknown[]; sentinels: { type: string }[] }): { assets: number; internet: boolean } {
  return { assets: d.assets.length - 1, internet: d.sentinels.some((s) => s.type === "internet") };
}
// InstallProbe is a package's install locations as evidence: container images
// and other runners (VMs) are counted apart.
export interface InstallProbe extends Probe {
  others: number;
  // atLeast: the image list or the other-runner count stopped at its cap, so
  // the counts are lower bounds.
  atLeast?: boolean;
}

// installProbe turns a locations read into evidence. A truncated read that
// found no image proves nothing, so it is "error", not absence.
export function installProbe(q: { isError: boolean; data?: AssetLocations }): InstallProbe {
  if (q.isError) return { status: "error", count: 0, others: 0 };
  if (q.data === undefined) return { status: "loading", count: 0, others: 0 };
  const d = q.data;
  const others = d.other_runners_known ? d.other_runner_count : 0;
  if (d.truncated && d.image_count === 0) return { status: "error", count: 0, others };
  return { status: "ready", count: d.image_count, others, atLeast: d.truncated || d.other_runners_at_least };
}

// blastHeading names what an asset page's walk counts, so its number never
// reads as another measure: "Blast radius" is only what the asset can reach.
// A package's incoming walk is its dependents (the images and repositories
// that run or declare it), which is not a blast radius: the graph does not
// walk out of a package.
export function blastHeading(dir: BlastDir, isPackage: boolean, connected: number, internet = false): { title: string; count: string } {
  if (dir === "in") {
    if (isPackage) return { title: "Dependents", count: `${plural(connected, "dependent")}` };
    if (internet) {
      return { title: "Reached by", count: connected === 0 ? "the internet reaches it" : `the internet and ${plural(connected, "asset")} reach it` };
    }
    return { title: "Reached by", count: `${plural(connected, "asset")} reach${connected === 1 ? "es" : ""} it` };
  }
  if (dir === "both") return { title: "Connections", count: `${connected} connected` };
  return { title: "Blast radius", count: `${connected} reachable` };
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
export function emptyBlastNotice(dir: BlastDir, incoming: Probe, installs?: InstallProbe): EmptyBlast {
  const probes: Probe[] = installs ? [incoming, installs] : [incoming];
  const installed = installs !== undefined && installs.status === "ready" && (installs.count > 0 || installs.others > 0);
  const found = installed || (incoming.status === "ready" && incoming.count > 0);
  if (found) {
    const what = installed
      ? installs.count > 0
        ? `Installed in ${installs.atLeast ? "at least " : ""}${plural(installs.count, "image")} (listed above)`
        : `${installs.atLeast ? "at least " : ""}${plural(installs.others, "other runner")} (not container images) ship this package`
      : `${plural(incoming.count, "asset")} reach${incoming.count === 1 ? "es" : ""} this asset`;
    return {
      kind: "incoming",
      message: dir === "attack"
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
  if (incoming.floor) {
    // Nothing modelled reaches it, but the walk is a floor (identities granted
    // access by policy have no edge): not isolation.
    return {
      kind: "unknown",
      message: dir === "attack"
        ? `Nothing is reachable from this asset. What reaches it is not known to be nothing: ${incoming.floor}.`
        : `No modelled path reaches this asset, which is not isolation: ${incoming.floor}.`,
    };
  }
  return {
    kind: "isolated",
    message: dir === "in" ? "Isolated — nothing can reach this asset."
      : dir === "both" ? "Isolated — no connections to this asset."
      : "Isolated — nothing reachable from this asset.",
  };
}
