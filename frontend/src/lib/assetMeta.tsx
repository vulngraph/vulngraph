import {
  ArrowLeftRight,
  Award,
  AtSign,
  Boxes,
  Box,
  Building2,
  Container,
  Cpu,
  Cylinder,
  Database,
  FolderGit2,
  Globe,
  GitBranch,
  HardDrive,
  KeyRound,
  Layers,
  Lock,
  Route,
  Server,
  ShieldCheck,
  Sigma,
  Webhook,
  Wifi,
  Zap,
  type LucideIcon,
} from "lucide-react";
import { timeAgo as timeAgoBase } from "./format";
import { assetTypeLabel } from "./labels";

// Visual metadata for asset rows — maps a backend asset `type` to an icon + tint,
// and a `provider` to a brand colour. Unknown types fall back to a neutral Box.

type TypeMeta = { icon: LucideIcon; color: string; bg: string; label: string };

const typeMeta: Record<string, TypeMeta> = {
  // ── Compute ───────────────────────────────────────────────────────────────
  ec2_instance:        { icon: Server,         color: "text-teal",     bg: "bg-teal/10",      label: "EC2" },
  gce_instance:        { icon: Server,         color: "text-sky",      bg: "bg-sky/10",       label: "GCE" },
  azure_vm:            { icon: Server,         color: "text-blue-400", bg: "bg-blue-400/10",  label: "VM" },
  lambda_function:     { icon: Zap,            color: "text-emerald",  bg: "bg-emerald/10",   label: "Lambda" },
  gcp_function:        { icon: Zap,            color: "text-sky",      bg: "bg-sky/10",       label: "Function" },
  ecs_service:         { icon: Cpu,            color: "text-teal",     bg: "bg-teal/10",      label: "ECS" },
  ecs_cluster:         { icon: Boxes,          color: "text-teal",     bg: "bg-teal/10",      label: "ECS Cluster" },

  // ── Databases ─────────────────────────────────────────────────────────────
  rds_instance:        { icon: Database,       color: "text-red",      bg: "bg-red/10",       label: "RDS" },
  cloud_sql:           { icon: Database,       color: "text-sky",      bg: "bg-sky/10",       label: "Cloud SQL" },
  azure_sql_server:    { icon: Database,       color: "text-blue-400", bg: "bg-blue-400/10",  label: "SQL Server" },
  azure_sql_database:  { icon: Database,       color: "text-blue-400", bg: "bg-blue-400/10",  label: "SQL DB" },
  dynamodb_table:      { icon: Database,       color: "text-amber",    bg: "bg-amber/10",     label: "DynamoDB" },

  // ── Storage ───────────────────────────────────────────────────────────────
  s3_bucket:           { icon: Cylinder,       color: "text-emerald",  bg: "bg-emerald/10",   label: "S3" },
  gcs_bucket:          { icon: Cylinder,       color: "text-sky",      bg: "bg-sky/10",       label: "GCS" },
  azure_storage:       { icon: Cylinder,       color: "text-blue-400", bg: "bg-blue-400/10",  label: "Blob" },
  ebs_volume:          { icon: HardDrive,      color: "text-text-2",   bg: "bg-surface-3",    label: "EBS" },

  // ── Networking ────────────────────────────────────────────────────────────
  vpc:                 { icon: Wifi,           color: "text-teal",     bg: "bg-teal/10",      label: "VPC" },
  vpc_network:         { icon: Wifi,           color: "text-sky",      bg: "bg-sky/10",       label: "VPC" },
  azure_vnet:          { icon: Wifi,           color: "text-blue-400", bg: "bg-blue-400/10",  label: "VNet" },
  subnet:              { icon: Route,          color: "text-text-2",   bg: "bg-surface-3",    label: "Subnet" },
  azure_subnet:        { icon: Route,          color: "text-blue-400", bg: "bg-blue-400/10",  label: "Subnet" },
  load_balancer:       { icon: ArrowLeftRight, color: "text-teal",     bg: "bg-teal/10",      label: "LB" },
  gcp_forwarding_rule: { icon: ArrowLeftRight, color: "text-sky",      bg: "bg-sky/10",       label: "LB" },
  security_group:      { icon: ShieldCheck,    color: "text-amber",    bg: "bg-amber/10",     label: "SG" },
  firewall:            { icon: ShieldCheck,    color: "text-amber",    bg: "bg-amber/10",     label: "FW" },
  elastic_ip:          { icon: Globe,          color: "text-teal",     bg: "bg-teal/10",      label: "EIP" },
  dns_record:          { icon: AtSign,         color: "text-text-2",   bg: "bg-surface-3",    label: "DNS" },
  dns_zone:            { icon: AtSign,         color: "text-text-2",   bg: "bg-surface-3",    label: "Zone" },
  api_gateway:         { icon: Webhook,        color: "text-teal",     bg: "bg-teal/10",      label: "API GW" },

  // ── Identity ──────────────────────────────────────────────────────────────
  iam_role:            { icon: KeyRound,       color: "text-amber",    bg: "bg-amber/10",     label: "Role" },
  iam_user:            { icon: KeyRound,       color: "text-amber",    bg: "bg-amber/10",     label: "IAM User" },
  iam_policy:          { icon: Lock,           color: "text-amber",    bg: "bg-amber/10",     label: "Policy" },
  service_account:     { icon: KeyRound,       color: "text-sky",      bg: "bg-sky/10",       label: "SA" },
  gcp_service_account: { icon: KeyRound,       color: "text-sky",      bg: "bg-sky/10",       label: "SA" },
  cloud_account:       { icon: Building2,      color: "text-text-2",   bg: "bg-surface-3",    label: "Account" },
  azure_subscription:  { icon: Building2,      color: "text-blue-400", bg: "bg-blue-400/10",  label: "Subscription" },

  // ── Certificates & Secrets ────────────────────────────────────────────────
  acm_certificate:     { icon: Award,          color: "text-teal",     bg: "bg-teal/10",      label: "Cert" },
  gcp_certificate:     { icon: Award,          color: "text-sky",      bg: "bg-sky/10",       label: "Cert" },
  ssl_certificate:     { icon: Award,          color: "text-teal",     bg: "bg-teal/10",      label: "Cert" },
  gcp_secret:          { icon: Lock,           color: "text-amber",    bg: "bg-amber/10",     label: "Secret" },
  kms_key:             { icon: KeyRound,       color: "text-red",      bg: "bg-red/10",       label: "KMS" },

  // ── Kubernetes ────────────────────────────────────────────────────────────
  kubernetes_workload: { icon: Container,      color: "text-sky",      bg: "bg-sky/10",       label: "Workload" },
  kubernetes_pod:      { icon: Container,      color: "text-sky",      bg: "bg-sky/10",       label: "Pod" },
  k8s_pod:             { icon: Container,      color: "text-sky",      bg: "bg-sky/10",       label: "Pod" },
  k8s_deployment:      { icon: Layers,         color: "text-sky",      bg: "bg-sky/10",       label: "Deploy" },
  k8s_service:         { icon: ArrowLeftRight, color: "text-sky",      bg: "bg-sky/10",       label: "Service" },
  k8s_workload:        { icon: Container,      color: "text-sky",      bg: "bg-sky/10",       label: "Workload" },
  gke_cluster:         { icon: Boxes,          color: "text-sky",      bg: "bg-sky/10",       label: "GKE" },
  eks_cluster:         { icon: Boxes,          color: "text-teal",     bg: "bg-teal/10",      label: "EKS" },

  // ── Code & Supply chain ───────────────────────────────────────────────────
  github_repo:         { icon: FolderGit2,     color: "text-text-2",   bg: "bg-surface-3",    label: "Repo" },
  package:             { icon: GitBranch,      color: "text-text-3",   bg: "bg-surface",      label: "Package" },
  container_image:     { icon: Container,      color: "text-text-2",   bg: "bg-surface-3",    label: "Image" },

  // ── Observability ─────────────────────────────────────────────────────────
  aws_cloudtrail:      { icon: Sigma,          color: "text-text-2",   bg: "bg-surface-3",    label: "CloudTrail" },
};

const fallbackType: TypeMeta = { icon: Box, color: "text-text-3", bg: "bg-surface", label: "" };

export function typeMetaFor(type: string): TypeMeta {
  return typeMeta[type] ?? fallbackType;
}

// Full names for Kubernetes types, for the asset page header, which has the room
// that the list badges' short labels ("Deploy") save.
const kubernetesHeaderLabel: Record<string, string> = {
  k8s_deployment: "Deployment",
  k8s_statefulset: "StatefulSet",
  k8s_daemonset: "DaemonSet",
  k8s_job: "Job",
  k8s_cronjob: "CronJob",
  k8s_pod: "Pod",
  k8s_cluster: "Cluster",
  k8s_namespace: "Namespace",
  k8s_service_account: "Service account",
};

export function headerTypeLabel(type: string): string {
  return kubernetesHeaderLabel[type] ?? (typeMetaFor(type).label || assetTypeLabel(type));
}

const providerColor: Record<string, string> = {
  aws: "text-orange border-orange/30 bg-orange/10",
  gcp: "text-sky border-sky/30 bg-sky/10",
  github: "text-text-2 border-border-subtle bg-surface",
  kubernetes: "text-teal border-teal/30 bg-teal/10",
  azure: "text-blue-400 border-blue-400/30 bg-blue-400/10",
};

// An asset with no provider of its own (the image scanner's packages) is
// "unattributed" on the wire, the filter value the API uses for it. It reads
// as what it is: software and code tied to no cloud account, never a blank
// chip. Its locations each name the provider of the image it was in.
export const UNATTRIBUTED_PROVIDER = "unattributed";
export const UNATTRIBUTED_PROVIDER_LABEL = "no cloud account";
export const UNATTRIBUTED_PROVIDER_TITLE =
  "Not tied to a cloud account: software and code, such as a package found in scanned container images. Its locations list each image's provider.";

export function providerLabel(provider: string): string {
  return !provider || provider === UNATTRIBUTED_PROVIDER ? UNATTRIBUTED_PROVIDER_LABEL : provider;
}

// A package that names a provider has it from a package source that read it on
// a host (a VM inventory) or in a repository SBOM (asset.packageSourceProviders);
// one found only in container images names none. Either way the node is shared
// by every place that ships the package.
export const PACKAGE_SOURCE_PROVIDER_TITLE =
  "Named by the package source that found it: a VM inventory (aws, gcp, azure) or a repository SBOM (github). A package found only in container images names none. It is one asset for every place that ships it: its page lists each location and that location's provider.";

export function providerTitle(provider: string, type?: string): string | undefined {
  if (!provider || provider === UNATTRIBUTED_PROVIDER) return UNATTRIBUTED_PROVIDER_TITLE;
  return type === "package" ? PACKAGE_SOURCE_PROVIDER_TITLE : undefined;
}

export function providerClass(provider: string): string {
  return providerColor[provider] ?? "text-text-3 border-border-subtle bg-surface";
}

export const GlobeIcon = Globe;

// timeAgo renders a compact relative time ("just now", "5m", "2h", "3d", "4w").
// Re-exported (as the "compact" style) from lib/format.ts's merged timeAgo, for
// callers that still import it from here.
export function timeAgo(iso?: string): string {
  return timeAgoBase(iso, "compact");
}
