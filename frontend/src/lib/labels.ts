// Human labels for the snake_case identifiers the API returns: asset types,
// finding sources, score-factor sources and metadata keys. One home so the
// same identifier reads the same on every page.

// Words that are not plain lowercase English in a label: acronyms and
// product names.
const WORDS: Record<string, string> = {
  acm: "ACM", api: "API", arn: "ARN", aws: "AWS", azure: "Azure", cdn: "CDN",
  cloudfront: "CloudFront", cloudshell: "CloudShell", cloudtrail: "CloudTrail",
  codeowners: "CODEOWNERS", cspm: "CSPM", cve: "CVE", dependabot: "Dependabot",
  dns: "DNS", dynamodb: "DynamoDB", ebs: "EBS", ec2: "EC2", ecr: "ECR", ecs: "ECS",
  eip: "EIP", eks: "EKS", elasticache: "ElastiCache", epss: "EPSS", gce: "GCE",
  gcp: "GCP", gcs: "GCS", ghas: "GHAS", gke: "GKE", github: "GitHub", gitlab: "GitLab",
  guardduty: "GuardDuty", http: "HTTP", https: "HTTPS", iac: "IaC", iam: "IAM",
  id: "ID", imds: "IMDS", imdsv1: "IMDSv1", ip: "IP", k8s: "Kubernetes", kev: "KEV",
  kms: "KMS", kubernetes: "Kubernetes", lambda: "Lambda", lb: "LB", mfa: "MFA",
  oidc: "OIDC", opensearch: "OpenSearch", os: "OS", rds: "RDS", s3: "S3", sbom: "SBOM",
  scc: "SCC", secretsmanager: "Secrets Manager", sg: "SG", sns: "SNS", sql: "SQL",
  sqs: "SQS", ssl: "SSL", sso: "SSO", tls: "TLS", url: "URL", vm: "VM", vpc: "VPC",
};

// humanize turns a snake_case identifier into a sentence-case label, keeping
// acronyms and product names ("ecs_service" -> "ECS service").
export function humanize(id: string): string {
  const words = id.split(/[_\s]+/).filter(Boolean).map((w) => WORDS[w.toLowerCase()] ?? w.toLowerCase());
  const out = words.join(" ");
  return out.charAt(0).toUpperCase() + out.slice(1);
}

const ASSET_TYPES: Record<string, string> = {
  container_image: "Container image",
  github_repo: "GitHub repository",
  k8s_daemonset: "Kubernetes DaemonSet",
  k8s_statefulset: "Kubernetes StatefulSet",
  load_balancer: "Load balancer",
  package: "Package",
};

// assetTypeLabel names an asset type: "iam_policy" -> "IAM policy",
// "secretsmanager_secret" -> "Secrets Manager secret".
export function assetTypeLabel(type?: string | null): string {
  if (!type) return "";
  return ASSET_TYPES[type] ?? humanize(type);
}

// FINDING_SOURCES labels every finding source the Go tree can produce
// (coverage.DeclaredSources), plus the historical and runtime ones still in
// storage. TestFrontendSourceLabelsCoverEveryDeclaredSource
// (internal/app/coverage) fails when Go declares a source this map does not
// name. It is the one map: the Findings source filter lists it, and every row
// labels its source through sourceLabel.
export const FINDING_SOURCES: Record<string, string> = {
  cspm: "Posture checks",
  supply_chain: "Supply chain",
  vm_vuln: "VM vulnerabilities",
  base_image: "Base images",
  image_content: "Image contents",
  iac: "Infrastructure as code",
  iac_terraform: "Terraform (IaC)",
  ci_access: "CI access",
  aws_guardduty: "GuardDuty",
  aws_cost_anomaly: "AWS spend anomalies",
  gcp_scc: "GCP Security Command Center",
  azure_defender: "Microsoft Defender for Cloud",
  ghas_code_scanning: "GitHub code scanning",
  ghas_secrets: "GitHub secret scanning",
  falco: "Falco",
  runtime_sensor: "Runtime sensor",
  nuclei: "Nuclei (historical)",
};

// sourceLabel names where a finding or asset came from: a finding source
// ("supply_chain") or a connector type ("aws", "github").
export function sourceLabel(source?: string | null): string {
  if (!source) return "";
  return FINDING_SOURCES[source] ?? humanize(source);
}

const FACTORS: Record<string, string> = {
  base_severity: "Base severity",
  cross_cluster: "Cross-cluster",
  dns_takeover: "DNS takeover",
  signal_floor: "Signal floor",
  threat_floor: "Threat floor",
};

// factorLabel names a score-factor source ("kev" -> "KEV").
export function factorLabel(source?: string | null): string {
  if (!source) return "";
  return FACTORS[source] ?? humanize(source);
}
