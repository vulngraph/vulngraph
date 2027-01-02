// Typed client for the Vulngraph REST API. Session auth rides on the HttpOnly
// cookie, so every request sends credentials and never touches localStorage.
//
// Domain types are generated from the OpenAPI spec: run `bun run gen:api`
// to refresh `api.gen.ts` after a spec change. This barrel is the only place the
// app imports them from — never import from `api.gen` directly.

import type { components } from "./api.gen";

// APIError carries the HTTP status plus the server's problem `detail`.
// `message` is what the UI renders: a role refusal and a 429 with no detail are
// rewritten into clear permission / rate-limit copy (the raw detail is still on
// `.detail`).
export class APIError extends Error {
  public detail: string;
  constructor(
    public status: number,
    message: string,
    opts: { detail?: string } = {},
  ) {
    super(message);
    this.detail = opts.detail ?? message;
  }
}

// FORBIDDEN_MESSAGE is the UI copy for a role refusal: the action needs a role
// the session doesn't have. Clear and actionable, instead of a bare "Forbidden".
export const FORBIDDEN_MESSAGE =
  "You don't have permission to do this — it needs a higher role. Ask an admin if you need access.";

// RATE_LIMITED_MESSAGE is the UI copy for a 429 whose body carries no detail.
export const RATE_LIMITED_MESSAGE = "Rate limited — try again shortly.";

// GRAPH_RESTARTING_MESSAGE is the UI copy for a graph read whose retries all
// met the graph engine down (the worker restarting after a deploy, or still
// loading the graph). While it retries, GraphRetrying says so with the
// attempt; this is what stays once they are spent.
export const GRAPH_RESTARTING_MESSAGE = "The graph engine is restarting. Try again in a moment.";

// GRAPH_UNAVAILABLE_DETAIL starts the detail of the server's graph 503
// (explore.writeIfGraphUnavailable).
const GRAPH_UNAVAILABLE_DETAIL = "graph engine unavailable";

// graphRestartingMessage is GRAPH_RESTARTING_MESSAGE with the server's reason
// ("the graph worker refused the connection; it may be restarting").
function graphRestartingMessage(detail: string): string {
  const reason = detail.slice(GRAPH_UNAVAILABLE_DETAIL.length).replace(/^:\s*/, "").trim();
  return reason ? `${GRAPH_RESTARTING_MESSAGE} (${reason})` : GRAPH_RESTARTING_MESSAGE;
}

// isGraphRestarting reports a graph read refused because the engine is down
// for now: a 503 whose detail the server wrote for that, never another 503.
export function isGraphRestarting(e: unknown): boolean {
  return e instanceof APIError && e.status === 503 && e.detail.startsWith(GRAPH_UNAVAILABLE_DETAIL);
}

// ROLE_REFUSED_DETAIL is the detail the server's role gate (auth.RequireRole)
// sends with its 403.
const ROLE_REFUSED_DETAIL = "insufficient role";

// statusMessage is the user-facing text for a failed response: the server's
// problem detail, except where fixed copy says it better. A 403 from the role
// gate, or one with no detail, gets the permission copy; any other 403 keeps
// the server's reason (an expired approval, an API key where a person must
// sign in), because a higher role would not fix it. A 429 keeps the server's
// detail when it sent one (a provider rate-limiting a connector says which),
// and falls back to fixed copy when it didn't.
function statusMessage(status: number, detail: string, fromServer: boolean): string {
  if (status === 403 && (!fromServer || detail === ROLE_REFUSED_DETAIL)) return FORBIDDEN_MESSAGE;
  if (status === 429 && !fromServer) return RATE_LIMITED_MESSAGE;
  if (status === 503 && detail.startsWith(GRAPH_UNAVAILABLE_DETAIL)) return graphRestartingMessage(detail);
  return detail;
}

export function isUnauthorized(e: unknown): boolean {
  return e instanceof APIError && e.status === 401;
}

export function isForbidden(e: unknown): boolean {
  return e instanceof APIError && e.status === 403;
}

// errorMessage turns anything thrown into UI copy. Never "[object Object]".
export function errorMessage(e: unknown, fallback = "Something went wrong — try again"): string {
  if (e instanceof Error && e.message) return e.message;
  if (typeof e === "string" && e) return e;
  return fallback;
}

// ── Session-expiry signal ───────────────────────────────────────────────────
// Code paths outside TanStack Query (raw streaming fetches) report a 401 here;
// AppShell subscribes and sends the user back to the login screen. Queries and
// mutations are covered by the QueryCache/MutationCache handlers in
// lib/queryClient.ts.
type UnauthorizedListener = () => void;
const unauthorizedListeners = new Set<UnauthorizedListener>();

export function onUnauthorized(fn: UnauthorizedListener): () => void {
  unauthorizedListeners.add(fn);
  return () => unauthorizedListeners.delete(fn);
}

export function notifyUnauthorized() {
  for (const fn of unauthorizedListeners) fn();
}

// rawFetchError builds the user-facing Error for a failed streamPost, reporting
// a 401 as session expiry and a role refusal as a permission problem — the same
// treatment request() gives everything else.
async function rawFetchError(res: Response): Promise<Error> {
  if (res.status === 401) notifyUnauthorized();
  let serverDetail: string | undefined;
  try {
    const body = await res.json();
    serverDetail = body.detail ?? body.error;
  } catch {
    /* non-JSON */
  }
  const detail = serverDetail ?? `HTTP ${res.status}`;
  return new APIError(res.status, statusMessage(res.status, detail, serverDetail != null), { detail });
}

interface RequestOptions {
  signal?: AbortSignal;
  emptyAccepted?: boolean;
  // Called with the response headers of a successful request.
  onHeaders?: (headers: Headers) => void;
  // contentType sends a string body as it is, in that type, instead of as JSON.
  contentType?: string;
  // asText returns the response body as text, for a document that is not JSON.
  asText?: boolean;
}

// streamPost POSTs a JSON body and returns the in-flight response body, for
// the SSE endpoints (chat, decision refine): request() awaits a single
// res.json() and cannot hand back a reader. A failed request throws the same
// APIError treatment request() gives.
export async function streamPost(
  path: string,
  body: unknown,
  options?: RequestOptions,
): Promise<ReadableStream<Uint8Array>> {
  const res = await fetch(path, {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal: options?.signal,
  });
  if (!res.ok || !res.body) {
    throw await rawFetchError(res);
  }
  return res.body;
}

async function request<T>(
  method: string,
  path: string,
  body?: unknown,
  options?: RequestOptions,
): Promise<T> {
  const res = await fetch(path, {
    method,
    credentials: "same-origin",
    headers: body ? { "Content-Type": options?.contentType ?? "application/json" } : undefined,
    body: body ? (options?.contentType && typeof body === "string" ? body : JSON.stringify(body)) : undefined,
    signal: options?.signal,
  });
  if (!res.ok) {
    let serverDetail: string | undefined;
    try {
      const doc = await res.json();
      serverDetail = doc?.detail;
    } catch {
      /* non-JSON error body */
    }
    const detail = serverDetail ?? res.statusText;
    throw new APIError(res.status, statusMessage(res.status, detail, serverDetail != null), { detail });
  }
  options?.onHeaders?.(res.headers);
  if (res.status === 204) return undefined as T;
  if (options?.asText) return await res.text() as T;
  try {
    if (res.status === 202 && options?.emptyAccepted) {
      const text = await res.text();
      return text === "" ? undefined as T : JSON.parse(text) as T;
    }
    return await res.json() as T;
  } catch {
    // Server returned a 200 with a non-JSON body (e.g. an HTML error page).
    throw new APIError(500, "Server returned an unexpected response — try again");
  }
}

export const api = {
  get: <T>(path: string, options?: RequestOptions) => request<T>("GET", path, undefined, options),
  post: <T>(path: string, body?: unknown, options?: RequestOptions) => request<T>("POST", path, body, options),
  put: <T>(path: string, body?: unknown, options?: RequestOptions) => request<T>("PUT", path, body, options),
  patch: <T>(path: string, body?: unknown, options?: RequestOptions) => request<T>("PATCH", path, body, options),
  del: <T>(path: string, options?: RequestOptions) => request<T>("DELETE", path, undefined, options),
};

// ── Domain types (generated from openapi/ — do not hand-edit; see api.gen.ts) ──

type Schemas = components["schemas"];

export type User = Schemas["User"];
export type UserList = Schemas["UserList"];
export type Finding = Schemas["Finding"];
export type FindingContext = Schemas["FindingContext"];
export type FindingWhere = Schemas["FindingWhere"];
export type FindingWhereLine = Schemas["FindingWhereLine"];
export type Belief = Schemas["Belief"];
export type FindingPage = Schemas["FindingPage"];
export type FindingSummary = Schemas["FindingSummary"];
export type FindingCluster = Schemas["FindingCluster"];
export type RoutingEnvironment = Schemas["RoutingEnvironment"];
export type EventType = Schemas["EventType"];
export type QueueItem = Schemas["QueueItem"];
export type Queue = Schemas["Queue"];
export type DecisionPage = Schemas["DecisionPage"];
export type DriftAnalysis = Schemas["DriftAnalysis"];
export type DriftAnalysisList = Schemas["DriftAnalysisList"];
export type DriftView = Schemas["DriftView"];
export type DriftEventRecord = Schemas["DriftEvent"];
export type DriftGroup = Schemas["DriftGroup"];
export type DriftViewEvent = Schemas["DriftViewEvent"];
export type DriftFacet = Schemas["DriftFacet"];
export type DriftMute = Schemas["DriftMute"];
export type DriftMuteRequest = Schemas["DriftMuteRequest"];
export type DriftMutePreview = Schemas["DriftMutePreview"];
export type Asset = Schemas["Asset"];
export type AssetPage = Schemas["AssetPage"];
export type AssetRow = Schemas["AssetRow"];
export type AssetFacets = Schemas["AssetFacets"];
export type AssetTagValues = Schemas["AssetTagValues"];
export type AssetSummary = Schemas["AssetSummary"];
// Whether a Kubernetes connector reads inside each managed cluster
// (GET /api/assets/kubernetes-coverage). Uncovered is unknown, never clean.
export type KubernetesCoverage = Schemas["KubernetesCoverage"];
export type KubernetesCoverageRow = Schemas["KubernetesCoverageRow"];
export type AssetFindingCounts = Schemas["AssetFindingCounts"];
// The identity census. Deliberately NOT derivable from AssetSummary.by_type —
// a person is not an asset row, and "workload identity" is not one asset type.
export type IdentityCensus = Schemas["IdentityCensus"];
export type LLMUsageSummary = Schemas["LLMUsageSummary"];
export type BlastRadius = Schemas["BlastRadius"];
export type AssetLocations = Schemas["AssetLocations"];
export type InstalledImage = Schemas["InstalledImage"];
export type PackageFindingsRollup = Schemas["PackageFindingsRollup"];
export type PackageFindingEntry = Schemas["PackageFindingEntry"];
export type Suppression = Schemas["Suppression"];
export type Note = Schemas["Note"];
export type NoteContextRepo = Schemas["NoteContextRepo"];
export type NoteImportResult = Schemas["NoteImportResult"];
export type OwnerSettings = Schemas["OwnerSettings"];
export type OwnerAliasGroup = Schemas["OwnerAliasGroup"];
export type OwnerKeySuggestions = Schemas["OwnerKeySuggestions"];
export type Skill = Schemas["Skill"];
export type SkillDetail = Schemas["SkillDetail"];
export type PreviewSkillResponse = Schemas["PreviewSkillResponse"];
export type InstallSkillResponse = Schemas["InstallSkillResponse"];
export type AgentProposal = Schemas["AgentProposal"];
export type CodeFixLink = Schemas["CodeFixLink"];
export type FindingCodeFix = Schemas["FindingCodeFix"];
export type AgentWorkItem = Schemas["AgentWorkItem"];
export type OAuthConsent = Schemas["OAuthConsent"];
export type OAuthGrant = Schemas["OAuthGrant"];
export type OAuthClient = Schemas["OAuthClient"];
export type OAuthRedirect = Schemas["OAuthRedirect"];
export type OAuthStatus = Schemas["OAuthStatus"];
export type NoteSubjectKind = Schemas["NoteSubjectKind"];
export type NoteRelation = Schemas["NoteRelation"];
export type AddNoteRequest = Schemas["AddNoteRequest"];
export type NoteSuggestion = Schemas["NoteSuggestion"];
export type NoteSuggestions = Schemas["NoteSuggestions"];
export type NoteGaps = Schemas["NoteGaps"];
export type NoteGap = Schemas["NoteGap"];
export type AssetRuntimeEvents = Schemas["AssetRuntimeEvents"];
export type RuntimeEventSummary = Schemas["RuntimeEventSummary"];
export type RuntimeEventExpected = Schemas["RuntimeEventExpected"];
export type RuntimeEventExpectedState = Schemas["RuntimeEventExpectedState"];
export type Connector = Schemas["Connector"];
export type ConnectorType = Schemas["ConnectorType"];
export type AssetDiskScan = Schemas["AssetDiskScan"];
export type ConnectorDiskScan = Schemas["ConnectorDiskScan"];
export type DiskScanMode = Schemas["DiskScanMode"];
export type DeclaredEnvironment = Schemas["DeclaredEnvironment"];
// Organization connectors: discovered members and the connection test.
export type OrgAccount = Schemas["OrgAccount"];
export type OrgAccountListing = Schemas["OrgAccountListing"];
export type OrgTestReport = Schemas["OrgTestReport"];
// The connection test of a kubernetes connector in eks mode.
export type KubernetesTestReport = Schemas["KubernetesTestReport"];
export type Decision = Schemas["Decision"];
// Approve-and-run from the decision panel (/api/decisions/{id}/execution*).
export type DecisionExecutionPlan = Schemas["DecisionExecutionPlan"];
export type DecisionDryRun = Schemas["DecisionDryRun"];
export type DecisionRun = Schemas["DecisionRun"];
export type DecisionRunResult = Schemas["DecisionRunResult"];
export type DecisionAuditRow = Schemas["DecisionAuditRow"];
export type ComplianceCoverage = Schemas["ComplianceCoverage"];
export type ComplianceException = Schemas["ComplianceException"];
export type ComplianceResourcePage = Schemas["ComplianceResourcePage"];
export type ComplianceResourceFinding = Schemas["ComplianceResourceFinding"];
// Requirement-level frameworks (ADR 093): NIST 800-53 plus any loaded from FRAMEWORKS_DIR.
export type ComplianceFrameworkList = Schemas["ComplianceFrameworkList"];
export type ComplianceFramework = Schemas["ComplianceFramework"];
export type ComplianceRequirement = Schemas["ComplianceRequirement"];
export type GraphResult = Schemas["GraphResult"];
// POST /api/graph/cypher's answer: a GraphResult plus the notes it carries.
export type CypherResult = Schemas["CypherResult"];
export type NLResult = Schemas["NLResult"];
export type GraphStatus = Schemas["GraphStatus"];
export type GraphStats = Schemas["GraphStats"];
export type GraphQuerySpec = Schemas["GraphQuerySpec"];
export type GraphNode = Schemas["GraphNode"];
export type GraphEdge = Schemas["GraphEdge"];
// DSPM tile counts come from GET /api/dspm/summary — computed server-side, never
// assembled from Cypher in the browser (see internal/app/explore/dspm.go).
export type DSPMSummary = Schemas["DSPMSummary"];
export type DSPMClassCount = Schemas["DSPMClassCount"];

// Request payloads keep their UI-facing names; the spec calls them *Request.
export type CreateConnectorPayload = Schemas["CreateConnectorRequest"];
export type CreateUserPayload = Schemas["CreateUserRequest"];

export type CostAnomaly = Schemas["CostAnomaly"];
export type CostSnapshot = Schemas["CostSnapshot"];
export interface CostAnomalyPage {
  items: CostAnomaly[];
  collection_known: boolean;
  uncovered_connectors: string[];
}
export type CostSecurityAnomalies = Schemas["CostSecurityAnomalies"];
export type CostSecurityAnomaly = Schemas["CostSecurityAnomaly"];
export type CostAtRiskItem = Schemas["CostAtRiskResource"];
export type CostAtRiskResponse = Schemas["CostAtRisk"];
export type CostStatusResponse = Schemas["CostStatus"];
export type CostSpendSummary = Schemas["CostSpendSummary"];
export type CostOpportunities = Schemas["CostOpportunities"];
export type CostOpportunity = Schemas["CostOpportunity"];

export type ActionMode = Schemas["ActionMode"];
export type RemediationPolicy = Schemas["Policy"];
export type UpdatePolicyPayload = Schemas["UpdatePolicyRequest"];

// APIKey types — mirror internal/app/apikey/handler.go. `scopes` is a single
// access level (read | write | admin are mutually exclusive), not a list.
export interface APIKey {
  id: string;
  name: string;
  prefix: string;
  scopes: string;
  last_used_at: string | null;
  expires_at?: string | null;
  created_at: string;
  // Absent when unlimited (credential limits: MCP only, these tools/skills/accounts).
  allowed_tools?: string[];
  allowed_skills?: string[];
  allowed_accounts?: string[];
}

export interface CreateAPIKeyPayload {
  name: string;
  scopes: string;
  expires_at?: string | null;
  // Omit (or null) to leave that axis unlimited; never send an empty list.
  allowed_tools?: string[] | null;
  allowed_skills?: string[] | null;
  allowed_accounts?: string[] | null;
}

// The create response is the API key fields plus the one-time plaintext `key`
// (handler.go flattens apiKeyResponse and adds `key`).
export interface CreateAPIKeyResponse extends APIKey {
  key: string;
}

// connectorConfigKeys mirrors connector/domain.go:requiredKeys — the per-provider
// config inputs the create form renders. Keep in sync with the backend.
// `kubernetes` needs no config in-cluster;
// in eks mode the form uses kubernetesEKSConfigKeys instead.
export const connectorConfigKeys: Record<ConnectorType, string[]> = {
  aws: ["role_arn", "region"],
  aws_org: ["management_role_arn", "external_id"],
  gcp: ["project_id"],
  gcp_org: ["parent"],
  github: ["app_id", "installation_id", "private_key_pem"],
  kubernetes: [],
  azure: ["subscription_id"],
  azure_tenant: ["tenant_id"],
  oci: ["tenancy_id", "compartment_id", "region", "namespace", "user_id", "fingerprint", "private_key_pem"],
  cloudflare: ["account_id", "api_token"],
  okta: ["domain", "api_token"],
  google_workspace: ["service_account_json", "admin_email"],
  demo: [],
};

// kubernetesEKSConfigKeys and kubernetesEKSOptionalConfigKeys are a kubernetes
// connector's inputs in eks mode (config mode "eks"): an EKS cluster Vulngraph
// reads from outside it, mirroring connector/service_kubernetes.go.
export const kubernetesEKSConfigKeys = ["region", "cluster_name"];
export const kubernetesEKSOptionalConfigKeys = [
  "cluster_arn",
  "role_arn",
  "external_id",
  "endpoint_allow_cidrs",
  "kube_system_uid",
];

// connectorOptionalConfigKeys are config inputs the form offers but does not
// require. webhook_secret opts a GitHub connector into event-driven sync:
// set it here and point a GitHub webhook at /api/webhooks/github/{id}.
// repo_security_settings set to "off" skips the one-request-per-repository
// secret scanning read.
export const connectorOptionalConfigKeys: Partial<Record<ConnectorType, string[]>> = {
  gcp: ["auth_mode", "workload_identity_audience", "service_account_impersonation_url", "impersonate_service_account", "aws_region", "oidc_token_file", "service_account_json", "quota_project", "execute_service_account"],
  gcp_org: ["auth_mode", "workload_identity_audience", "service_account_impersonation_url", "impersonate_service_account", "aws_region", "oidc_token_file", "service_account_json", "quota_project", "execute_service_account", "include_folders", "exclude_folders", "include_projects", "exclude_projects", "exclude_project_patterns"],
  azure: ["auth_mode", "tenant_id", "client_id", "client_secret", "client_certificate_pem", "client_certificate_password", "oidc_token_file", "execute_tenant_id", "execute_client_id", "execute_client_secret", "execute_client_certificate_pem", "execute_client_certificate_password"],
  azure_tenant: ["auth_mode", "management_group_id", "client_id", "client_secret", "client_certificate_pem", "client_certificate_password", "oidc_token_file", "execute_client_id", "execute_client_secret", "execute_client_certificate_pem", "execute_client_certificate_password", "include_subscriptions", "exclude_subscriptions", "include_management_groups", "exclude_management_groups"],
  oci: ["discovery_mode"],
  github: ["webhook_secret", "repo_security_settings"],
  // In-cluster: the inventory prefix and the cluster's kube-system UID.
  kubernetes: ["cluster_name", "kube_system_uid"],
  // excluded_regions: comma-separated region names left out of the collection on
  // purpose; Posture names them as a coverage gap. external_id is the sts:ExternalId
  // the role's trust policy requires (the StackSet roles do); leave it empty for a
  // role without one.
  aws: ["event_queue_name", "excluded_regions", "external_id", "eks_endpoint_allow_cidrs"],
  // hub_auth defaults to Vulngraph's own ambient identity; access_key (with the two
  // key fields) is the fallback. hub_role_arn is the hub role to assume first when
  // it trusts a principal (TrustType=principal), required with access_key.
  // Filters are comma-separated ids.
  aws_org: [
    "member_role_name",
    "region",
    "regions",
    "excluded_regions",
    "include_ous",
    "exclude_ous",
    "include_accounts",
    "exclude_accounts",
    "execute_role_name",
    "hub_auth",
    "hub_role_arn",
    "aws_access_key_id",
    "aws_secret_access_key",
  ],
  // Give zone_id for one zone, or discovery_mode "account" for every zone, never both.
  cloudflare: ["zone_id", "discovery_mode", "include_access_apps", "include_tunnels"],
};
