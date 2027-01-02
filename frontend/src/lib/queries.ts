// TanStack Query hooks + mutations over the typed api client. queryOptions-style
// factories keep keys and fetchers colocated.
import { useCallback, useEffect } from "react";
import { keepPreviousData, queryOptions, useInfiniteQuery, useMutation, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { clearChatStorage } from "./chatStorage";
import { assetViewQuery, type AssetSort, type AssetView } from "./assetListParams";
import {
  api,
  APIError,
  type CostAnomalyPage,
  type CostAtRiskResponse,
  type CostOpportunities,
  type CostSecurityAnomalies,
  type CostSpendSummary,
  type CostStatusResponse,
  type InstallSkillResponse,
  type KubernetesCoverage,
  type OwnerKeySuggestions,
  type OwnerSettings,
  type PreviewSkillResponse,
  type Skill,
  type SkillDetail,
  type APIKey,
  type Asset,
  type Belief,
  type RemediationPolicy,
  type UpdatePolicyPayload,
  type AssetDiskScan,
  type AssetRuntimeEvents,
  type NoteGaps,
  type NoteContextRepo,
  type NoteImportResult,
  type NoteSuggestions,
  type RuntimeEventExpected,
  type AssetPage,
  type AssetRow,
  type AssetFacets,
  type AssetTagValues,
  type AssetSummary,
  type AssetFindingCounts,
  type NLResult,
  type AssetLocations,
  type PackageFindingsRollup,
  type BlastRadius,
  type ComplianceCoverage,
  type ComplianceException,
  type ComplianceResourcePage,
  type ComplianceFramework,
  type ComplianceFrameworkList,
  type Connector,
  type ConnectorDiskScan,
  type DeclaredEnvironment,
  type DiskScanMode,
  type OrgAccountListing,
  type OrgTestReport,
  type KubernetesTestReport,
  type CreateAPIKeyPayload,
  type CreateAPIKeyResponse,
  type CreateConnectorPayload,
  type CreateUserPayload,
  type DecisionPage,
  type DriftAnalysis,
  type FindingCodeFix,
  type DriftAnalysisList,
  type DriftMute,
  type DriftMutePreview,
  type DriftMuteRequest,
  type DriftView,
  type FindingContext,
  type FindingCluster,
  type Queue,
  type FindingPage,
  type FindingSummary,
  type GraphStats,
  type GraphStatus,
  type IdentityCensus,
  type LLMUsageSummary,
  type Note,
  type NoteSubjectKind,
  type AddNoteRequest,
  type AgentProposal,
  type AgentWorkItem,
  type Suppression,
  type User,
  type UserList,
  OAuthClient,
  OAuthConsent,
  OAuthGrant,
  OAuthRedirect,
  OAuthStatus,
} from "./api";
import { graphReadRetry } from "./queryClient";

export const meQuery = queryOptions({
  queryKey: ["me"],
  queryFn: () => api.get<User>("/api/auth/me"),
  retry: false,
  // The session's identity/role doesn't change mid-visit — without a staleTime
  // every route mount refired /api/auth/me (observed: one per navigation).
  staleTime: 5 * 60_000,
});

export function useMe() {
  return useQuery(meQuery);
}

// useIsAdmin reports whether the current session is an admin — the single gate
// the UI uses to show write actions. Reads from the cached `me` query.
export function useIsAdmin() {
  return useMe().data?.role === "admin";
}

export function useAuthProviders() {
  return useQuery({
    queryKey: ["auth-providers"],
    queryFn: () => api.get<Array<{ id: string; name: string; totp_possible?: boolean }>>("/api/auth/providers"),
    retry: false,
    staleTime: Infinity,
  });
}

export function useLogin() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (creds: { email: string; password: string; totp_code?: string }) =>
      api.post<User>("/api/auth/login", creds),
    // A 401 here is "credentials rejected", not session expiry.
    meta: { skipAuthRedirect: true },
    onSuccess: () => {
      // Drop anything cached under the previous session (possibly another
      // user's data) before the shell re-mounts its pages.
      qc.removeQueries({ predicate: (q) => q.queryKey[0] !== "me" && q.queryKey[0] !== "auth-providers" });
      return qc.invalidateQueries({ queryKey: ["me"] });
    },
  });
}

// useSessionExpired is true when the login screen is showing because a
// request came back 401 mid-session (set by lib/queryClient.ts).
export function useSessionExpired() {
  const q = useQuery({ queryKey: ["session-expired"], queryFn: () => false, enabled: false, staleTime: Infinity });
  return q.data === true;
}

export function useLogout() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: () => api.post<void>("/api/auth/logout"),
    // Chat history goes even if the server call fails: the person asked to
    // leave this browser, and the transcript can quote live cloud data.
    onSettled: () => clearChatStorage(),
    onSuccess: () => qc.clear(),
  });
}

// ── Findings ────────────────────────────────────────────────────────────────

export type FindingFilter = {
  source?: string;
  severity?: string;
  resource_id?: string;
  check_id?: string;
  min_score?: number;
  sort?: "score" | "detected";
  safe?: boolean; // only structurally safe-to-fix findings (the Quick wins tab)
  must_fix?: boolean; // only evidence-backed must-fix findings (the Urgent tab)
  must_fix_class?: string; // one urgency class: must_fix, elevated, contained or routine
  owner?: string; // owner team, or "unowned" (server-side; ADR 089)
  environment?: string; // prod | staging | dev | unknown (server-side)
  limit?: number; // page size; the API caps it. Used for cheap probes, not just paging.
  source_groups?: boolean; // each package finding's source_group, to fold binary siblings
  ids?: string[]; // exact finding ids (a hotspot)
  cluster?: string; // a review-queue cluster key, read again on the server
  live_only?: boolean; // one check's live evidence, as a compliance control counts it
} & FindingCheckFilter;

// FindingCheckFilter narrows findings by what their check names; the list and
// the clusters endpoint both apply it on the server, over every open finding.
export interface FindingCheckFilter {
  category?: string; // the server defines each category; the UI sends its name
  provider?: string;
  q?: string; // substring of the latest title, check id or resource id
  checks?: string[]; // exact check ids
}

// MIN_FINDING_SEARCH is the server's minimum findings search length.
export const MIN_FINDING_SEARCH = 2;

function setCheckParams(params: URLSearchParams, f: FindingCheckFilter) {
  if (f.category) params.set("category", f.category);
  if (f.provider) params.set("provider", f.provider);
  // The server refuses a search shorter than MIN_FINDING_SEARCH (it would match
  // nearly every finding), so a one-character box narrows nothing yet.
  const q = f.q?.trim() ?? "";
  if ([...q].length >= MIN_FINDING_SEARCH) params.set("q", q);
  if (f.checks && f.checks.length > 0) params.set("checks", f.checks.join(","));
}

// The global search (Cmd-K) asks for a handful of each kind. Findings need
// MIN_FINDING_SEARCH characters (the server refuses fewer); assets take any.
export const SEARCH_RESULTS = 5;

export function useSearchFindings(q: string) {
  const term = q.trim();
  return useQuery({
    queryKey: ["search", "findings", term],
    queryFn: () =>
      api.get<FindingPage>(`/api/findings?${new URLSearchParams({ q: term, limit: String(SEARCH_RESULTS) })}`),
    enabled: [...term].length >= MIN_FINDING_SEARCH,
    placeholderData: keepPreviousData,
    retry: false,
  });
}

// useSearchAssets searches one kind of asset: cloud resources or code
// (repositories and workflows).
export function useSearchAssets(q: string, kind: "resource" | "code") {
  const term = q.trim();
  return useQuery({
    queryKey: ["search", "assets", kind, term],
    queryFn: () =>
      api.get<AssetPage>(`/api/assets?${new URLSearchParams({ q: term, kind, limit: String(SEARCH_RESULTS) })}`),
    enabled: [...term].length >= MIN_FINDING_SEARCH,
    placeholderData: keepPreviousData,
    retry: false,
  });
}

// useFindings pages through findings with keyset pagination: each page
// carries a next_cursor, fed back as ?cursor= for the following page.
//
// keepPrevious is opt-in, for a list whose filter the reader changes in place
// (the worklist): the previous filter's rows stay up, flagged
// isPlaceholderData, until the new first page lands, and the reader must show
// them as stale. A view of one subject (an asset's findings) never opts in:
// another subject's rows must never stand in for this one's.
export type ListOptions = { keepPrevious?: boolean };

export function useFindings(filter: FindingFilter = {}, { keepPrevious = false }: ListOptions = {}) {
  return useInfiniteQuery({
    queryKey: ["findings", filter],
    initialPageParam: "",
    placeholderData: keepPrevious ? keepPreviousData : undefined,
    retry: false,
    queryFn: ({ pageParam }) => {
      const params = new URLSearchParams();
      if (filter.source) params.set("source", filter.source);
      if (filter.severity) params.set("severity", filter.severity);
      if (filter.resource_id) params.set("resource_id", filter.resource_id);
      if (filter.check_id) params.set("check_id", filter.check_id);
      if (filter.min_score) params.set("min_score", String(filter.min_score));
      if (filter.sort === "detected") params.set("sort", "detected");
      if (filter.safe) params.set("safe", "true");
      if (filter.must_fix) params.set("must_fix", "true");
      if (filter.must_fix_class) params.set("must_fix_class", filter.must_fix_class);
      if (filter.owner) params.set("owner", filter.owner);
      if (filter.environment) params.set("environment", filter.environment);
      if (filter.limit) params.set("limit", String(filter.limit));
      if (filter.source_groups) params.set("source_groups", "true");
      if (filter.ids && filter.ids.length > 0) params.set("ids", filter.ids.join(","));
      if (filter.cluster) params.set("cluster", filter.cluster);
      if (filter.live_only) params.set("live_only", "true");
      setCheckParams(params, filter);
      if (pageParam) params.set("cursor", pageParam);
      const qs = params.toString();
      return api.get<FindingPage>(`/api/findings${qs ? `?${qs}` : ""}`);
    },
    getNextPageParam: (last) => last.next_cursor || undefined,
  });
}

// useFindingClusters fetches findings grouped by check (worst-score first) — the
// triage view that collapses thousands of instances into the few dozen real issues.
// keepPrevious as for useFindings: only the clusters view, whose filters the
// reader changes in place, opts in.
export function useFindingClusters(filter: FindingClusterFilter = {}, { keepPrevious = false }: ListOptions = {}) {
  return useQuery({ ...findingClustersQuery(filter), placeholderData: keepPrevious ? keepPreviousData : undefined });
}

// limit asks for only the worst N clusters (1–500); total_checks still counts
// them all. band keeps only the findings of that score band, on the server, so
// the clusters' instances add up to the summary's by_band count of it.
export type FindingClusterFilter = FindingCheckFilter & { source?: string; band?: "page" | "high" | "pipeline" | "monitor"; limit?: number };
type FindingClusters = { items: FindingCluster[]; total_checks: number; truncated: boolean };

function findingClustersQuery(filter: FindingClusterFilter) {
  return queryOptions({
    queryKey: ["finding-clusters", filter],
    // total_checks/truncated: the server caps items at 500 — the UI must
    // disclose truncation, never present items.length as the population.
    // The filters run on the server first, so the cap applies to the
    // filtered set.
    queryFn: () => {
      const params = new URLSearchParams();
      if (filter.source) params.set("source", filter.source);
      if (filter.band) params.set("band", filter.band);
      setCheckParams(params, filter);
      if (filter.limit) params.set("limit", String(filter.limit));
      const qs = params.toString();
      return api.get<FindingClusters>(`/api/findings/clusters${qs ? `?${qs}` : ""}`);
    },
  });
}

// useFindingSummary fetches aggregate counts (total + by severity/band) over ALL
// current findings — the true totals the overview leads on, not a single page.
export function useFindingSummary() {
  return useQuery({
    queryKey: ["finding-summary"],
    queryFn: () => api.get<FindingSummary>("/api/findings/summary"),
    staleTime: 60_000,
  });
}

// findingQuery is shared by useFinding and the detail route's loader, which
// warms it when a link to the finding is hovered or focused.
export function findingQuery(id: string) {
  return queryOptions({
    queryKey: ["finding", id],
    queryFn: () => api.get<FindingContext>(`/api/findings/${encodeURIComponent(id)}`),
    enabled: !!id,
  });
}

export function useFinding(id: string) {
  return useQuery(findingQuery(id));
}

// A prefetched detail read counts as fresh for this long, so moving the
// pointer back and forth over a list does not repeat it. GET
// /api/findings/{id} runs the finding's blast walk, so it is warmed only for
// a list's first rows (PREVIEW_PREFETCH_ROWS) and for a link that takes
// keyboard focus, never for every link a pointer crosses.
export const DETAIL_PREFETCH_STALE_MS = 60_000;
export const PREVIEW_PREFETCH_ROWS = 10;

export function prefetchFinding(qc: QueryClient, id: string) {
  return qc.prefetchQuery({ ...findingQuery(id), staleTime: DETAIL_PREFETCH_STALE_MS });
}

export function usePrefetchFinding() {
  const qc = useQueryClient();
  return useCallback((id: string) => void prefetchFinding(qc, id), [qc]);
}

// useBelief fetches the belief engine's grounded true-severity belief for a
// finding. Not every finding has one yet (only enriched findings form a
// belief), so a 404 resolves to null rather than surfacing as an error — the panel
// simply renders nothing.
export function useBelief(id: string) {
  return useQuery({
    queryKey: ["belief", id],
    queryFn: async (): Promise<Belief | null> => {
      try {
        return await api.get<Belief>(`/api/beliefs/${encodeURIComponent(id)}`);
      } catch (e) {
        if (e instanceof APIError && e.status === 404) return null;
        throw e;
      }
    },
    enabled: !!id,
    retry: false,
    staleTime: 60 * 1000,
  });
}

export function useSuppressions() {
  return useQuery({ queryKey: ["suppressions"], queryFn: () => api.get<Suppression[]>("/api/suppressions") });
}

// Suppressing/unsuppressing/resolving flips is_suppressed (or removes the
// finding) everywhere it is shown: the lists, the single-finding detail (the
// panel's Suppress/Unsuppress toggle reads it), the totals and the clustered
// view, plus the suppressions list.
function invalidateFindings(qc: ReturnType<typeof useQueryClient>) {
  return Promise.all(
    ["findings", "finding", "finding-summary", "finding-clusters", "suppressions"].map((k) =>
      qc.invalidateQueries({ queryKey: [k] }),
    ),
  );
}

// Every suppression expires: expiresAt (RFC 3339) is required by the API.
export function useSuppressFinding() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, reason, expiresAt }: { id: string; reason: string; expiresAt: string }) =>
      api.post<Suppression>(`/api/findings/${encodeURIComponent(id)}/suppress`, { reason, expires_at: expiresAt }),
    onSuccess: () => invalidateFindings(qc),
  });
}

// Renew a suppression: records the review and moves the expiry. Also
// re-instates an expired one.
export function useReviewSuppression() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, expiresAt }: { id: string; expiresAt: string }) =>
      api.post<Suppression>(`/api/findings/${encodeURIComponent(id)}/suppress/review`, { expires_at: expiresAt }),
    onSuccess: () => invalidateFindings(qc),
  });
}

export function useUnsuppressFinding() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.del<void>(`/api/findings/${encodeURIComponent(id)}/suppress`),
    onSuccess: () => invalidateFindings(qc),
  });
}

// Manual resolve — the human-driven counterpart to sync-time auto-resolve,
// for closing the loop after a "Verify live" check refutes a
// finding the emitting check hasn't re-synced away yet.
export function useResolveFinding() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, reason }: { id: string; reason: string }) =>
      api.post<{ id: string; resolved_at: string }>(`/api/findings/${encodeURIComponent(id)}/resolve`, { reason }),
    onSuccess: () => invalidateFindings(qc),
  });
}

// Bulk suppress/unsuppress — the team-triage path. One call for a whole
// selection instead of N round-trips.
export function useBulkSuppress() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ ids, reason, expiresAt }: { ids: string[]; reason: string; expiresAt: string }) =>
      api.post<{ applied: number }>("/api/suppressions/bulk", { finding_ids: ids, reason, expires_at: expiresAt }),
    onSuccess: () => invalidateFindings(qc),
  });
}

export function useBulkUnsuppress() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (ids: string[]) =>
      api.post<{ applied: number }>("/api/suppressions/bulk-remove", { finding_ids: ids }),
    onSuccess: () => invalidateFindings(qc),
  });
}

// Notes: short expiring context on an asset or a finding. Reads are open to any
// signed-in user; add, confirm and delete are admin-only. Every write refetches
// the subject's list, and the finding detail, which embeds its notes too.
export function useNotes(subjectKind: NoteSubjectKind, subjectId: string) {
  return useQuery({
    queryKey: ["notes", subjectKind, subjectId],
    queryFn: () =>
      api.get<Note[]>(
        `/api/notes?subject_kind=${subjectKind}&subject_id=${encodeURIComponent(subjectId)}`,
      ),
    enabled: !!subjectId,
    staleTime: 60_000,
  });
}

function invalidateNotes(qc: ReturnType<typeof useQueryClient>) {
  return Promise.all(["notes", "finding"].map((k) => qc.invalidateQueries({ queryKey: [k] })));
}

// expiresAt (RFC 3339) is required by the API.
export function useAddNote() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (n: { subjectKind: NoteSubjectKind; subjectId: string; body: string; expiresAt: string }) =>
      api.post<Note>("/api/notes", {
        subject_kind: n.subjectKind,
        subject_id: n.subjectId,
        body: n.body,
        expires_at: n.expiresAt,
      }),
    onSuccess: () => invalidateNotes(qc),
  });
}

export function useConfirmNote() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.post<Note>(`/api/notes/${encodeURIComponent(id)}/confirm`, {}),
    onSuccess: () => invalidateNotes(qc),
  });
}

export function useDeleteNote() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.del<void>(`/api/notes/${encodeURIComponent(id)}`),
    onSuccess: () => invalidateNotes(qc),
  });
}

// Declared knowledge claims are note rows with a relation. GET /api/notes?claims=all
// pages every claim, newest first; the next cursor rides in X-Next-Cursor and is
// absent on the last page. A failed page is an error, never an empty list.
export type ClaimPage = { items: Note[]; next: string | null };

function useClaimPages(subject?: { kind: NoteSubjectKind; id: string }) {
  return useInfiniteQuery({
    queryKey: ["notes", "claims", subject?.kind ?? "", subject?.id ?? ""],
    initialPageParam: "",
    queryFn: async ({ pageParam }): Promise<ClaimPage> => {
      const q = new URLSearchParams({ claims: "all", limit: "100" });
      if (subject) {
        q.set("subject_kind", subject.kind);
        q.set("subject_id", subject.id);
      }
      if (pageParam) q.set("cursor", pageParam);
      let next: string | null = null;
      const items = await api.get<Note[]>(`/api/notes?${q}`, {
        onHeaders: (h) => {
          next = h.get("X-Next-Cursor");
        },
      });
      return { items, next };
    },
    getNextPageParam: (last) => last.next || undefined,
  });
}

export function useClaims() {
  return useClaimPages();
}

export function useAssetClaims(assetId: string) {
  return useClaimPages({ kind: "asset", id: assetId });
}

// Read every page before treating a subject's claim as absent.
export function useSubjectClaims(kind: "asset" | "account", id: string, enabled: boolean) {
  return useQuery({
    queryKey: ["notes", "subject-claims", kind, id],
    enabled: enabled && !!id,
    queryFn: async () => {
      const items: Note[] = [];
      const seen = new Set<string>();
      let cursor = "";
      do {
        const q = new URLSearchParams({ claims: "all", limit: "100", subject_kind: kind, subject_id: id });
        if (cursor) q.set("cursor", cursor);
        let next = "";
        items.push(...await api.get<Note[]>(`/api/notes?${q}`, { onHeaders: (h) => { next = h.get("X-Next-Cursor") ?? ""; } }));
        if (next && seen.has(next)) throw new Error("Repeated claims cursor");
        if (next) seen.add(next);
        cursor = next;
      } while (cursor);
      return items;
    },
  });
}

export function useAddClaim() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (c: AddNoteRequest) => api.post<Note>("/api/notes", c),
    onSuccess: () => invalidateNotes(qc),
  });
}

// Account claims the accounts' own IaC supports. Each page reads a bounded number of
// accounts, so nothing loads until an admin asks; a failed page is an error, and
// unread_accounts names accounts whose evidence could not be read.
export function useClaimSuggestions(enabled: boolean) {
  return useInfiniteQuery({
    queryKey: ["notes", "suggestions"],
    enabled,
    initialPageParam: "",
    queryFn: ({ pageParam }) =>
      api.get<NoteSuggestions>(`/api/notes/suggestions?limit=20${pageParam ? `&cursor=${encodeURIComponent(pageParam)}` : ""}`),
    getNextPageParam: (last) => last.next_cursor || undefined,
  });
}

// Agents' claim proposals for a person to review. An admin session reads them; a
// proposal is accepted by the content_hash the admin reviewed, and never by the
// owner of the credential that proposed it (the server answers 403, shown inline).
// origin "file" lists the leads read from repos' context files, kept apart from the
// agents' and imports' proposals so a repo cannot push those out of the page.
export function useClaimProposals(origin: "agent" | "file" = "agent") {
  return useQuery({
    queryKey: ["notes", "proposals", origin],
    queryFn: () => api.get<Note[]>(`/api/notes?claims=proposed&origin=${origin}`),
  });
}

// The repos whose context file the sync reads, and the ones an admin told it to ignore.
export function useContextRepos() {
  return useQuery({
    queryKey: ["notes", "context-repos"],
    queryFn: () => api.get<NoteContextRepo[]>("/api/notes/context-repos"),
  });
}

export function useSetContextRepo() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (r: NoteContextRepo) => api.put<NoteContextRepo>("/api/notes/context-repos", r),
    onSuccess: () => invalidateNotes(qc),
  });
}

// audience is who the accepted claim is shown to; leave it out to keep the claim's own.
export function useAcceptProposal() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (p: { id: string; contentHash: string; audience?: string[] }) =>
      api.post<Note>(`/api/notes/${encodeURIComponent(p.id)}/confirm`, {
        if_hash: p.contentHash,
        ...(p.audience ? { audience: p.audience } : {}),
      }),
    onSuccess: () => invalidateNotes(qc),
  });
}

// Every declared claim as one YAML document, and a document's claims queued as
// proposals: an import declares nothing, and the person who imports cannot accept
// their own proposals.
export function useExportClaims() {
  return useMutation({ mutationFn: () => api.get<string>("/api/notes/export", { asText: true }) });
}

export function useImportClaims() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (yaml: string) => api.post<NoteImportResult>("/api/notes/import", yaml, { contentType: "application/yaml" }),
    onSuccess: () => invalidateNotes(qc),
  });
}

// Where agents keep asking for an asset's fix location and nothing answers. A
// failed read is an error; suggestions_known false means a gap without a
// suggestion says nothing.
export function useKnowledgeGaps(enabled = true) {
  return useQuery({
    queryKey: ["notes", "gaps"],
    queryFn: () => api.get<NoteGaps>("/api/notes/gaps"),
    enabled,
  });
}

// ── Ownership ───────────────────────────────────────────────────────────────
// Owner tag keys and alias groups. Any signed-in user reads; a save is
// admin-only on a signed-in session. A save renames owners in the owner
// facets and filters, so those are refetched.

export function useOwnerSettings() {
  return useQuery({ queryKey: ["owner-settings"], queryFn: () => api.get<OwnerSettings>("/api/settings/ownership") });
}

export function useOwnerKeySuggestions(enabled = true) {
  return useQuery({
    queryKey: ["owner-settings", "suggestions"],
    queryFn: () => api.get<OwnerKeySuggestions>("/api/settings/ownership/suggestions"),
    enabled,
  });
}

export function useSaveOwnerSettings() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (d: Pick<OwnerSettings, "tag_keys" | "aliases">) =>
      api.put<OwnerSettings>("/api/settings/ownership", { tag_keys: d.tag_keys, aliases: d.aliases }),
    onSuccess: () =>
      Promise.all(
        ["owner-settings", "asset-facets", "finding-summary", "assets", "findings"].map((k) =>
          qc.invalidateQueries({ queryKey: [k] }),
        ),
      ),
  });
}

// ── Agent skills ────────────────────────────────────────────────────────────
// Investigation procedures agents load over MCP. Any signed-in user reads; every
// write is admin-only on a signed-in session. The body is text, never HTML.

export function useSkills() {
  return useQuery({ queryKey: ["skills"], queryFn: () => api.get<Skill[]>("/api/skills") });
}

export function useSkill(name: string, enabled: boolean) {
  return useQuery({
    queryKey: ["skills", name],
    queryFn: () => api.get<SkillDetail>(`/api/skills/${encodeURIComponent(name)}`),
    enabled,
  });
}

export function usePreviewSkill() {
  return useMutation({
    mutationFn: (content: string) => api.post<PreviewSkillResponse>("/api/skills/preview", { content }),
  });
}

function invalidateSkills(qc: ReturnType<typeof useQueryClient>) {
  return qc.invalidateQueries({ queryKey: ["skills"] });
}

// ifDigest is the digest the person confirmed from the preview.
export function useInstallSkill() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (d: { content: string; ifDigest: string; expectedDigest: string; enabled: boolean; required: boolean }) =>
      api.post<InstallSkillResponse>("/api/skills", {
        content: d.content,
        if_digest: d.ifDigest,
        expected_digest: d.expectedDigest,
        enabled: d.enabled,
        required: d.required,
      }),
    onSuccess: () => invalidateSkills(qc),
  });
}

export function useUpdateSkillFlags() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (d: { name: string; ifDigest: string; enabled?: boolean; required?: boolean }) =>
      api.patch<Skill>(`/api/skills/${encodeURIComponent(d.name)}`, { if_digest: d.ifDigest, enabled: d.enabled, required: d.required }),
    onSuccess: () => invalidateSkills(qc),
  });
}

export function useDeleteSkill() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (name: string) => api.del<void>(`/api/skills/${encodeURIComponent(name)}`),
    onSuccess: () => invalidateSkills(qc),
  });
}

// ── Agent work ──────────────────────────────────────────────────────────────
// Fixes agents propose for a person to decide, and the queue of work handed to
// agents. Deciding and cancelling are admin-only on a signed-in session; any
// signed-in user reads; analysts and admins queue work and reviews.

// The pull requests agents opened for a finding, read back by Vulngraph (ADR 107).
export function useFindingCodeFix(findingId: string) {
  return useQuery({
    queryKey: ["finding-code-fix", findingId],
    queryFn: () => api.get<FindingCodeFix>(`/api/findings/${encodeURIComponent(findingId)}/code-fix`),
    enabled: !!findingId,
    staleTime: 60_000,
  });
}

export function useAgentProposals(status: string, cursor = "") {
  return useQuery({
    queryKey: ["agent-proposals", status, cursor],
    queryFn: () => api.get<{ items: AgentProposal[]; truncated: boolean; next_cursor?: string }>(`/api/agent/proposals?status=${encodeURIComponent(status)}&limit=100&cursor=${encodeURIComponent(cursor)}`),
  });
}

export function useAgentWorkItems(status: string, cursor = "") {
  return useQuery({
    queryKey: ["agent-work", status, cursor],
    queryFn: () => api.get<{ items: AgentWorkItem[]; truncated: boolean; next_cursor?: string }>(`/api/agent/work-items?status=${encodeURIComponent(status)}&limit=100&cursor=${encodeURIComponent(cursor)}`),
  });
}

function invalidateAgentWork(qc: ReturnType<typeof useQueryClient>) {
  return Promise.all(["agent-proposals", "agent-work"].map((k) => qc.invalidateQueries({ queryKey: [k] })));
}

export function useDecideAgentProposal() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (d: { id: string; decision: "approved" | "denied" | "changes_requested"; reason: string }) =>
      api.post<AgentProposal>(`/api/agent/proposals/${encodeURIComponent(d.id)}/decision`, {
        decision: d.decision,
        reason: d.reason,
      }),
    onSuccess: () => invalidateAgentWork(qc),
  });
}

export function useRequestAgentReview() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (r: { id: string; question: string; assignee: string }) =>
      api.post<AgentWorkItem>(`/api/agent/proposals/${encodeURIComponent(r.id)}/review-requests`, {
        question: r.question,
        assignee: r.assignee,
      }),
    onSuccess: () => invalidateAgentWork(qc),
  });
}

export function useCreateAgentWork() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (w: { subjectKind: "finding" | "asset"; subjectId: string; title: string; instructions: string; assignee: string }) =>
      api.post<AgentWorkItem>("/api/agent/work-items", {
        subject_kind: w.subjectKind,
        subject_id: w.subjectId,
        title: w.title,
        instructions: w.instructions,
        assignee: w.assignee,
      }),
    onSuccess: () => invalidateAgentWork(qc),
  });
}

export function useCancelAgentWork() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.post<AgentWorkItem>(`/api/agent/work-items/${encodeURIComponent(id)}/cancel`, {}),
    onSuccess: () => invalidateAgentWork(qc),
  });
}

// ── Assets ──────────────────────────────────────────────────────────────────

export interface AssetFilter {
  provider?: string;
  type?: string;
  region?: string;
  q?: string;
  sort?: AssetSort;
  exposed?: boolean;   // only internet-facing assets
  minRisk?: number;    // only assets whose finding risk (max_score, the Risk column) is >= minRisk
}

// isClientError is a 4xx answer: the request itself is wrong, so sending it
// again returns the same refusal.
function isClientError(e: unknown): boolean {
  return e instanceof APIError && e.status >= 400 && e.status < 500;
}

// isFinalClientError is a 4xx that asking again cannot change: not a request
// timeout (408) or a rate limit (429), which pass.
function isFinalClientError(e: unknown): boolean {
  return isClientError(e) && (e as APIError).status !== 408 && (e as APIError).status !== 429;
}

// defaultRetry applies the client's default query retry policy (in the app
// graphAwareRetry) for a hook that only overrides it for some failures.
function defaultRetry(qc: QueryClient, failures: number, e: unknown): boolean {
  const retry = qc.getDefaultOptions().queries?.retry ?? 3;
  if (typeof retry === "function") return retry(failures, e as Error);
  if (typeof retry === "number") return failures < retry;
  return retry;
}

// useAssets pages through the inventory with keyset pagination, filtered by
// provider/type/region/search — so the list is navigable, not a 50k-row dump.
//
// A next page refused with a 4xx means the cursor no longer resumes the list
// (one cut before a server upgrade changed the order is refused with 400), so
// the list restarts from the first page instead of resending it.
export function useAssets(filter: AssetFilter = {}) {
  const qc = useQueryClient();
  const queryKey = ["assets", filter];
  const q = useInfiniteQuery({
    queryKey,
    retry: (count, e) => !isClientError(e) && count < 3,
    initialPageParam: "",
    queryFn: ({ pageParam }) => {
      const params = new URLSearchParams();
      if (filter.provider) params.set("provider", filter.provider);
      if (filter.type) params.set("type", filter.type);
      if (filter.region) params.set("region", filter.region);
      if (filter.q) params.set("q", filter.q);
      if (filter.sort) params.set("sort", filter.sort);
      if (filter.exposed) params.set("exposed", "true");
      if (filter.minRisk) params.set("min_risk", String(filter.minRisk));
      if (pageParam) params.set("cursor", pageParam);
      const qs = params.toString();
      return api.get<AssetPage>(`/api/assets${qs ? `?${qs}` : ""}`);
    },
    getNextPageParam: (last) => last.next_cursor || undefined,
  });
  const staleCursor = q.isFetchNextPageError && isClientError(q.error);
  const keyHash = JSON.stringify(queryKey);
  useEffect(() => {
    if (staleCursor) void qc.resetQueries({ queryKey: JSON.parse(keyHash), exact: true });
  }, [staleCursor, keyHash, qc]);
  return q;
}

// FINDING_COUNT_BATCH is the server's per-request id cap
// (POST /api/assets/finding-counts).
const FINDING_COUNT_BATCH = 1000;

// FindingCountsByID is the open-finding rollup for a set of assets. known is
// false when any batch's rollup could not be read: every count is then
// unmeasured, never 0.
export type FindingCountsByID = { known: boolean; byId: Map<string, AssetFindingCounts["counts"][number]> };

// useAssetFindingCounts reads the open-finding rollup for the assets a graph
// result already holds (its table view). ids are batched to the server's cap.
export function useAssetFindingCounts(ids: string[], enabled = true) {
  const sorted = [...new Set(ids)].sort();
  return useQuery({
    queryKey: ["asset-finding-counts", sorted],
    enabled: enabled && sorted.length > 0,
    staleTime: 60_000,
    queryFn: async (): Promise<FindingCountsByID> => {
      const batches: string[][] = [];
      for (let i = 0; i < sorted.length; i += FINDING_COUNT_BATCH) batches.push(sorted.slice(i, i + FINDING_COUNT_BATCH));
      const pages = await Promise.all(
        batches.map((b) => api.post<AssetFindingCounts>("/api/assets/finding-counts", { ids: b })),
      );
      const byId = new Map<string, AssetFindingCounts["counts"][number]>();
      for (const p of pages) for (const c of p.counts) byId.set(c.id, c);
      return { known: pages.every((p) => p.known), byId };
    },
  });
}

// NL_QUERY_CAPS bound what an Ask AI question may return.
const NL_QUERY_CAPS = { max_nodes: 500, max_edges: 2000 };

// askGraph sends a natural-language question to POST /api/graph/nl, the one
// server-side NL→Cypher path (the server owns the schema prompt), and returns
// the generated Cypher with its executed result. signal lets a person stop it.
export function askGraph(question: string, signal?: AbortSignal): Promise<NLResult> {
  return api.post<NLResult>("/api/graph/nl", { question, ...NL_QUERY_CAPS }, { signal });
}

// useAssetList pages through the Assets page's view (lib/assetListParams):
// every filter, the search and the sort, as the URL holds them. A refused
// cursor restarts the list, as useAssets does.
export function useAssetList(view: AssetView) {
  const qc = useQueryClient();
  const base = assetViewQuery(view).toString();
  const queryKey = ["asset-list", base];
  const q = useInfiniteQuery({
    queryKey,
    retry: (count, e) => !isClientError(e) && count < 3,
    initialPageParam: "",
    queryFn: ({ pageParam }) => {
      const params = new URLSearchParams(base);
      if (pageParam) params.set("cursor", pageParam);
      const qs = params.toString();
      return api.get<AssetPage>(`/api/assets${qs ? `?${qs}` : ""}`);
    },
    getNextPageParam: (last) => last.next_cursor || undefined,
  });
  const staleCursor = q.isFetchNextPageError && isClientError(q.error);
  const keyHash = JSON.stringify(queryKey);
  useEffect(() => {
    if (staleCursor) void qc.resetQueries({ queryKey: JSON.parse(keyHash), exact: true });
  }, [staleCursor, keyHash, qc]);
  return q;
}

// EXPORT_ROW_LIMIT bounds a CSV export: the pages are read one after another
// with the view's filters, and an export that stops here says so.
export const EXPORT_ROW_LIMIT = 5000;
// EXPORT_REQUEST_LIMIT bounds the requests one export sends. A page filtered
// by environment can come back short (the server classifies a bounded batch
// of rows per request), so rows alone do not bound the requests.
export const EXPORT_REQUEST_LIMIT = 100;

export type AssetExport = { rows: AssetRow[]; truncated: boolean; reason?: string; rankTruncated: boolean };

// fetchAssetsForExport reads every page of a view, up to EXPORT_ROW_LIMIT rows
// and EXPORT_REQUEST_LIMIT requests; truncated says which bound stopped it.
export async function fetchAssetsForExport(view: AssetView): Promise<AssetExport> {
  const rows: AssetRow[] = [];
  let cursor = "";
  let rankTruncated = false;
  for (let requests = 1; ; requests++) {
    const params = assetViewQuery(view);
    params.set("limit", "100");
    if (cursor) params.set("cursor", cursor);
    const page = await api.get<AssetPage>(`/api/assets?${params.toString()}`);
    rankTruncated = rankTruncated || !!page.rank_truncated;
    for (const r of page.items) {
      rows.push(r);
      for (const m of r.members ?? []) rows.push(m);
    }
    cursor = page.next_cursor ?? "";
    if (!cursor) return { rows, truncated: false, rankTruncated };
    if (rows.length >= EXPORT_ROW_LIMIT) {
      return { rows: rows.slice(0, EXPORT_ROW_LIMIT), truncated: true, rankTruncated,
        reason: `stopped at ${EXPORT_ROW_LIMIT.toLocaleString()} rows` };
    }
    if (requests >= EXPORT_REQUEST_LIMIT) {
      return { rows, truncated: true, rankTruncated, reason: view.environment
        ? `stopped after ${EXPORT_REQUEST_LIMIT} requests: the environment filter reads rows in batches and more remain unread`
        : `stopped after ${EXPORT_REQUEST_LIMIT} requests` };
    }
  }
}

// useAssetFacets fetches the counts beside the Assets page's filter chips,
// within the kind tab ("" is every kind), so a count is what selecting it
// returns in that tab. Switching tabs keeps the last counts until the new
// ones arrive, rather than dropping the tabs.
export function useAssetFacets(kind: string) {
  return useQuery({
    queryKey: ["asset-facets", kind],
    queryFn: () => api.get<AssetFacets>(kind ? `/api/assets/facets?kind=${encodeURIComponent(kind)}` : "/api/assets/facets"),
    staleTime: 60_000,
    placeholderData: keepPreviousData,
  });
}

// useAssetTagValues fetches one tag key's values for the tag filter, counted
// within the kind tab in view ("" for every kind), as the other filter counts are.
export function useAssetTagValues(key: string, kind = "") {
  return useQuery({
    queryKey: ["asset-tag-values", key, kind],
    queryFn: () => api.get<AssetTagValues>(
      `/api/assets/tag-values?key=${encodeURIComponent(key)}${kind ? `&kind=${encodeURIComponent(kind)}` : ""}`),
    enabled: key !== "",
    staleTime: 60_000,
  });
}

// useAssetSummary fetches inventory counts by provider/type — drives the filters.
// useKubernetesCoverage reads whether a Kubernetes connector reads inside each
// managed cluster. clusterId keeps one cluster (the asset page); uncovered
// keeps the uncovered ones (the Connectors and Posture lists). MCP
// get_asset_context and list_connectors return the same rows.
export function useKubernetesCoverage(opts: { clusterId?: string; uncovered?: boolean; enabled?: boolean } = {}) {
  const params = new URLSearchParams();
  if (opts.clusterId) params.set("cluster_id", opts.clusterId);
  if (opts.uncovered) params.set("uncovered", "true");
  const qs = params.toString();
  return useQuery({
    queryKey: ["kubernetes-coverage", opts.clusterId ?? "", !!opts.uncovered],
    queryFn: () => api.get<KubernetesCoverage>(`/api/assets/kubernetes-coverage${qs ? `?${qs}` : ""}`),
    enabled: opts.enabled ?? true,
  });
}

export function useAssetSummary() {
  return useQuery({
    queryKey: ["asset-summary"],
    queryFn: () => api.get<AssetSummary>("/api/assets/summary"),
  });
}

// useIdentityCensus fetches the backend's identity census: distinct people
// (deduplicated across accounts), workload identities across every cloud, and
// the IAM role split by purpose.
//
// The headlines must not be derived in the browser from
// useAssetSummary().by_type: rows are not people (multiple IAM rows can belong
// to one deduplicated person, and some rows are root principals, not people at
// all) and one provider's service accounts are not every cloud's workload
// identities. Those judgements need principal metadata and the graph's
// executes_as edges, so they live server-side.
export function useIdentityCensus() {
  return useQuery({
    queryKey: ["identity-census"],
    queryFn: () => api.get<IdentityCensus>("/api/identity/summary"),
  });
}

// useLLMUsage fetches this month's LLM spend against the monthly budgets
// (admin-only on the server, so it is only enabled for admins).
export function useLLMUsage(enabled: boolean) {
  return useQuery({
    queryKey: ["llm-usage"],
    queryFn: () => api.get<LLMUsageSummary>("/api/llm/usage"),
    enabled,
  });
}

// assetQuery is shared by useAsset and the detail route's loader (see
// findingQuery).
export function assetQuery(id: string) {
  return queryOptions({
    queryKey: ["asset", id],
    queryFn: () => api.get<Asset>(`/api/assets/${encodeURIComponent(id)}`),
    enabled: !!id,
  });
}

export function useAsset(id: string) {
  return useQuery(assetQuery(id));
}

export function prefetchAsset(qc: QueryClient, id: string) {
  return qc.prefetchQuery({ ...assetQuery(id), staleTime: DETAIL_PREFETCH_STALE_MS });
}

// useBlastRadius fetches the reachability graph for an asset. direction picks
// "attack" (the blast radius: what this asset can reach, walked as every other
// surface walks it — default), "in" (what can reach it), or "both". Count a
// blast radius with the response's reachable, never the asset list's length.
export function useBlastRadius(id: string, direction: "attack" | "in" | "both" | "reached_by" = "attack", enabled = true) {
  const qc = useQueryClient();
  return useQuery({
    queryKey: ["blast-radius", id, direction],
    queryFn: () => api.get<BlastRadius>(`/api/assets/${encodeURIComponent(id)}/blast-radius?direction=${direction}`),
    enabled: !!id && enabled,
    // A 4xx is final: 422 is "this type's reach is not measured", and asking
    // again only holds the notice behind a spinner for the retry backoff.
    // A timeout (408) or rate limit (429) passes, and like any other failure
    // keeps the client's default policy.
    retry: (failures, e) => !isFinalClientError(e) && defaultRetry(qc, failures, e),
  });
}

// useAssetLocations reads where a package or container image is installed
// (GET /api/assets/{id}/locations). A failed read is an error state, never an
// empty list — callers must show it as unknown.
export function useAssetLocations(id: string, enabled = true) {
  return useQuery({
    queryKey: ["asset-locations", id],
    queryFn: () => api.get<AssetLocations>(`/api/assets/${encodeURIComponent(id)}/locations`),
    enabled: !!id && enabled,
  });
}

// useAssetPackageFindings reads the open findings on the packages a container
// image or VM runs (GET /api/assets/{id}/package-findings). A failed read is an
// error state, never a zero count — callers must show it as unknown.
export function useAssetPackageFindings(id: string, enabled = true) {
  return useQuery({
    queryKey: ["asset-package-findings", id],
    queryFn: () => api.get<PackageFindingsRollup>(`/api/assets/${encodeURIComponent(id)}/package-findings`),
    enabled: !!id && enabled,
  });
}

// ── Drift ──────────────────────────────────────────────────────────────────

export interface DriftEvent {
  // Real kinds — internal/app/asset/drift.go:20-23. "field_changed" is never
  // emitted; that member was stray.
  kind: "new_asset" | "new_exposure" | "removed_exposure" | "changed";
  asset_id: string;    // full ARN (AWS) or resource name (GCP) — use as identifier
  asset_name: string;
  asset_type: string;
  provider: string;
  account_id: string;  // AWS account ID or GCP project ID
  region?: string;
  public_ip?: string;
  private_ip?: string;
  domain?: string;     // DNS name if known
  endpoint?: string;   // URL or hostname
  detected_at: string;
  // Enriched fields
  findings_count: number;   // 0 if none (only when findings_known)
  max_score: number;        // 0 if none (only when findings_known)
  findings_known: boolean;  // false: the findings lookup failed — counts are unknown, not zero
  findings_unknown_reason?: string; // why findings_known is false when no lookup failed (a container image)
  why?: string;             // human-readable explanation from backend
  old_value?: string;       // what it was before
  new_value?: string;       // what it is now
  field?: string;           // what field changed
  first_recorded?: boolean; // a name read for the first time (it replaced a placeholder), not a rename
}

// useDriftEvents reads the drift feed; kind narrows the server read, so a
// filtered list is that kind's own newest events, not a slice of a feed the
// other kinds already capped. enabled:false skips the read.
export function useDriftEvents(since = "24h", kind?: DriftEvent["kind"], enabled = true) {
  return useQuery({
    queryKey: ["drift-events", since, kind ?? ""],
    queryFn: () =>
      api.get<{ events: DriftEvent[]; truncated: boolean }>(
        `/api/drift/events?since=${since}${kind ? `&kind=${kind}` : ""}`,
      ),
    staleTime: 2 * 60 * 1000, // 2 min — drift data changes at sync cadence
    enabled,
  });
}

export type { DriftAnalysis, DriftAnalysisList };

// DriftViewParams is one read of the Drift view (GET /api/drift/view). List
// filters match any of their values.
export interface DriftViewParams {
  since: string;
  kind?: string;
  provider?: string[];
  account?: string[];
  region?: string[];
  type?: string[];
  has_findings?: boolean;
  exposed?: boolean;
  q?: string;
  show_hidden?: boolean;
  view?: "grouped" | "flat";
  group?: string;
  offset?: number;
  limit?: number;
}

export function driftViewPath(p: DriftViewParams): string {
  const sp = new URLSearchParams({ since: p.since });
  for (const k of ["provider", "account", "region", "type"] as const) {
    const v = p[k];
    if (v && v.length > 0) sp.set(k, v.join(","));
  }
  for (const k of ["has_findings", "exposed", "show_hidden"] as const) {
    if (p[k]) sp.set(k, "true");
  }
  if (p.kind) sp.set("kind", p.kind);
  if (p.q) sp.set("q", p.q);
  if (p.view === "flat") sp.set("view", "flat");
  if (p.group) sp.set("group", p.group);
  if (p.offset) sp.set("offset", String(p.offset));
  if (p.limit) sp.set("limit", String(p.limit));
  return `/api/drift/view?${sp.toString()}`;
}

// useDriftView reads the grouped/filtered Drift view with its exact counts.
export function useDriftView(p: DriftViewParams, enabled = true) {
  const path = driftViewPath(p);
  return useQuery({
    queryKey: ["drift-view", path],
    queryFn: () => api.get<DriftView>(path),
    staleTime: 60 * 1000,
    placeholderData: keepPreviousData,
    enabled,
  });
}

export function useDriftMutes() {
  return useQuery({
    queryKey: ["drift-mutes"],
    queryFn: () => api.get<{ mutes: DriftMute[] }>("/api/drift/mutes"),
    staleTime: 60 * 1000,
  });
}

function invalidateDriftView(qc: QueryClient) {
  void qc.invalidateQueries({ queryKey: ["drift-view"] });
  void qc.invalidateQueries({ queryKey: ["drift-mutes"] });
}

// useDriftMutePreview counts the window's changes a rule would hide, so the
// Hide dialog says it before the rule is made.
export function useDriftMutePreview(since: string, req: DriftMuteRequest, enabled = true) {
  const sp = new URLSearchParams({ since });
  for (const k of ["asset_type", "kind", "provider", "account_id", "region", "name", "name_mask", "name_glob"] as const) {
    const v = req[k];
    if (v) sp.set(k, v);
  }
  const path = `/api/drift/mutes/preview?${sp.toString()}`;
  return useQuery({
    queryKey: ["drift-mute-preview", path],
    queryFn: () => api.get<DriftMutePreview>(path),
    placeholderData: keepPreviousData,
    enabled,
  });
}

// A mute hides changes from the Drift view only; findings are untouched.
export function useCreateDriftMute() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (req: DriftMuteRequest) => api.post<DriftMute>("/api/drift/mutes", req),
    onSuccess: () => invalidateDriftView(qc),
  });
}

export function useDeleteDriftMute() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.del<void>(`/api/drift/mutes/${encodeURIComponent(id)}`),
    onSuccess: () => invalidateDriftView(qc),
  });
}

// Advisory LLM reading of drift batches. enabled:false means no analysis runs;
// it is not a verdict on any change.
export function useDriftAnalyses(since = "24h") {
  return useQuery({
    queryKey: ["drift-analyses", since],
    queryFn: () => api.get<DriftAnalysisList>(`/api/drift/analyses?since=${since}`),
    staleTime: 2 * 60 * 1000,
  });
}

// ── Domain monitoring (Intel) ───────────────────────────────────────────────

export interface MonitoredDomain {
  id: string;
  domain: string;
  created_at: string;
}

export interface PhishingCandidate {
  id: string;
  domain: string;
  monitored_domain: string;
  source: string;
  similarity_score: number;
  issuer: string;
  not_before: string;
  not_after: string;
  status: "pending" | "dismissed" | "confirmed" | "auto_dismissed";
  ai_confidence: number;
  ai_reasoning: string;
  triage_source: "llm" | "heuristic" | ""; // what produced the ai_* verdict
  cleared_by: "triage" | "rescore" | ""; // why it is auto_dismissed
  detected_at: string;
  confirmed_by?: string;
  confirmed_at?: string;
}

export function useMonitoredDomains() {
  return useQuery({
    queryKey: ["intel-domains"],
    queryFn: () => api.get<{ domains: MonitoredDomain[] }>("/api/intel/domains"),
  });
}

export function useAddMonitoredDomain() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (domain: string) => api.post<MonitoredDomain>("/api/intel/domains", { domain }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["intel-domains"] }),
  });
}

export function useRemoveMonitoredDomain() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (domain: string) => api.del<void>(`/api/intel/domains/${encodeURIComponent(domain)}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["intel-domains"] }),
  });
}

export function usePhishingCandidates(status = "pending") {
  return useQuery({
    queryKey: ["phishing-candidates", status],
    queryFn: () =>
      api.get<{ candidates: PhishingCandidate[]; total: number; monitoring: boolean; monitoring_reason?: string; scan_known: boolean; scan_unknown_reason?: string }>(
        `/api/intel/phishing?status=${encodeURIComponent(status)}`,
      ),
    staleTime: 2 * 60 * 1000,
  });
}

export function useConfirmPhishing() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.post<void>(`/api/intel/phishing/${encodeURIComponent(id)}/confirm`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["phishing-candidates"] }),
  });
}

export function useDismissPhishing() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.post<void>(`/api/intel/phishing/${encodeURIComponent(id)}/dismiss`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["phishing-candidates"] }),
  });
}

// ── Alert channels (Slack) ──────────────────────────────────────────────────

export interface AlertChannel {
  id: string;
  type: string;
  name: string;
  channel: string;
  enabled: boolean;
  event_types: string[];
  severities: string[];
  min_score: number;
  owner_teams: string[]; // empty = no owner scope
  environments: string[]; // empty = no environment scope
  route_unowned: boolean; // default channel for unowned findings
  last_delivered_at?: string;
  last_status?: string;
  last_error?: string;
  has_token: boolean;
  unwired_event_types?: string[]; // routed event types nothing emits yet
}

export interface AlertChannelList {
  channels: AlertChannel[];
  unwired_event_types: string[]; // routable event types nothing emits yet
}

export interface AlertChannelInput {
  type: string;
  name: string;
  channel: string;
  bot_token?: string; // slack; omitted on update = keep existing
  webhook_url?: string; // webhook; omitted on update = keep existing
  enabled: boolean;
  event_types: string[];
  severities: string[];
  min_score: number;
  owner_teams: string[];
  environments: string[];
  route_unowned: boolean;
}

export function useAlertChannels() {
  return useQuery({
    queryKey: ["alert-channels"],
    queryFn: () => api.get<AlertChannelList>("/api/alerts/channels"),
  });
}

export function useCreateAlertChannel() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (input: AlertChannelInput) => api.post<AlertChannel>("/api/alerts/channels", input),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["alert-channels"] }),
  });
}

export function useUpdateAlertChannel() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, input }: { id: string; input: AlertChannelInput }) =>
      api.put<AlertChannel>(`/api/alerts/channels/${encodeURIComponent(id)}`, input),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["alert-channels"] }),
  });
}

export function useDeleteAlertChannel() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.del<void>(`/api/alerts/channels/${encodeURIComponent(id)}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["alert-channels"] }),
  });
}

export function useTestAlertChannel() {
  return useMutation({
    mutationFn: (id: string) => api.post<{ ok: boolean }>(`/api/alerts/channels/${encodeURIComponent(id)}/test`),
  });
}

// ── Saved queries (Cypher detection-as-code) ────────────────────────────────

export interface SavedQuery {
  id: string;
  name: string;
  description: string;
  cypher: string;
  created_by?: string;
  schedule: string; // cron expr; "" = manual
  schedule_error?: string; // set when a stored schedule can never fire
  alert_channel_ids: string[];
  alert_on_change: boolean;
  enabled: boolean;
  // last_run_at / last_result_count are the change-detection baseline: they
  // move only on a good scheduled run, never on a manual or failed one.
  last_run_at?: string;
  last_result_count: number;
  // The newest run of any outcome; absent when the query never ran.
  last_attempt_at?: string;
  last_attempt_status?: "ok" | "truncated" | "failed";
  last_attempt_error?: string;
  last_attempt_trigger?: "manual" | "schedule";
}

export interface SavedQueryInput {
  name: string;
  description: string;
  cypher: string;
  schedule: string;
  alert_channel_ids: string[];
  alert_on_change: boolean;
  enabled: boolean;
}

export function useSavedQueries() {
  return useQuery({
    queryKey: ["saved-queries"],
    queryFn: () => api.get<{ queries: SavedQuery[] }>("/api/saved-queries"),
  });
}

export function useCreateSavedQuery() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (input: SavedQueryInput) => api.post<SavedQuery>("/api/saved-queries", input),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["saved-queries"] }),
  });
}

export function useDeleteSavedQuery() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.del<void>(`/api/saved-queries/${encodeURIComponent(id)}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["saved-queries"] }),
  });
}

export function useRunSavedQuery() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      api.post<{ node_count: number; edge_count: number; error: string }>(
        `/api/saved-queries/${encodeURIComponent(id)}/run`,
      ),
    // A failed run is recorded too, so the list refetches either way.
    onSettled: () => qc.invalidateQueries({ queryKey: ["saved-queries"] }),
  });
}

// ── Asset change history (drift timeline) ───────────────────────────────────

export interface AssetChange {
  field: string;
  old_value: string;
  new_value: string;
  changed_at: string;
  // A tag or metadata key no earlier sync recorded: maybe newly collected,
  // so not a change to the resource.
  first_recorded: boolean;
}

export function useAssetChanges(id: string) {
  return useQuery({
    queryKey: ["asset-changes", id],
    queryFn: () => api.get<{ changes: AssetChange[]; complete: boolean; truncated: boolean }>(`/api/assets/${encodeURIComponent(id)}/changes`),
    enabled: !!id,
  });
}

// ── Scans ─────────────────────────────────────────────────────────────────

// ── Connectors ──────────────────────────────────────────────────────────────

export function useConnectors() {
  return useQuery({ queryKey: ["connectors"], queryFn: () => api.get<Connector[]>("/api/connectors"), staleTime: 60_000 });
}

// ── Cost ─────────────────────────────────────────────────────────────────────
// The Cost page's reads. MCP get_cost_summary returns the same four bodies,
// with the savings items paged apart.

/** Billed AWS spend (actual, Cost Explorer) over the last 30 stored days. */
export function useCostSummary() {
  return useQuery({
    queryKey: ["cost-summary"],
    queryFn: () => api.get<CostSpendSummary>("/api/cost/summary"),
    staleTime: 5 * 60 * 1000,
    retry: false,
  });
}

/** The headline shares the explorer's default first page. */
export function useCostOpportunities() {
  const query = useCostSavingsPages(DEFAULT_SAVINGS_FILTER);
  return { ...query, data: query.data?.pages[0] };
}

/** The savings list's filters, sort and grouping, as GET /api/cost/opportunities and MCP get_cost_summary take them. */
export interface SavingsFilter {
  category?: string;
  reason?: string;
  account_id?: string;
  region?: string;
  type?: string;
  /** "true": items DNS still points at; "false": items no record in the collected DNS zones points at. */
  dns_dangling?: "true" | "false";
  sort?: "saving_desc" | "saving_asc";
  group_by?: "category" | "account" | "region" | "type" | "reason";
}

export const DEFAULT_SAVINGS_FILTER: SavingsFilter = { group_by: "category", sort: "saving_desc" };
export const SAVINGS_PAGE_SIZE = 50;

/** The most idle resources one read returns; an export asks for all of them in one page. */
export const SAVINGS_READ_LIMIT = 500;

export function savingsPath(filter: SavingsFilter, limit: number, cursor?: string): string {
  const params = new URLSearchParams();
  for (const k of ["category", "reason", "account_id", "region", "type", "dns_dangling", "sort", "group_by"] as const) {
    const v = filter[k];
    if (v) params.set(k, v);
  }
  params.set("limit", String(limit));
  if (cursor) params.set("cursor", cursor);
  return `/api/cost/opportunities?${params.toString()}`;
}

/**
 * Pages through the idle resources matching filter, in its sort order. Every
 * page carries the filtered totals and groups, so the first page alone draws
 * the group table.
 */
export function useCostSavingsPages(filter: SavingsFilter) {
  return useInfiniteQuery({
    queryKey: ["cost-opportunities", "pages", filter],
    initialPageParam: "",
    placeholderData: keepPreviousData,
    staleTime: 5 * 60 * 1000,
    retry: false,
    queryFn: ({ pageParam }) => api.get<CostOpportunities>(savingsPath(filter, SAVINGS_PAGE_SIZE, pageParam)),
    getNextPageParam: (last) => last.next_cursor || undefined,
  });
}

/** Every idle resource matching filter, in one read, for an export. */
export function fetchAllSavings(filter: SavingsFilter): Promise<CostOpportunities> {
  return api.get<CostOpportunities>(savingsPath(filter, SAVINGS_READ_LIMIT));
}

/** Why the billing panels are (or are not) empty. */
export function useCostStatus() {
  return useQuery({
    queryKey: ["cost-status"],
    queryFn: () => api.get<CostStatusResponse>("/api/cost/status"),
    staleTime: 60 * 1000,
    retry: false,
  });
}

/** Billed resource types carrying serious findings, at the server's default floor (the high band). */
export function useCostAtRisk() {
  return useQuery({
    queryKey: ["cost-at-risk"],
    queryFn: () => api.get<CostAtRiskResponse>("/api/findings/cost-at-risk"),
    staleTime: 5 * 60 * 1000,
  });
}

/** Spend that suggests compromise, and whether the rules could judge each connector. */
export function useCostSecurityAnomalies() {
  return useQuery({
    queryKey: ["cost-security-anomalies"],
    queryFn: () => api.get<CostSecurityAnomalies>("/api/cost/security-anomalies"),
    staleTime: 5 * 60 * 1000,
    retry: false,
  });
}

/** One collected connector's spend anomalies. */
export function costAnomaliesQuery(connectorID: string) {
  return queryOptions({
    queryKey: ["cost-anomalies", connectorID],
    queryFn: () => api.get<CostAnomalyPage>(`/api/cost/anomalies?connector_id=${encodeURIComponent(connectorID)}`),
    staleTime: 5 * 60 * 1000,
  });
}

export function useCreateConnector() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: CreateConnectorPayload) => api.post<Connector>("/api/connectors", payload),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["connectors"] }),
  });
}

export function useDeleteConnector() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.del<void>(`/api/connectors/${encodeURIComponent(id)}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["connectors"] }),
  });
}

export function useSyncConnector() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) =>
      api.post<void>(`/api/connectors/${encodeURIComponent(id)}/sync`, undefined, { emptyAccepted: true }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["connectors"] }),
  });
}

export function useSetConnectorMode() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, mode }: { id: string; mode: "read_only" | "read_write" }) =>
      api.put<void>(`/api/connectors/${encodeURIComponent(id)}/mode`, { mode }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["connectors"] }),
  });
}

// useSetConnectorEnvironment replaces a connector's environment declaration:
// the whole-connector value and the per-account entries ("" and {} clear).
export function useSetConnectorEnvironment() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, environment, account_environments }: { id: string; environment: DeclaredEnvironment; account_environments: Record<string, Exclude<DeclaredEnvironment, "">> }) =>
      api.put<void>(`/api/connectors/${encodeURIComponent(id)}/environment`, { environment, account_environments }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["connectors"] }),
  });
}

// useSetConnectorEKSDiscovery toggles automatic EKS discovery (and its private
// endpoint CIDR allowlist) on an existing AWS connector.
export function useSetConnectorEKSDiscovery() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, enabled, eks_endpoint_allow_cidrs }: { id: string; enabled: boolean; eks_endpoint_allow_cidrs?: string }) =>
      api.put<void>(`/api/connectors/${encodeURIComponent(id)}/eks-discovery`, { enabled, eks_endpoint_allow_cidrs }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["connectors"] }),
  });
}

// useConnectorDiskScan reads one connector's disk scan opt-in and status (admin).
export function useConnectorDiskScan(id: string, enabled: boolean) {
  return useQuery({
    queryKey: ["connectors", id, "disk-scan"],
    queryFn: () => api.get<ConnectorDiskScan>(`/api/connectors/${encodeURIComponent(id)}/disk-scan`),
    enabled,
  });
}

// useSetConnectorDiskScan is the admin's standing approval for disk scanning.
// The server refuses anything but a signed-in admin and checks the typed
// confirmation sentence itself.
export function useSetConnectorDiskScan() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ id, mode, confirmation }: { id: string; mode: DiskScanMode; confirmation?: string }) =>
      api.put<void>(`/api/connectors/${encodeURIComponent(id)}/disk-scan`, { mode, confirmation }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["connectors"] }),
  });
}

// useAssetDiskScan reads what disk scanning knows about one VM. not_enabled and
// none mean the disk was not read: unknown, never clean.
export function useAssetDiskScan(id: string, enabled: boolean) {
  return useQuery({
    queryKey: ["asset", id, "disk-scan"],
    queryFn: () => api.get<AssetDiskScan>(`/api/assets/${encodeURIComponent(id)}/disk-scan`),
    enabled: enabled && !!id,
  });
}

// useAssetRuntimeEvents reads what a runtime sensor reported for an asset over
// the last 7 days. The rows are samples, not counts, and never change a score.
export function useAssetRuntimeEvents(id: string) {
  return useQuery({
    queryKey: ["asset", id, "runtime-events"],
    queryFn: () => api.get<AssetRuntimeEvents>(`/api/assets/${encodeURIComponent(id)}/runtime-events`),
    enabled: !!id,
  });
}

// Marks are stored on a workload and shown on its pods' pages too, so a write
// refreshes every cached runtime events read, not only the page being viewed.
function invalidateRuntimeEvents(qc: ReturnType<typeof useQueryClient>) {
  return qc.invalidateQueries({ predicate: (q) => q.queryKey[0] === "asset" && q.queryKey[2] === "runtime-events" });
}

const expectedPath = (assetId: string) => `/api/assets/${encodeURIComponent(assetId)}/runtime-events/expected`;

// useSetRuntimeExpected marks one runtime rule on a workload expected. assetId
// is the asset the mark is stored on (the page's mark_asset_id for a new mark,
// the mark's own asset_id when editing one); expiresAt (RFC 3339) is required
// by the API.
export function useSetRuntimeExpected() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (m: { assetId: string; source: string; rule: string; reason: string; expiresAt: string }) =>
      api.put<RuntimeEventExpected>(expectedPath(m.assetId), {
        source: m.source,
        rule: m.rule,
        reason: m.reason,
        expires_at: m.expiresAt,
      }),
    onSuccess: () => invalidateRuntimeEvents(qc),
  });
}

// A mark's identity as the person read it: the asset it is stored on and its
// revision. The server refuses (409) a mark that changed since.
export type RuntimeExpectedTarget = { assetId: string; source: string; rule: string; revision: string };

// useConfirmRuntimeExpected confirms the agent's proposal the person read. A
// 409 means it changed: the reads refresh so the new proposal shows.
export function useConfirmRuntimeExpected() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (m: RuntimeExpectedTarget) =>
      api.post<RuntimeEventExpected>(`${expectedPath(m.assetId)}/confirm`, {
        source: m.source,
        rule: m.rule,
        revision: m.revision,
      }),
    onSettled: () => invalidateRuntimeEvents(qc),
  });
}

// useClearRuntimeExpected removes the mark the person read, whether confirmed,
// proposed or lapsed. A 409 means it changed since.
export function useClearRuntimeExpected() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (m: RuntimeExpectedTarget) =>
      api.del<void>(
        `${expectedPath(m.assetId)}?source=${encodeURIComponent(m.source)}&rule=${encodeURIComponent(m.rule)}&revision=${encodeURIComponent(m.revision)}`,
      ),
    onSettled: () => invalidateRuntimeEvents(qc),
  });
}

// useOrgAccounts lists an aws_org connector's discovered accounts and the
// health of each account's child connector.
export function useOrgAccounts(id: string, enabled: boolean) {
  return useQuery({
    queryKey: ["connectors", id, "org-accounts"],
    queryFn: () => api.get<OrgAccountListing>(`/api/connectors/${encodeURIComponent(id)}/org-accounts`),
    enabled,
  });
}

// useTestConnector runs the aws_org connection test (live AWS calls).
export function useTestConnector() {
  return useMutation({
    mutationFn: (id: string) => api.post<OrgTestReport>(`/api/connectors/${encodeURIComponent(id)}/test`),
  });
}

// useTestKubernetesConnector runs an eks-mode kubernetes connector's
// connection test (live AWS and API server calls); an in-cluster connector is
// refused with 400.
export function useTestKubernetesConnector() {
  return useMutation({
    mutationFn: (id: string) => api.post<KubernetesTestReport>(`/api/connectors/${encodeURIComponent(id)}/test`),
  });
}

// ── Governor queue / decisions / compliance ──────────────────────────────────

// useQueue fetches the decisions awaiting a human governor (parked/escalated),
// clustered worst-first — the "Your Queue" surface. Every cluster comes back
// (no limit); truncated says the backend's pending scan read fewer decisions
// than exist. actionClass filters server-side, ahead of that cap — mirrors
// useDecisionsInfinite's filter: it is part of queryKey, so switching it
// mounts a fresh query instead of re-filtering whatever page happened to
// already be loaded under the old key.
// The key is the request: no class and an empty class share a cache entry;
// each scan cursor has its own response.
export function useQueue(actionClass?: string, scanCursor = "") {
  const cls = actionClass ?? "";
  return useQuery({
    queryKey: ["queue", "list", cls, scanCursor],
    queryFn: () => {
      const params = new URLSearchParams();
      if (cls) params.set("action_class", cls);
      if (scanCursor) params.set("scan_cursor", scanCursor);
      const qs = params.toString();
      return api.get<Queue>(`/api/queue${qs ? `?${qs}` : ""}`);
    },
  });
}

// QueueSummary mirrors GET /api/queue/summary: the open queue counted the way
// queueVerdicts counts it, without sending the queue, and whether the queue's
// capped scan read every pending decision. When it did not, both counts are
// floors (the *_lower_bound flags).
export type QueueSummary = {
  proposals: number;
  proposals_lower_bound: boolean;
  verdicts: number;
  verdicts_lower_bound: boolean;
  truncated: boolean;
  decisions_total: number;
  decisions_read: number;
};

export function useQueueSummary() {
  return useQuery({
    queryKey: ["queue", "summary"],
    queryFn: () => api.get<QueueSummary>("/api/queue/summary"),
  });
}

export interface ResolveInput {
  finding_ids: string[];
  cluster_key?: string;
  action_class?: string;
  verdict: "approved" | "risk_accepted" | "denied";
  note?: string;
  // The digest of the plan the governor read (the card's or the decision
  // row's plan_digest): an approval of any other plan is refused.
  plan_digest?: string;
}

// useResolveDecision records the governor's verdict on a queued cluster, then
// refreshes the queue + decision history.
export function useResolveDecision() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: resolveDecision,
    onSuccess: () => invalidateQueue(qc),
  });
}

export function resolveDecision(input: ResolveInput) {
  return api.post<void>("/api/queue/resolve", input);
}

export function invalidateQueue(qc: ReturnType<typeof useQueryClient>) {
  return Promise.all([
    qc.invalidateQueries({ queryKey: ["queue"] }),
    qc.invalidateQueries({ queryKey: ["decisions"] }),
  ]);
}

// useDecisions fetches the first page of the decision trail — for the Home peek
// (count + latest). The Decisions route uses useDecisionsInfinite for paging.
export function useDecisions() {
  return useQuery({ queryKey: ["decisions"], queryFn: () => api.get<DecisionPage>("/api/decisions") });
}

// useRecentDecisions reads only the newest `limit` decisions, for a reader that
// shows a few rows rather than the trail.
export function useRecentDecisions(limit: number) {
  return useQuery({
    queryKey: ["decisions", "recent", limit],
    queryFn: () => api.get<DecisionPage>(`/api/decisions?limit=${limit}`),
  });
}

// DecisionsSummary mirrors GET /api/decisions/summary — whole-trail aggregates
// computed server-side. The Decisions banner and Home footer must use this,
// never a fold over loaded pages of the paginated list.
export type DecisionsSummary = {
  total: number;
  // Read-only observe decisions: nothing to approve, nothing executed.
  observed: number;
  escalated: number;
  parked_for_approval: number;
  quick_wins: number;
  unique_resources: number;
  action_classes: Record<string, number>;
  confidence_bands: Record<string, number>;
  // Decisions the agent stopped re-asking because a human already ruled on the
  // pattern. NOT escalations — the opposite.
  suppressed_by_verdict: number;
  // Tally of Decision.EscalationReason over the trail. Keys observed today:
  // policy_blocked (the gate escalated a destroy/isolate action regardless of
  // confidence), verification_concern (CoVe forced it), insufficient_confidence,
  // and pattern_denied (which rides on suppressed_by_verdict decisions, not
  // escalations — the UI must not fold it in with the others).
  // Treat as an open set — an unrecognized key must still render, never be
  // silently dropped.
  escalation_reasons: Record<string, number>;
  // Decisions by what their band rested on (cold_start, thin_history,
  // measured, unknown), and the insufficient_confidence escalations made in
  // cold start: no outcome history yet for their key.
  confidence_reasons: Record<string, number>;
  cold_start_escalations: number;
  hotspots: {
    target_id: string;
    target_title?: string;
    target_resource?: string;
    count: number;
    latest: string;
  }[];
};

export function useDecisionsSummary() {
  return useQuery({
    queryKey: ["decisions", "summary"],
    queryFn: () => api.get<DecisionsSummary>("/api/decisions/summary"),
  });
}

// DecisionFilter narrows GET /api/decisions server-side. outcome accepts the
// raw outcome values plus the two UI-derived groupings the backend also
// understands: needs_action (escalated OR parked_for_approval) and
// safe_to_fix (DecisionsSummary's quick_wins predicate). actionClass ANDs
// with outcome.
export interface DecisionFilter {
  outcome?: string;
  actionClass?: string;
}

// useDecisionsInfinite keyset-pages the full (uncapped) decision trail,
// filtered server-side. The filter is part of queryKey, so switching it mounts
// a fresh paginated query (React Query's normal behavior) instead of
// re-filtering whatever pages happened to already be loaded under the old key:
// a page loaded under one filter (or none) must never be presented as if it
// were a complete answer to a different one.
export function useDecisionsInfinite(filter: DecisionFilter = {}) {
  return useInfiniteQuery({
    queryKey: ["decisions", "infinite", filter],
    initialPageParam: "",
    queryFn: ({ pageParam }) => {
      const params = new URLSearchParams();
      if (filter.outcome) params.set("outcome", filter.outcome);
      if (filter.actionClass) params.set("action_class", filter.actionClass);
      if (pageParam) params.set("cursor", pageParam);
      const qs = params.toString();
      return api.get<DecisionPage>(`/api/decisions${qs ? `?${qs}` : ""}`);
    },
    getNextPageParam: (last) => last.next_cursor || undefined,
    staleTime: 0,          // always re-fetch on mount — decisions change in real time
    refetchOnMount: true,
  });
}

export function useCompliance() {
  // Controls are evaluated per correlate sweep, so a two-minute-old read is
  // as current as a new one most of the time.
  return useQuery({ queryKey: ["compliance"], queryFn: () => api.get<ComplianceCoverage>("/api/compliance"), staleTime: 2 * 60_000 });
}

// Mark a failing resource intentionally out of one control's requirement
// (admin, signed-in session only). reason and expiresAt (RFC 3339) are required.
export function useMarkIntended() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (p: { controlId: string; checkId: string; resourceId: string; reason: string; expiresAt: string }) =>
      api.post<ComplianceException>("/api/compliance/exceptions", {
        control_id: p.controlId, check_id: p.checkId, resource_id: p.resourceId, reason: p.reason, expires_at: p.expiresAt,
      }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["compliance"] }),
  });
}

// useControlResources reads a failing check's resources, most urgent first,
// a page at a time.
export function useControlResources(controlId: string, checkId: string) {
  return useInfiniteQuery({
    queryKey: ["compliance", "control-resources", controlId, checkId],
    initialPageParam: "",
    queryFn: ({ pageParam }) => {
      const params = new URLSearchParams({ check_id: checkId, limit: "25" });
      if (pageParam) params.set("cursor", pageParam);
      return api.get<ComplianceResourcePage>(`/api/compliance/controls/${encodeURIComponent(controlId)}/resources?${params}`);
    },
    getNextPageParam: (last) => last.next_cursor || undefined,
  });
}

// Revoke an intended exception: the control fails on the resource again.
export function useRevokeIntended() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (p: { controlId: string; checkId: string; resourceId: string }) =>
      api.del<void>(`/api/compliance/exceptions?${new URLSearchParams({ control_id: p.controlId, check_id: p.checkId, resource_id: p.resourceId })}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["compliance"] }),
  });
}

// Requirement-level compliance frameworks (ADR 093).
export function useComplianceFrameworks() {
  return useQuery({
    queryKey: ["compliance", "frameworks"],
    queryFn: () => api.get<ComplianceFrameworkList>("/api/compliance/frameworks"),
  });
}

// REQUIREMENTS_PAGE is how many requirements one page of a framework holds.
export const REQUIREMENTS_PAGE = 50;

// useComplianceFrameworkPages reads one framework's requirements a page at a
// time, failing first, only once enabled (the section is expanded): the
// Posture page loads without it.
export function useComplianceFrameworkPages(id: string | undefined, enabled: boolean) {
  return useInfiniteQuery({
    queryKey: ["compliance", "frameworks", id, "failing_first"],
    initialPageParam: "",
    queryFn: ({ pageParam }) => {
      const params = new URLSearchParams({ limit: String(REQUIREMENTS_PAGE), order: "failing_first" });
      if (pageParam) params.set("cursor", pageParam);
      return api.get<ComplianceFramework>(`/api/compliance/frameworks/${encodeURIComponent(id ?? "")}?${params}`);
    },
    getNextPageParam: (last) => last.next_cursor || undefined,
    enabled: enabled && !!id,
  });
}

// complianceExportURL is the auditor CSV download. A plain link carries the
// session cookie, so the browser saves the attachment itself.
export function complianceExportURL(id: string): string {
  return `/api/compliance/frameworks/${encodeURIComponent(id)}/export`;
}

export function useUsers() {
  return useQuery({ queryKey: ["users"], queryFn: () => api.get<UserList>("/api/users") });
}

export function useCreateUser() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: CreateUserPayload) => api.post<User>("/api/users", payload),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["users"] }),
  });
}

// ── API Keys ─────────────────────────────────────────────────────────────────

export function useAPIKeys() {
  return useQuery({ queryKey: ["api-keys"], queryFn: () => api.get<APIKey[]>("/api/keys") });
}

export function useCreateAPIKey() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: CreateAPIKeyPayload) => api.post<CreateAPIKeyResponse>("/api/keys", payload),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["api-keys"] }),
  });
}

export function useDeleteAPIKey() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.del<void>(`/api/keys/${encodeURIComponent(id)}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["api-keys"] }),
  });
}

// ── MCP OAuth (ADR 106) ───────────────────────────────────────────────────────

export function useOAuthRequest(id: string) {
  return useQuery({
    queryKey: ["oauth-request", id],
    queryFn: () => api.get<OAuthConsent>(`/api/oauth/requests/${encodeURIComponent(id)}`),
    enabled: id !== "",
    retry: false,
  });
}

export function useDecideOAuthRequest() {
  return useMutation({
    mutationFn: (d: { id: string; approve: boolean; role?: string; allowed_tools?: string[] | null; allowed_accounts?: string[] | null }) =>
      d.approve
        ? api.post<OAuthRedirect>(`/api/oauth/requests/${encodeURIComponent(d.id)}/approve`, {
            role: d.role,
            allowed_tools: d.allowed_tools ?? null,
            allowed_accounts: d.allowed_accounts ?? null,
          })
        : api.post<OAuthRedirect>(`/api/oauth/requests/${encodeURIComponent(d.id)}/deny`),
  });
}

// Whether the MCP OAuth authorization server is mounted; the other OAuth
// routes answer 404 when it is not.
export function useOAuthStatus() {
  return useQuery({
    queryKey: ["oauth-status"],
    queryFn: () => api.get<OAuthStatus>("/api/oauth/status"),
    staleTime: Infinity,
  });
}

export function useOAuthGrants(all: boolean, enabled = true) {
  return useQuery({
    queryKey: ["oauth-grants", all],
    queryFn: () => api.get<{ items: OAuthGrant[] }>(`/api/oauth/grants${all ? "?all=true" : ""}`),
    enabled,
    retry: false,
  });
}

export function useRevokeOAuthGrant() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.del<void>(`/api/oauth/grants/${encodeURIComponent(id)}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["oauth-grants"] }),
  });
}

// The client registry, for an admin.
export function useOAuthClients(enabled: boolean) {
  return useQuery({
    queryKey: ["oauth-clients"],
    queryFn: () => api.get<{ items: OAuthClient[] }>("/api/oauth/clients"),
    enabled,
    retry: false,
  });
}

export function useDeleteOAuthClient() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => api.del<void>(`/api/oauth/clients/${encodeURIComponent(id)}`),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["oauth-clients"] });
      qc.invalidateQueries({ queryKey: ["oauth-grants"] });
    },
  });
}

// ── Remediation policy ────────────────────────────────────────────────────────

export function useRemediationPolicy() {
  return useQuery({
    queryKey: ["remediation-policy"],
    queryFn: () => api.get<RemediationPolicy>("/api/policy"),
  });
}

export function useUpdatePolicy() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (payload: UpdatePolicyPayload) => api.put<void>("/api/policy", payload),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["remediation-policy"] }),
  });
}

// ── Graph ──────────────────────────────────────────────────────────────────────

// useEscalationPaths counts the high-risk roles (risk score >= 70) a resource's
// role can assume. Risk score ranks findings and reachability, not the
// permissions a role holds. Uses RETURN target (not count()) so the graph engine
// Cypher engine returns typed nodes that execCypher can process; the chain
// count is the number of distinct target nodes returned.
export function useEscalationPaths(resourceId: string | undefined) {
  return useQuery({
    queryKey: ["escalation-paths", resourceId ?? ""],
    enabled: !!resourceId,
    queryFn: async () => {
      // Escape the resource_id for safe inline substitution. resource_id values
      // are internal asset IDs (ARNs, URIs) — they may contain colons and slashes
      // but never double-quotes; replace any stray double-quote to be safe.
      const safeId = (resourceId ?? "").replace(/"/g, "");
      const cypher =
        `MATCH (n:Asset {id: "${safeId}"})-[:ExecutesAs|HasRole]->(r:IamRole)-[:CanAssume]->(target:IamRole) WHERE target.score >= 70 RETURN DISTINCT target LIMIT 100`;
      const res = await api.post<{ nodes: unknown[]; edges: unknown[]; truncated: boolean }>(
        "/api/graph/cypher",
        { query: cypher, max_nodes: 100, max_edges: 0 },
      );
      return { chains: res.nodes.length, truncated: res.truncated };
    },
    staleTime: 5 * 60 * 1000,
    ...graphReadRetry,
  });
}

export function useGraphStatus() {
  return useQuery({
    queryKey: ["graph-status"],
    queryFn: () => api.get<GraphStatus>("/api/graph/status"),
    staleTime: 60_000,
    retry: false,
  });
}

export function useGraphStats() {
  return useQuery({
    queryKey: ["graph-stats"],
    queryFn: () => api.get<GraphStats>("/api/graph/stats"),
    staleTime: 60 * 1000,
    retry: false,
  });
}
