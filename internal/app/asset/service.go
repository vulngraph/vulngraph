package asset

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Repo is the asset/edge storage the service needs. CHRepo implements it.
type Repo interface {
	LineageSources(context.Context, []string, string, int) ([]Edge, bool, error)
	LineageTargets(context.Context, []string, string, int) ([]Edge, bool, error)
	RepoSBOMCoverage(context.Context) (RepoSBOMCoverage, error)
	RepoImageCoverage(context.Context) (map[string]RepoImageCoverage, error)
	ImageTagCandidates(ctx context.Context, connectorID string, limit int) ([]ImageTagCandidate, error)
	ImageCommitChecks(ctx context.Context, imageIDs []string) ([]Asset, error)
	ImageSourceReads(ctx context.Context, imageIDs []string) (sources map[string]Asset, scanned map[string]bool, err error)
	ImagesOfPackage(ctx context.Context, packageID string, limit int) ([]string, bool, error)
	OtherRunnersOfPackage(ctx context.Context, packageID string, limit int) (int, bool, error)
	RunnersOfImages(ctx context.Context, imageIDs []string, limit int) ([]Edge, bool, error)
	PackagesOfRunner(ctx context.Context, runnerID string, limit int) ([]string, bool, error)
	AnyConfirmedExposure(context.Context, []string) (bool, error)
	ConfirmedExposureIDs(context.Context, []string) ([]string, error)
	UpsertAssets(ctx context.Context, assets []Asset) error
	CarriedFacts(ctx context.Context, ids []string) (map[string]CarriedFacts, error)
	UpsertEdges(ctx context.Context, edges []Edge) error
	GetAsset(ctx context.Context, id string) (Asset, error)
	FindByExactName(ctx context.Context, name string, limit int) ([]Asset, error)
	FindPackageVersions(ctx context.Context, name string, limit int) ([]Asset, error)
	EdgesFrom(ctx context.Context, srcIDs []string) ([]Edge, error)
	EdgesTo(ctx context.Context, dstIDs []string) ([]Edge, error)
	EdgesForAttack(ctx context.Context, ids []string) ([]Edge, error)
	EdgesForReachedBy(ctx context.Context, ids []string) ([]Edge, error)
	EdgesInto(ctx context.Context, dstID, edgeType string) ([]Edge, error)
	EdgesIntoTypes(ctx context.Context, dstID string, edgeTypes []string) ([]Edge, error)
	EdgesOut(ctx context.Context, srcID, edgeType string) ([]Edge, error)
	EdgesOutBatch(ctx context.Context, srcIDs []string, edgeType string) ([]Edge, error)
	EdgesOutTypesBatch(ctx context.Context, srcIDs, edgeTypes []string) ([]Edge, error)
	EdgesIntoTypesBatch(ctx context.Context, dstIDs, edgeTypes []string) ([]Edge, error)
	ListExternal(ctx context.Context, limit int) ([]Asset, error)
	List(ctx context.Context, f Filter) ([]Asset, error)
	ListByType(ctx context.Context, assetType string, limit int) ([]Asset, error)
	ListRuntimeAssets(ctx context.Context, limit int) ([]Asset, bool, error)
	ListClusterCoverageAssets(ctx context.Context, limit int) ([]Asset, bool, error)
	RuntimeHighWaters(ctx context.Context) (map[RuntimeScope]time.Time, error)
	LivePackageIDs(ctx context.Context) (map[string]bool, error)
	PackageCoordsAfter(ctx context.Context, after string) ([]PackageCoord, string, error)
	PackageRunners(ctx context.Context, packageIDs []string) ([]PackageRunner, error)
	DependencyPackageIDs(ctx context.Context, repoID string, limit int) ([]string, error)
	CountPackages(ctx context.Context) (int64, error)
	ByIDs(ctx context.Context, ids []string) ([]Asset, error)
	AccountTypesByIDs(ctx context.Context, ids []string) (map[string]AccountType, error)
	ExistingIDs(ctx context.Context, ids []string) ([]string, error)
	LiveIDs(ctx context.Context, ids []string) ([]string, error)
	VerifyExpiredEphemeral(ctx context.Context, ids []string) (map[string]bool, error)
	ProviderHighWater(ctx context.Context, provider string) (time.Time, error)
	TypeHighWater(ctx context.Context, assetType string) (time.Time, error)
	TableStats(ctx context.Context, table string) (TableStats, error)
	OptimizeTable(ctx context.Context, table string) error
	ProviderStaleness(ctx context.Context, marginSeconds int) ([]ProviderStaleness, error)
	ProviderDimensionCounts(ctx context.Context) ([]ProviderDimensions, error)
	Summary(ctx context.Context) (Summary, error)
	IsExposedEdge(ctx context.Context, assetID string) (bool, error)
	RecordSweep(ctx context.Context, rule string, viewVersion time.Time) error
	LatestSweep(ctx context.Context, rule string) (Sweep, error)
	AssetWrittenAt(ctx context.Context, id string) (time.Time, error)
	AssetsWrittenAt(ctx context.Context, ids []string) (map[string]time.Time, error)
	ExposureEdgesBatch(ctx context.Context, ids []string) ([]Edge, error)
	AssetFirstSeen(ctx context.Context, id string) (time.Time, error)
	AllEdgesForSync(ctx context.Context, proj SyncProjection) (EdgeSyncResult, error)
	ListAllForSync(ctx context.Context, proj SyncProjection) (AssetSyncResult, error)
	WriteChangeLog(ctx context.Context, connectorID string, changes []FieldChange) error
	ChangeLog(ctx context.Context, assetID string, limit int) ([]FieldChange, error)
	LastLoggedValues(ctx context.Context, ids, fields []string) (map[string]map[string]string, error)
	PurgeAccount(ctx context.Context, provider, accountID string) (int, error)
	AssetIDsByAccount(ctx context.Context, provider, accountID string) ([]string, error)
	PurgeEdgesForAssets(ctx context.Context, ids []string) (int, error)
	RetireAssets(ctx context.Context, deletions map[string]time.Time) ([]string, error)
	RetireSupersededEdges(ctx context.Context, edges []Edge, before time.Time) error
	PackageRiskByRunner(ctx context.Context) (map[string]uint8, error)
	UpsertImageBases(ctx context.Context, bases []ImageBase) error
	ImageBases(ctx context.Context) ([]ImageBase, error)
	EstateIaCGroups(ctx context.Context, limit int) ([]RollupRow, error)
	WriteAccountIaCRollup(ctx context.Context, rows []RollupRow) error
	AccountIaCRollup(ctx context.Context, accounts []string, limit int) ([]RollupRow, error)
	AttributedAccounts(ctx context.Context, after string, minResources, limit int) ([]string, error)
	DNSTargetHolders(ctx context.Context, q DNSTargetQuery) ([]DNSTargetHolder, error)
}

// maxNodeBudget bounds a walk's reachable nodes, the seed not among them (as
// the engine's cap counts). Depth <= 0 walks graphschema.BlastDepthFor.
const maxNodeBudget = graphschema.BlastNodeBudget

type Service struct {
	now            func() time.Time
	repo           Repo
	deletionProofs DeletionProofs
	connectorNames ConnectorNames // nil = reasons name connectors by id
	loadSet        LoadSetMarker  // nil = load-set writes are not recorded
	inventory      inventoryCache
	sweepMarker    sweepMarkerCache
	sbomCoverage   sbomCoverageCache
	ownerCfg       OwnerConfigSource // nil = no stored owner keys or aliases
	// k8sScopes is the Kubernetes scope registry; nil = cluster coverage is
	// unjudged (ErrClusterCoverageUnwired).
	k8sScopes KubernetesScopeSource
}

type DeletionProofs interface {
	AssetDeletions(context.Context, []string) (map[string]time.Time, error)
}

func (s *Service) WithDeletionProofs(proofs DeletionProofs) *Service {
	s.deletionProofs = proofs
	return s
}

func NewService(repo Repo) *Service { return &Service{repo: repo, now: time.Now} }

// WriteChangeLog records per-field asset changes (drift timeline source).
func (s *Service) WriteChangeLog(ctx context.Context, connectorID string, changes []FieldChange) error {
	return s.repo.WriteChangeLog(ctx, connectorID, changes)
}

// LastReadValues returns, per asset id, the newest logged value of each
// metadata field ("meta:<key>"), for the keys a sync did not read
// (UnknownWhenAbsent): the value a later read is diffed against.
func (s *Service) LastReadValues(ctx context.Context, ids, fields []string) (map[string]map[string]string, error) {
	out, err := s.repo.LastLoggedValues(ctx, ids, fields)
	if err != nil {
		return nil, fmt.Errorf("LastReadValues: %w", err)
	}
	return out, nil
}

// ChangeLog returns an asset's field-change history, newest first. Rows an
// earlier version wrote for no change to the resource (NotAChange: a
// re-stamped observation, a clock counter's tick) are left out.
func (s *Service) ChangeLog(ctx context.Context, assetID string, limit int) ([]FieldChange, error) {
	changes, err := s.repo.ChangeLog(ctx, assetID, limit)
	if err != nil {
		return nil, fmt.Errorf("ChangeLog: %w", err)
	}
	return slices.DeleteFunc(changes, func(c FieldChange) bool {
		return NotAChange(c.Field, c.OldValue, c.NewValue)
	}), nil
}

// ChangeLogPage reports whether the raw history exceeded the requested page.
func (s *Service) ChangeLogPage(ctx context.Context, assetID string, limit int) ([]FieldChange, bool, error) {
	changes, err := s.repo.ChangeLog(ctx, assetID, limit+1)
	if err != nil {
		return nil, false, fmt.Errorf("ChangeLogPage: %w", err)
	}
	truncated := len(changes) > limit
	if truncated {
		changes = changes[:limit]
	}
	changes = slices.DeleteFunc(changes, func(c FieldChange) bool {
		return NotAChange(c.Field, c.OldValue, c.NewValue)
	})
	return changes, truncated, nil
}

// Ingest stores a batch of assets and their edges.
func (s *Service) Ingest(ctx context.Context, assets []Asset, edges []Edge) error {
	_, err := s.IngestStamped(ctx, assets, edges)
	return err
}

// IngestStamped is Ingest for a caller that goes on to read the batch's
// liveness stamps back as "observed by this run". stamped is false when the
// batch was not written (see RestampWriteInterval): the stored rows then carry
// an earlier run's last_seen, and reading that as absence would call the whole
// batch gone.
func (s *Service) IngestStamped(ctx context.Context, assets []Asset, edges []Edge) (stamped bool, err error) {
	return s.stampedWrite(ctx, assets, edges, nil, func() error { return s.ingest(ctx, assets, edges) })
}

func (s *Service) ingest(ctx context.Context, assets []Asset, edges []Edge) error {
	rows, err := s.prepareWrite(ctx, assets)
	if err != nil {
		return fmt.Errorf("Ingest: %w", err)
	}
	if err := s.repo.UpsertAssets(ctx, rows); err != nil {
		return fmt.Errorf("Ingest: %w", err)
	}
	if err := s.repo.UpsertEdges(ctx, edges); err != nil {
		return fmt.Errorf("Ingest: %w", err)
	}
	return nil
}

// IngestEdges stores computed edges (correlate output).
func (s *Service) IngestEdges(ctx context.Context, edges []Edge) error {
	return s.markedWrite(ctx, nil, edges, nil, func() error {
		if err := s.repo.UpsertEdges(ctx, edges); err != nil {
			return fmt.Errorf("IngestEdges: %w", err)
		}
		return nil
	})
}

// IngestAssets upserts a batch of assets (correlate output, e.g. a rule
// annotating an existing asset's metadata rather than emitting an edge).
func (s *Service) IngestAssets(ctx context.Context, assets []Asset) error {
	return s.markedWrite(ctx, assets, nil, nil, func() error { return s.ingestAssets(ctx, assets) })
}

func (s *Service) ingestAssets(ctx context.Context, assets []Asset) error {
	rows, err := s.prepareWrite(ctx, assets)
	if err != nil {
		return fmt.Errorf("IngestAssets: %w", err)
	}
	if err := s.repo.UpsertAssets(ctx, rows); err != nil {
		return fmt.Errorf("IngestAssets: %w", err)
	}
	return nil
}

// pinFirstDiscoveredAtChunkSize bounds full-row fallback lookups and retries.
// The narrow timestamp reader accepts larger bounded chunks using native ID
// data; interpolated SQL and full payload hydration retain the smaller limit.
const pinFirstDiscoveredAtChunkSize = 500

// pinFirstDiscoveredAt carries an asset's FirstDiscoveredAt forward across
// re-collection, mirroring finding.Service.pinFirstDetectedAt's earliest()
// pattern. Every collector stamps DiscoveredAt with the sweep's clock on
// every observation, so without this pin FirstDiscoveredAt would silently
// mean "last collected" for every re-observed asset. Mutates assets in
// place.
//
// A history-read failure on one chunk is LOGGED, not silent, and that chunk's assets
// fall through to the repo's firstDiscoveredAt() floor (DiscoveredAt) —
// best-effort, but visibly so: a silent skip here would reintroduce the
// "last collected, not first discovered" bug this column exists to fix,
// invisibly, on every affected asset for the rest of its history.
func (s *Service) pinFirstDiscoveredAt(ctx context.Context, assets []Asset) {
	chunkSize := pinFirstDiscoveredAtChunkSize
	if _, ok := s.repo.(observationHistoryReader); ok {
		chunkSize = observationHistoryBatchRows
	}
	s.pinFirstDiscoveredAtChunks(ctx, assets, chunkSize)
}

func (s *Service) pinFirstDiscoveredAtChunks(ctx context.Context, assets []Asset, chunkSize int) {
	if len(assets) == 0 {
		return
	}
	for start := 0; start < len(assets); start += chunkSize {
		if ctx.Err() != nil {
			return // callers reject interrupted observations before durable writes
		}
		end := min(start+chunkSize, len(assets))
		chunk := assets[start:end]

		ids := make([]string, len(chunk))
		for i, a := range chunk {
			ids[i] = a.ID
		}
		byID, err := s.firstObservationTimes(ctx, ids)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if len(chunk) > pinFirstDiscoveredAtChunkSize {
				log.FromContext(ctx).Warn().Err(err).Int("chunk_size", len(chunk)).
					Msg("asset: large observation lookup failed; retrying bounded small chunks")
				s.pinFirstDiscoveredAtChunks(ctx, chunk, pinFirstDiscoveredAtChunkSize)
				continue
			}
			log.FromContext(ctx).Warn().Err(err).Int("chunk_size", len(chunk)).
				Msg("asset: FirstDiscoveredAt carry-forward lookup failed — assets fall back to DiscoveredAt")
			continue
		}
		s.inheritRekeyedDiscovery(ctx, chunk, byID)
		for i, a := range chunk {
			prev, ok := byID[a.ID]
			if !ok {
				continue
			}
			chunk[i].FirstDiscoveredAt = earliest(prev, a.FirstDiscoveredAt, a.DiscoveredAt)
		}
	}
}

// earliest returns the oldest non-zero timestamp, or the zero time if every
// candidate is zero. Zero is "unknown", not "the epoch" — a plain min would
// let one unset field pin an asset's first observation to 1970. Mirrors
// finding.earliest exactly (kept as a package-local twin rather than shared,
// same as the two packages' domain.go/repo.go pairs — a small pure function,
// not infrastructure, so duplicating it doesn't reach into either package's
// repo).
func earliest(ts ...time.Time) time.Time {
	var out time.Time
	for _, t := range ts {
		if t.IsZero() || t.Year() < 2000 {
			continue // zero, or a driver-decoded DateTime(0)
		}
		if out.IsZero() || t.Before(out) {
			out = t
		}
	}
	return out
}

// Get returns a single row by ID, IaC declarations included: drift, enrichment
// and the derived-state writers read declaration rows by id.
func (s *Service) Get(ctx context.Context, id string) (Asset, error) {
	a, err := s.repo.GetAsset(ctx, id)
	if err != nil {
		return Asset{}, fmt.Errorf("Get: %w", err)
	}
	return a, nil
}

// GetInventory is Get for a person or agent: an IaC declaration
// (NonInventoryTypes) is not an asset and reads as ErrNotFound. It backs the
// asset API and the chat and MCP asset tools; a declaration row is a correlate
// input that no list shows, which may still hold values a later sync stopped
// storing.
func (s *Service) GetInventory(ctx context.Context, id string) (Asset, error) {
	a, err := s.Get(ctx, id)
	if err != nil {
		return Asset{}, fmt.Errorf("GetInventory: %w", err)
	}
	if isNonInventoryType(a.Type) {
		return Asset{}, fmt.Errorf("GetInventory: %w", ErrNotFound)
	}
	return a, nil
}

// resolveCandidates bounds FindByExactName's result: the same name can
// legitimately exist on more than one asset (the same IAM role name reused
// across accounts is the live case ResolveID exists for), so ResolveID checks
// a small window of exact-name matches rather than assuming there is only one.
// FindByExactName is an equality lookup (WHERE name = ?), not a wildcard scan
// — ResolveID still requires an exact match itself, in Go, below.
const resolveCandidates = 25

// ResolveID maps a resource identifier to its canonical asset ID. An exact ID hit
// wins; otherwise the only accepted fallback is an asset whose Name equals the
// identifier exactly. Needed because not every finding source keys findings by
// the asset ID — aws_guardduty's iam_user findings carry the role/user NAME while
// the asset ID is the ARN (the same mismatch danglingJoinSpecs documents), so a
// caller that seeds a graph walk with finding.ResourceID walks from a node that
// does not exist.
//
// The exact-name requirement is load-bearing, not defensive: a role name is a
// substring of that workload's instance-profile ARN, task-definition ARN and log
// group, so accepting a partial match would seed the walk from an unrelated node
// and size a remediation against the wrong asset's reach — a confidently wrong
// blast radius, which is worse than the visibly wrong zero it replaces.
// Returns ErrNotFound when nothing matches exactly.
func (s *Service) ResolveID(ctx context.Context, identifier string) (string, error) {
	if identifier == "" {
		return "", fmt.Errorf("ResolveID: %w", ErrNotFound)
	}
	if a, err := s.repo.GetAsset(ctx, identifier); err == nil {
		return a.ID, nil
	}
	matches, err := s.repo.FindByExactName(ctx, identifier, resolveCandidates)
	if err != nil {
		return "", fmt.Errorf("ResolveID: %w", err)
	}
	for _, a := range matches {
		if a.Name == identifier || a.ID == identifier {
			return a.ID, nil
		}
	}
	return "", fmt.Errorf("ResolveID %q: %w", identifier, ErrNotFound)
}

// EdgesFrom returns outgoing edges for a batch of source asset IDs.
func (s *Service) EdgesFrom(ctx context.Context, ids []string) ([]Edge, error) {
	return s.repo.EdgesFrom(ctx, ids)
}

// EdgesInto returns all edges of edgeType pointing at dstID.
func (s *Service) EdgesInto(ctx context.Context, dstID, edgeType string) ([]Edge, error) {
	return s.repo.EdgesInto(ctx, dstID, edgeType)
}

// EdgesIntoTypes returns inbound edges of any of edgeTypes pointing at dstID in one query.
func (s *Service) EdgesIntoTypes(ctx context.Context, dstID string, edgeTypes []string) ([]Edge, error) {
	return s.repo.EdgesIntoTypes(ctx, dstID, edgeTypes)
}

// EdgesOut returns outgoing edges from srcID filtered to edgeType.
// Uses a typed CH query (WHERE src_id = ? AND edge_type = ?) so high-connectivity
// assets don't over-fetch all edge types just to find one.
func (s *Service) EdgesOut(ctx context.Context, srcID, edgeType string) ([]Edge, error) {
	return s.repo.EdgesOut(ctx, srcID, edgeType)
}

// EdgesOutTypesBatch returns the outgoing edges of any of edgeTypes for all
// srcIDs, as EdgesOut returns them per source and type, in one read.
func (s *Service) EdgesOutTypesBatch(ctx context.Context, srcIDs, edgeTypes []string) ([]Edge, error) {
	edges, err := s.repo.EdgesOutTypesBatch(ctx, srcIDs, edgeTypes)
	if err != nil {
		return nil, fmt.Errorf("EdgesOutTypesBatch: %w", err)
	}
	return edges, nil
}

// EdgesIntoTypesBatch returns, for every dstID, exactly what EdgesIntoTypes
// returns for it (the same per-destination cap), in one read.
func (s *Service) EdgesIntoTypesBatch(ctx context.Context, dstIDs, edgeTypes []string) ([]Edge, error) {
	edges, err := s.repo.EdgesIntoTypesBatch(ctx, dstIDs, edgeTypes)
	if err != nil {
		return nil, fmt.Errorf("EdgesIntoTypesBatch: %w", err)
	}
	return edges, nil
}

// EdgesOutBatch returns outgoing edges for all srcIDs filtered to edgeType in one query.
func (s *Service) EdgesOutBatch(ctx context.Context, srcIDs []string, edgeType string) ([]Edge, error) {
	return s.repo.EdgesOutBatch(ctx, srcIDs, edgeType)
}

// EdgesTo returns the fresh incoming edges, of every type, for a batch of
// destination IDs.
func (s *Service) EdgesTo(ctx context.Context, dstIDs []string) ([]Edge, error) {
	edges, err := s.repo.EdgesTo(ctx, dstIDs)
	if err != nil {
		return nil, fmt.Errorf("EdgesTo: %w", err)
	}
	return edges, nil
}

// ListExternal returns internet-facing assets (public IP or domain).
func (s *Service) ListExternal(ctx context.Context, limit int) ([]Asset, error) {
	out, err := s.repo.ListExternal(ctx, limit)
	if err != nil {
		return nil, fmt.Errorf("ListExternal: %w", err)
	}
	return out, nil
}

// ListExternalIDs returns the IDs of the limit most-recently-seen internet-facing
// assets. The caller (jobs.invalidateExposedFindings) owns what limit means for
// its own memory budget — this method doesn't hardcode a second, smaller
// ceiling on top of it. limit is still subject to CHRepo.ListExternal's own
// outer ceiling (clampExternalLimit/defaultExternalLimit).
func (s *Service) ListExternalIDs(ctx context.Context, limit int) ([]string, error) {
	assets, err := s.repo.ListExternal(ctx, limit)
	if err != nil {
		return nil, fmt.Errorf("ListExternalIDs: %w", err)
	}
	ids := make([]string, len(assets))
	for i, a := range assets {
		ids[i] = a.ID
	}
	return ids, nil
}

// ListAll returns ALL assets — used by the graph engine bulk sync.
// Calls ListAllForSync to bypass the assetPageLimit=100 pagination cap in List().
//
// proj narrows what each asset carries (Metadata keys, whether Tags are retained); the
// zero value means everything. See asset.SyncProjection for the cost.
func (s *Service) ListAll(ctx context.Context, proj SyncProjection) (AssetSyncResult, error) {
	out, err := s.repo.ListAllForSync(ctx, proj)
	if err != nil {
		return AssetSyncResult{}, fmt.Errorf("ListAll: %w", err)
	}
	return out, nil
}

// IsExposedEdge reports whether assetID has a confirmed exposed_to_internet
// edge. It is the confirmed-only witness the enrichment fingerprint caches on,
// matching the graph engine's exposed flag; use HasExposureEdge to ask whether
// the resource is an internet entry point at any tier.
func (s *Service) IsExposedEdge(ctx context.Context, assetID string) (bool, error) {
	ok, err := s.repo.IsExposedEdge(ctx, assetID)
	if err != nil {
		return false, fmt.Errorf("IsExposedEdge: %w", err)
	}
	return ok, nil
}

// HasExposureEdge reports whether assetID has a fresh exposed_to_internet edge
// of any tier but none: confirmed, possible, or untiered. It answers "is this
// resource an internet entry point at all", so a possible-tier load balancer is
// present. A read error is an error, never false.
func (s *Service) HasExposureEdge(ctx context.Context, assetID string) (bool, error) {
	edges, err := s.repo.EdgesOut(ctx, assetID, EdgeTypeExposedToInternet)
	if err != nil {
		return false, fmt.Errorf("HasExposureEdge: %w", err)
	}
	return AnyExposureEdge(edges), nil
}

// EdgeTypeExposedToInternet is the edge an exposure rule writes from an asset
// to the internet sentinel.
const EdgeTypeExposedToInternet = "exposed_to_internet"

// AnyExposureEdge is HasExposureEdge's answer over one asset's
// exposed_to_internet edges: any of them that draws a tier.
func AnyExposureEdge(edges []Edge) bool {
	for _, e := range edges {
		if e.EdgeType == EdgeTypeExposedToInternet && ExposureEdgeTier(e.Properties) != PublicAccessNone {
			return true
		}
	}
	return false
}

// ListByType returns every asset of one type, newest first.
func (s *Service) ListByType(ctx context.Context, assetType string, limit int) ([]Asset, error) {
	out, err := s.repo.ListByType(ctx, assetType, limit)
	if err != nil {
		return nil, fmt.Errorf("ListByType: %w", err)
	}
	return out, nil
}

// PackageRunners returns the departure evidence for packageIDs: every runner
// with an edge into them inside the edge TTL (see PackageRunner).
func (s *Service) PackageRunners(ctx context.Context, packageIDs []string) ([]PackageRunner, error) {
	out, err := s.repo.PackageRunners(ctx, packageIDs)
	if err != nil {
		return nil, fmt.Errorf("PackageRunners: %w", err)
	}
	return out, nil
}

// PackageScan describes one completed pass over the live package inventory.
type PackageScan struct {
	// ListedAt was captured before the live set was read: a package observed
	// after it may be missing from the pass, so absence from the pass says
	// nothing about such a package.
	ListedAt time.Time
	// LiveIDs is every package id that had a fresh edge when the set was read
	// — the pass's inventory, handed back so a caller judging departures
	// does not build a second copy of it.
	LiveIDs map[string]bool
}

// ScanLivePackages walks every LIVE package once, handing fn one page of
// coordinates at a time. The live-id set is read ONCE, up front, against one
// freshness cutoff, and the package rows are walked by keyset — so a package
// is neither skipped nor dropped because the window moved or the inventory
// grew while the pass ran. Any read error, or an error from fn, aborts the
// pass: a caller must not reconcile on a partial walk.
func (s *Service) ScanLivePackages(ctx context.Context, fn func([]PackageCoord) error) (PackageScan, error) {
	scan := PackageScan{ListedAt: time.Now()}
	live, err := s.repo.LivePackageIDs(ctx)
	if err != nil {
		return PackageScan{}, fmt.Errorf("ScanLivePackages: %w", err)
	}
	scan.LiveIDs = live
	if len(live) == 0 {
		return scan, nil
	}
	for after := ""; ; {
		page, next, err := s.repo.PackageCoordsAfter(ctx, after)
		if err != nil {
			return PackageScan{}, fmt.Errorf("ScanLivePackages: %w", err)
		}
		if next == "" {
			return scan, nil
		}
		kept := page[:0]
		for _, c := range page {
			if live[c.ID] {
				kept = append(kept, c)
			}
		}
		if len(kept) > 0 {
			if err := fn(kept); err != nil {
				return PackageScan{}, fmt.Errorf("ScanLivePackages: %w", err)
			}
		}
		after = next
	}
}

// CountPackages returns the current count of live package assets — the denominator
// the OSV scan-staleness observability gauge (internal/obs/metrics.go) needs
// to compute how much of the inventory has never been checked against OSV.
func (s *Service) CountPackages(ctx context.Context) (int64, error) {
	n, err := s.repo.CountPackages(ctx)
	if err != nil {
		return 0, fmt.Errorf("CountPackages: %w", err)
	}
	return n, nil
}

// List returns assets matching a filter.
func (s *Service) List(ctx context.Context, f Filter) ([]Asset, error) {
	out, err := s.repo.List(ctx, f)
	if err != nil {
		return nil, fmt.Errorf("List: %w", err)
	}
	return out, nil
}

// ByIDs returns the current rows for the given asset IDs.
func (s *Service) ByIDs(ctx context.Context, ids []string) ([]Asset, error) {
	out, err := s.repo.ByIDs(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("ByIDs: %w", err)
	}
	return out, nil
}

// AccountsByIDs returns the account of each id that has an asset row; an id
// with none is left out, so a caller cannot read an absent asset as account-less.
func (s *Service) AccountsByIDs(ctx context.Context, ids []string) (map[string]string, error) {
	types, err := s.repo.AccountTypesByIDs(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("AccountsByIDs: %w", err)
	}
	out := make(map[string]string, len(types))
	for id, at := range types {
		out[id] = at.AccountID
	}
	return out, nil
}

// TypesByIDs returns the type of each id that has an asset row; an id with
// none is left out.
func (s *Service) TypesByIDs(ctx context.Context, ids []string) (map[string]string, error) {
	types, err := s.repo.AccountTypesByIDs(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("TypesByIDs: %w", err)
	}
	out := make(map[string]string, len(types))
	for id, at := range types {
		out[id] = at.Type
	}
	return out, nil
}

// ExistingIDs returns the subset of ids that currently have an asset row — the
// dangling-finding sweep uses it to distinguish a finding whose
// resource still exists from one whose resource is gone.
func (s *Service) ExistingIDs(ctx context.Context, ids []string) ([]string, error) {
	out, err := s.repo.ExistingIDs(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("ExistingIDs: %w", err)
	}
	return out, nil
}

// ProviderHighWater returns when the given provider last collected anything.
func (s *Service) ProviderHighWater(ctx context.Context, provider string) (time.Time, error) {
	out, err := s.repo.ProviderHighWater(ctx, provider)
	if err != nil {
		return time.Time{}, fmt.Errorf("ProviderHighWater: %w", err)
	}
	return out, nil
}

// ProviderStaleness reports, per provider, total assets and how many have not
// had a last_seen within marginSeconds of that provider's own high-water mark
// — the obs Sources feed for graph_asset_stale/graph_asset_total.
func (s *Service) ProviderStaleness(ctx context.Context, marginSeconds int) ([]ProviderStaleness, error) {
	out, err := s.repo.ProviderStaleness(ctx, marginSeconds)
	if err != nil {
		return nil, fmt.Errorf("ProviderStaleness: %w", err)
	}
	return out, nil
}

// ProviderDimensionCounts returns, per provider, the distinct region/account_id
// values seen — the obs Sources feed for graph_connector_coverage_seen.
func (s *Service) ProviderDimensionCounts(ctx context.Context) ([]ProviderDimensions, error) {
	out, err := s.repo.ProviderDimensionCounts(ctx)
	if err != nil {
		return nil, fmt.Errorf("ProviderDimensionCounts: %w", err)
	}
	return out, nil
}

// Summary returns aggregate counts.
func (s *Service) Summary(ctx context.Context) (Summary, error) {
	out, err := s.repo.Summary(ctx)
	if err != nil {
		return Summary{}, fmt.Errorf("Summary: %w", err)
	}
	return out, nil
}

// Direction selects which way a blast-radius traversal walks the graph:
//   - DirOut  ("what can this asset reach?") follows outgoing edges — the default.
//   - DirIn   ("who can reach this asset?")  follows incoming edges.
//   - DirBoth walks both, for the full neighbourhood.
//   - DirAttack follows each edge type the way an attacker moves along it
//     (graphschema.AttackDirection) — the blast-radius default, matching the
//     The graph engine walk so the ClickHouse fallback reports the same reach.
//   - DirReachedBy walks DirAttack backwards ("what can reach this asset?"):
//     from the frontier to every node an attacker moves from onto it. An
//     exposed asset is reached by the internet (exposed_to_internet points at
//     it), and a resource behind a security group by what an ingress rule
//     admits (sg_allows_from), though both edges are stored pointing away.
type Direction string

const (
	DirOut       Direction = "out"
	DirIn        Direction = "in"
	DirBoth      Direction = "both"
	DirAttack    Direction = "attack"
	DirReachedBy Direction = "reached_by"
)

// ParseDirection maps a query-string value to a Direction (default: out).
func ParseDirection(s string) Direction {
	switch s {
	case "in":
		return DirIn
	case "both":
		return DirBoth
	case "attack":
		return DirAttack
	case "reached_by":
		return DirReachedBy
	default:
		return DirOut
	}
}

// BlastRadius performs a bounded BFS from seedID following each edge the way an
// attacker moves along it ("if this asset is compromised, what can be reached?").
// It is the default used by enrichment, the responder, and MCP, and the
// ClickHouse fallback for the graph engine blast walk; callers needing a plain
// structural direction use BlastRadiusDir.
func (s *Service) BlastRadius(ctx context.Context, seedID string, maxDepth int) (BlastRadius, error) {
	return s.BlastRadiusDir(ctx, seedID, maxDepth, DirAttack)
}

// PurgeAccount hard-deletes every asset for one provider+account — see
// CHRepo.PurgeAccount for why this exists as a separate, explicit action
// rather than a staleness sweep, and why it is never called automatically.
func (s *Service) PurgeAccount(ctx context.Context, provider, accountID string) (int, error) {
	if err := s.holdLoadSet(ctx); err != nil {
		return 0, fmt.Errorf("PurgeAccount: %w", err)
	}
	n, err := s.repo.PurgeAccount(ctx, provider, accountID)
	if err != nil {
		return 0, fmt.Errorf("PurgeAccount: %w", err)
	}
	// Held again once the delete is submitted: a writer that ran between the
	// first hold and the delete stored a digest for rows the delete then
	// removed, and would otherwise leave its next identical write out.
	if err := s.holdLoadSet(ctx); err != nil {
		return n, fmt.Errorf("PurgeAccount: %w", err)
	}
	return n, nil
}

// AssetIDsByAccount returns every asset ID for one provider+account. The
// caller resolving findings before a purge needs the actual IDs, not a count.
func (s *Service) AssetIDsByAccount(ctx context.Context, provider, accountID string) ([]string, error) {
	ids, err := s.repo.AssetIDsByAccount(ctx, provider, accountID)
	if err != nil {
		return nil, fmt.Errorf("AssetIDsByAccount: %w", err)
	}
	return ids, nil
}

// AssetMetadata returns one asset's metadata, or nil (and no error) when the
// asset does not exist — the purge path asks it which shared assets a
// connector's account points at.
func (s *Service) AssetMetadata(ctx context.Context, id string) (map[string]string, error) {
	a, err := s.repo.GetAsset(ctx, id)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("AssetMetadata: %w", err)
	}
	return a.Metadata, nil
}

// PurgeEdgesForAssets hard-deletes every graph_edges row touching any of the
// given asset IDs — see CHRepo.PurgeEdgesForAssets for why PurgeAccount alone
// leaves a purged account's topology dangling in the graph.
func (s *Service) PurgeEdgesForAssets(ctx context.Context, ids []string) (int, error) {
	if err := s.holdLoadSet(ctx); err != nil {
		return 0, fmt.Errorf("PurgeEdgesForAssets: %w", err)
	}
	n, err := s.repo.PurgeEdgesForAssets(ctx, ids)
	if err != nil {
		return 0, fmt.Errorf("PurgeEdgesForAssets: %w", err)
	}
	if err := s.holdLoadSet(ctx); err != nil {
		return n, fmt.Errorf("PurgeEdgesForAssets: %w", err)
	}
	return n, nil
}
