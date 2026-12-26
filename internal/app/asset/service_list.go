package asset

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
)

// RiskRanker ranks resources by their open findings and reads each one's
// worst finding: the finding store's half of the Assets page. finding.Service
// implements it (adapted at wiring, as RiskProvider is).
type RiskRanker interface {
	RankResources(ctx context.Context, sel RiskSelect, scope RankScope, by RankedSort, limit int) ([]RankedRisk, error)
	TopFindings(ctx context.Context, ids []string) (map[string]TopFinding, error)
}

// RankScope is the asset types a ranking is read within: the list filter's
// type, else its kind. A ranking inside a kind tab or a type is that scope's
// worst first; the estate-wide window would hold only the scope's share of
// it, and the scope's other scored assets would follow unscored ones.
type RankScope struct {
	Type string
	Kind Kind
}

// rankScopeOf is the scope of f's type, else its kind. The other filters
// narrow within the ranking, as before.
func rankScopeOf(f Filter) RankScope {
	if f.Type != "" {
		return RankScope{Type: f.Type}
	}
	return RankScope{Kind: f.Kind}
}

// Types is the scope as type lists, as kindCond selects a kind: in, or for
// the resource kind notIn (every type the other kinds list). Both empty is
// the whole estate.
func (s RankScope) Types() (in, notIn []string) {
	switch {
	case s.Type != "":
		return []string{s.Type}, nil
	case s.Kind == KindResource:
		return nil, nonResourceTypes()
	case s.Kind != "":
		return KindTypes[s.Kind], nil
	}
	return nil, nil
}

// TypesFor is Types for a ranking cut by sel. A risk_band selection leaves out
// the PackageRiskTypes: the band of an image's own worst finding is not its
// band (its package findings may sit far above it), so the filter would place
// it in a band its packages contradict. kev, must_fix and min_risk only miss
// such an image, never misplace it, so they keep it.
func (s RankScope) TypesFor(sel RiskSelect) (in, notIn []string) {
	in, notIn = s.Types()
	if sel.Band == "" {
		return in, notIn
	}
	return in, append(slices.Clone(notIn), PackageRiskTypes...)
}

// nonResourceTypes is every type the code, software and identity kinds list.
func nonResourceTypes() []string {
	var out []string
	for _, k := range []Kind{KindCode, KindSoftware, KindIdentity} {
		out = append(out, KindTypes[k]...)
	}
	return out
}

// TopFinding is a resource's worst open finding and the signals across all of
// its open findings, the "why" of its risk. Issues counts its findings
// deduplicated by check id (the CVE); IssueKeys lists them up to a cap, which
// IssuesCapped says was reached.
type TopFinding struct {
	FindingID     string
	Title         string
	CheckID       string
	Score         uint8
	KEV           bool
	MustFixClass  string
	MustFixReason string
	AnyKEV        bool
	MustFixCount  int
	Issues        int
	IssueKeys     []string
	IssuesCapped  bool
}

// ListRepo is the storage the Assets page reads. CHRepo implements it.
type ListRepo interface {
	List(ctx context.Context, f Filter) ([]Asset, error)
	ListScan(ctx context.Context, f Filter, n int) ([]Asset, error)
	MatchingIDs(ctx context.Context, f Filter, limit int) ([]string, bool, error)
	ByIDs(ctx context.Context, ids []string) ([]Asset, error)
	PackageRunnerCounts(ctx context.Context, packageIDs []string) (map[string][]RunnerCount, error)
	PackageRunningImages(ctx context.Context, packageIDs []string) (map[string]ImageRuns, error)
	ImageWorkloads(ctx context.Context, imageIDs []string) (map[string]RunnerCount, error)
	AccountNames(ctx context.Context) (map[string]string, error)
	FacetDims(ctx context.Context) (FacetDims, error)
	TagKeyFacets(ctx context.Context) (FacetLists, error)
	TagValueFacets(ctx context.Context, key string, kind Kind) ([]FacetCount, bool, error)
	OwnerFacets(ctx context.Context, keys []string) (FacetLists, error)
	OwnerLikeTagKeys(ctx context.Context) ([]FacetCount, bool, error)
	// ActiveFindingRiskDigest names the risk generation the stored-risk tail
	// is ordered by, so its cursor can tell a re-published order.
	ActiveFindingRiskDigest(ctx context.Context) (string, error)
}

// ListedAsset is one row of the Assets page: the asset and what explains it.
// Each part read separately says whether it was read: RiskKnown, TopKnown,
// OwnerKnown and FootprintKnown false mean unmeasured, never "none".
type ListedAsset struct {
	Asset
	// ExcludedRegion: the collecting connector's admin excluded the asset's
	// region, so this row is last known (Lister.markExcluded).
	ExcludedRegion bool
	Risk           AssetRisk
	RiskKnown      bool
	Top            *TopFinding // nil with TopKnown: no open finding
	TopKnown       bool
	Exposure       string // the exposure claim, confirmed or possible; "" is no claim
	ExposureKnown  bool   // false: the claims could not be read, so "" is unmeasured
	Owner          Ownership
	OwnerKnown     bool
	Footprint      *Footprint // packages and container images only
	FootprintKnown bool
	FootprintWhy   string // why FootprintKnown is false
	Match          string // what the search matched, MatchedOn
	Group          *SourceGroup
	Members        []ListedAsset // the group's other binary packages
}

// Page is one page of the Assets list.
type Page struct {
	Items      []ListedAsset
	NextCursor string
	// RankWindow is how many ranked resources a risk or findings order
	// covered; RankTruncated means the ranking stopped there, so lower-ranked
	// assets are not in the order at all.
	RankWindow    int
	RankTruncated bool
	// ScanPartial means an environment filter read its bound of rows before
	// the page filled: NextCursor resumes the scan, and a short page is not
	// the end of the list.
	ScanPartial bool
	// TailTruncated: the risk order's tail stopped at MaxStoredRiskOffset
	// with more assets possibly matching; there is no next page, and the
	// list is not complete.
	TailTruncated bool
	// AccountNames names the accounts on the page; nil when unread.
	AccountNames map[string]string
}

// Bounds of the page's reads.
const (
	// rankWindow is how many ranked resources a ranked order or a finding
	// selection reads: the ids are bound into the inventory query.
	rankWindow = 2000
	// envScanRows is how many rows an environment filter classifies for one
	// page.
	envScanRows = 1000
)

var (
	// ErrRankUnavailable is a ranked order or finding selection without the
	// finding store.
	ErrRankUnavailable = errors.New("asset: the finding ranking is not available")
)

// Lister serves the Assets page and the MCP list tool, so both answer the
// same filters the same way.
type Lister struct {
	svc       *Service
	repo      ListRepo
	risk      RiskProvider
	ranker    RiskRanker
	ownerKeys []string
	ranks     rankCache
	excluded  ExcludedRegions
	scores    ScoreWriteMarker
}

// NewLister builds the Assets page reader. risk and ranker nil leave the
// finding columns unmeasured and the ranked orders unavailable; ownerKeys nil
// means DefaultOwnerTagKeys.
func NewLister(svc *Service, repo ListRepo, risk RiskProvider, ranker RiskRanker, ownerKeys []string) *Lister {
	if ownerKeys == nil {
		ownerKeys = DefaultOwnerTagKeys
	}
	return &Lister{svc: svc, repo: repo, risk: risk, ranker: ranker, ownerKeys: ownerKeys}
}

// Page reads one page of the list. Every row is explained by batched reads,
// never one read per row.
func (l *Lister) Page(ctx context.Context, req ListRequest) (Page, error) {
	f := req.Filter
	if f.Owner.Team != "" {
		cfg, err := l.svc.OwnerConfig(ctx)
		if err != nil {
			return Page{}, fmt.Errorf("Page: owner filter: %w", err)
		}
		f.Owner.Keys = cfg.Keys(l.ownerKeys)
		f.Owner.MatchKeys = cfg.Aliases.MatchKeys(f.Owner.Team)
	}
	if f.Running.State != RunningAny {
		gap := l.inventoryGap(ctx)
		if f.Running.State == RunningNo && gap != "" {
			return Page{}, fmt.Errorf("Page: %w", &RunningGapError{Gap: gap})
		}
		f.Running.NoMeasurable = gap == ""
	}
	var page Page
	var err error
	switch {
	case req.Rank != "":
		page, err = l.ranked(ctx, req, f)
	case req.Risk.Any():
		page, err = l.selected(ctx, req, f)
	default:
		page, err = l.keyset(ctx, f, req.Environment)
	}
	if err != nil {
		return Page{}, err
	}
	l.explain(ctx, &page, f.Term, req.Rank != "")
	l.markExcluded(ctx, &page)
	page.Items = groupBySource(page.Items)
	if req.Rank != "" || req.Risk.Any() {
		page = l.scoped(f, page)
	}
	return page, nil
}

// scoped hides from an account-limited caller what the estate-wide ranking
// would tell it about other accounts: the ranking is read across every
// account, so its size and whether it was cut say how many resources
// elsewhere have findings. Such a caller is always told the ranking may be
// cut, which is true of every ranking it is served and says nothing.
func (l *Lister) scoped(f Filter, page Page) Page {
	if len(f.AccountIn) > 0 {
		page.RankWindow, page.RankTruncated = 0, true
	}
	return page
}

// selected reads a page of the inventory narrowed to a finding selection's
// first rankWindow resources, saying when the selection was cut there.
func (l *Lister) selected(ctx context.Context, req ListRequest, f Filter) (Page, error) {
	ids, truncated, err := l.riskIDs(ctx, req.Risk, rankScopeOf(f))
	if err != nil {
		return Page{}, err
	}
	f.IDIn = intersectIDs(f.IDIn, ids)
	page := Page{Items: []ListedAsset{}}
	if len(f.IDIn) > 0 {
		if page, err = l.keyset(ctx, f, req.Environment); err != nil {
			return Page{}, err
		}
	}
	page.RankWindow, page.RankTruncated = len(ids), truncated
	return page, nil
}

// riskIDs is the id set of a finding selection: its first rankWindow
// resources, worst first, and whether more matched.
func (l *Lister) riskIDs(ctx context.Context, sel RiskSelect, scope RankScope) ([]string, bool, error) {
	ranked, err := l.rank(ctx, sel, scope, RankByRisk)
	if err != nil {
		return nil, false, err
	}
	truncated := len(ranked) > rankWindow
	ranked = ranked[:min(len(ranked), rankWindow)]
	return rankedIDs(ranked), truncated, nil
}

// rank reads the finding store's ranking for a selection and order, one past
// the window to know it was cut. A page and the next ask for the same
// ranking, so it is kept briefly (rankCache) rather than read per page.
func (l *Lister) rank(ctx context.Context, sel RiskSelect, scope RankScope, by RankedSort) ([]RankedRisk, error) {
	if l.ranker == nil {
		return nil, ErrRankUnavailable
	}
	if ranked, ok := l.ranks.get(sel, scope, by, l.svc.now()); ok {
		return ranked, nil
	}
	ranked, err := l.ranker.RankResources(ctx, sel, scope, by, rankWindow+1)
	if err != nil {
		return nil, fmt.Errorf("Page: rank: %w", err)
	}
	l.ranks.put(sel, scope, by, ranked, l.svc.now())
	return ranked, nil
}

// keyset reads a page in last-seen or name order. An environment or owner
// filter is applied to a bounded scan in that order, since only
// ClassifyEnvironment and ResolveOwnership decide them (postFilter).
func (l *Lister) keyset(ctx context.Context, f Filter, env Environment) (Page, error) {
	limit := pageLimit(f.Limit)
	if env == "" && f.Owner.Team == "" {
		rows, err := l.repo.List(ctx, f)
		if err != nil {
			return Page{}, fmt.Errorf("Page: %w", err)
		}
		page := Page{Items: listed(rows)}
		if len(rows) == limit {
			page.NextCursor = nextCursor(f, len(rows), rows[len(rows)-1])
		}
		return page, nil
	}
	rows, err := l.repo.ListScan(ctx, f, envScanRows)
	if err != nil {
		return Page{}, fmt.Errorf("Page: %w", err)
	}
	keep, err := l.postFilter(ctx, f, env, rows)
	if err != nil {
		return Page{}, fmt.Errorf("Page: %w", err)
	}
	var kept []Asset
	consumed := 0
	for i, a := range rows {
		if !keep(a) {
			continue
		}
		kept, consumed = append(kept, a), i+1
		if len(kept) == limit {
			break
		}
	}
	page := Page{Items: listed(kept)}
	switch {
	case len(kept) == limit:
		page.NextCursor = nextCursor(f, consumed, kept[len(kept)-1])
	case len(rows) == envScanRows:
		page.NextCursor, page.ScanPartial = nextCursor(f, len(rows), rows[len(rows)-1]), true
	}
	return page, nil
}

// ranked reads a page of a ranked order: the finding store's ranking,
// intersected with the inventory filters (which also re-apply liveness, so a
// finding on a deleted pod does not outrank live infrastructure), paged by
// offset.
func (l *Lister) ranked(ctx context.Context, req ListRequest, f Filter) (Page, error) {
	if inner, ok := decodeTailCursor(req.Rank, f.Cursor); ok {
		return l.tail(ctx, req, f, inner)
	}
	unfiltered := f
	offset := 0
	if f.Cursor != "" {
		var err error
		if offset, err = DecodeRankCursor(req.Rank, f.Cursor); err != nil {
			return Page{}, err
		}
	}
	ranked, err := l.rank(ctx, req.Risk, rankScopeOf(f), req.Rank)
	if err != nil {
		return Page{}, err
	}
	page := Page{RankTruncated: len(ranked) > rankWindow}
	ranked = ranked[:min(len(ranked), rankWindow)]
	page.RankWindow = len(ranked)
	if len(ranked) == 0 {
		return l.tailOr(ctx, req, unfiltered, page)
	}
	ids := make([]string, len(ranked))
	for i, rr := range ranked {
		ids[i] = rr.ResourceID
	}
	f.Cursor, f.Sort = "", SortLastSeen
	f.IDIn = intersectIDs(f.IDIn, ids)
	if len(f.IDIn) == 0 {
		return l.tailOr(ctx, req, unfiltered, page)
	}
	matching, _, err := l.repo.MatchingIDs(ctx, f, rankWindow)
	if err != nil {
		return Page{}, fmt.Errorf("Page: %w", err)
	}
	in := make(map[string]bool, len(matching))
	for _, id := range matching {
		in[id] = true
	}
	var ordered []RankedRisk
	for _, rr := range ranked {
		if in[rr.ResourceID] {
			ordered = append(ordered, rr)
		}
	}
	rows := map[string]Asset{}
	post := req.Environment != "" || f.Owner.Team != ""
	if post {
		if rows, err = l.rowsByID(ctx, rankedIDs(ordered)); err != nil {
			return Page{}, err
		}
		keep, err := l.postFilter(ctx, f, req.Environment, slices.Collect(maps.Values(rows)))
		if err != nil {
			return Page{}, fmt.Errorf("Page: %w", err)
		}
		ordered = slices.DeleteFunc(ordered, func(rr RankedRisk) bool {
			a, ok := rows[rr.ResourceID]
			return !ok || !keep(a)
		})
	}
	limit := pageLimit(f.Limit)
	end := min(offset+limit, len(ordered))
	if offset >= end {
		return l.tailOr(ctx, req, unfiltered, page)
	}
	window := ordered[offset:end]
	if !post {
		if rows, err = l.rowsByID(ctx, rankedIDs(window)); err != nil {
			return Page{}, err
		}
	}
	for _, rr := range window {
		if a, ok := rows[rr.ResourceID]; ok {
			page.Items = append(page.Items, ListedAsset{Asset: a, Risk: rr.AssetRisk, RiskKnown: true})
		}
	}
	switch {
	case end < len(ordered):
		page.NextCursor = EncodeRankCursor(req.Rank, end)
	case hasTail(req):
		return l.fillFromTail(ctx, req, unfiltered, page, limit)
	}
	return page, nil
}

func (l *Lister) rowsByID(ctx context.Context, ids []string) (map[string]Asset, error) {
	rows, err := l.repo.ByIDs(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("Page: hydrate: %w", err)
	}
	out := make(map[string]Asset, len(rows))
	for _, a := range rows {
		out[a.ID] = a
	}
	return out, nil
}

// postFilter is the part of f only Go decides, over rows the SQL predicates
// already narrowed: the classified environment and the resolved owner. An
// owner resolution that fails is an error, never "no match": the page would
// otherwise say the team owns nothing.
func (l *Lister) postFilter(ctx context.Context, f Filter, env Environment, rows []Asset) (func(Asset) bool, error) {
	var owners map[string]Ownership
	if f.Owner.Team != "" {
		var err error
		if owners, err = l.svc.ResolveOwners(ctx, rows, l.ownerKeys); err != nil {
			return nil, fmt.Errorf("owner filter: %w", err)
		}
	}
	match := f.Owner.matchKeys()
	return func(a Asset) bool {
		if env != "" && ClassifyEnvironment(a).Env != env {
			return false
		}
		if f.Owner.Team != "" {
			o, ok := owners[a.ID]
			return ok && OwnerMatches(o.Team, match)
		}
		return true
	}, nil
}

// inventoryGap is the workload inventory's gap, "" when it is complete. An
// unreadable inventory is a gap: nothing can then be shown as not running.
func (l *Lister) inventoryGap(ctx context.Context) string {
	inv, err := l.svc.WorkloadInventory(ctx)
	if err != nil {
		return "the workload inventory could not be read"
	}
	return inv.Gap()
}

// nextCursor resumes f after its page: past last, or, for the stored-risk
// order, which pages by offset, past the consumed rows the read returned.
func nextCursor(f Filter, consumed int, last Asset) string {
	if f.Sort == SortStoredRisk {
		offset, err := decodeOffsetCursor(f.Cursor)
		if err != nil || offset+consumed > MaxStoredRiskOffset {
			return "" // the tail ends at its depth bound: no cursor that would be refused
		}
		return strconv.Itoa(offset + consumed)
	}
	return cursorFor(f.Sort, last)
}

func cursorFor(sort ListSort, a Asset) string {
	if sort == SortName {
		return EncodeNameCursor(a)
	}
	return EncodeCursor(a)
}

func listed(rows []Asset) []ListedAsset {
	out := make([]ListedAsset, len(rows))
	for i, a := range rows {
		out[i] = ListedAsset{Asset: a}
	}
	return out
}

func rankedIDs(rs []RankedRisk) []string {
	ids := make([]string, len(rs))
	for i, rr := range rs {
		ids[i] = rr.ResourceID
	}
	return ids
}

// intersectIDs narrows ids by an existing restriction; none means no
// restriction, so ids stand.
func intersectIDs(have, ids []string) []string {
	if len(have) == 0 {
		return ids
	}
	keep := make(map[string]bool, len(have))
	for _, id := range have {
		keep[id] = true
	}
	return slices.DeleteFunc(slices.Clone(ids), func(id string) bool { return !keep[id] })
}
