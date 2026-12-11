package runtimeevent

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Summaries reads the stored samples. *CHRepo implements it.
type Summaries interface {
	ForAsset(ctx context.Context, assetID string, since time.Time) (SummaryPage, error)
	ForPod(ctx context.Context, podAssetID, ownerAssetID, namespace, pod string, since time.Time) (SummaryPage, error)
	Unmatched(ctx context.Context, cluster string, since time.Time) (SummaryPage, error)
}

// AssetGetter finds one asset by id. asset.Service implements it.
type AssetGetter interface {
	Get(ctx context.Context, id string) (asset.Asset, error)
}

// Expectations reads the expected marks on a set of assets for a set of rules.
// *ExpectationPGRepo implements it.
type Expectations interface {
	ForAssets(ctx context.Context, assetIDs []string, rules []RuleKey) ([]Expectation, error)
}

// Reader answers what the sensors reported for an asset over Retention.
type Reader struct {
	store   Summaries
	assets  AssetGetter
	expects Expectations // nil => expected marks unknown
	impact  ImpactReader // nil => pages carry no impact
	now     func() time.Time
}

func NewReader(store Summaries, assets AssetGetter) *Reader {
	return &Reader{store: store, assets: assets, now: time.Now}
}

// WithExpectations wires the expected-mark read. Without it every page reports
// ExpectationsKnown=false.
func (r *Reader) WithExpectations(e Expectations) *Reader {
	r.expects = e
	return r
}

// windowStart is where every read begins: the start of the oldest of the 168
// UTC hour buckets that end with the current hour. All readers and the
// summaries' active hours and days agree on it.
func windowStart(now time.Time) time.Time {
	return now.UTC().Truncate(time.Hour).Add(-(Retention - time.Hour))
}

// ForAsset summarises the asset's events per (source, rule). A pod finds the
// events stored against its owner workload as well as its own, narrowed to this
// pod by name, because ingest attaches an event to the owner whenever the owner
// is in the inventory.
//
// Each rule carries the expected mark set on the asset, or on its owner for a
// pod, and rules a person confirmed expected come after all others.
// MarkAssetID is the asset a mark set from this page belongs on: the asset
// itself, or for a pod the owner workload when that is in the inventory.
func (r *Reader) ForAsset(ctx context.Context, a asset.Asset) (SummaryPage, error) {
	since := windowStart(r.now())
	if a.Type != "k8s_pod" {
		out, err := r.store.ForAsset(ctx, a.ID, since)
		if err != nil {
			return SummaryPage{}, fmt.Errorf("ForAsset: %w", err)
		}
		out.MarkAssetID = a.ID
		return r.withImpact(ctx, r.withExpectations(ctx, out, a.ID), a), nil
	}
	owner, ok := checks.WorkloadOwnerID(a)
	if !ok {
		owner = a.ID
	}
	out, err := r.store.ForPod(ctx, a.ID, owner, a.Metadata["namespace"], a.Name, since)
	if err != nil {
		return SummaryPage{}, fmt.Errorf("ForAsset: %w", err)
	}
	out.MarkAssetID = r.markTarget(ctx, a, owner)
	return r.withImpact(ctx, r.withExpectations(ctx, out, a.ID, owner), a), nil
}

// withImpact joins what the graph holds about the page's samples: their
// images' findings and the asset's internet exposure. A page with no rules
// has nothing to join.
func (r *Reader) withImpact(ctx context.Context, page SummaryPage, a asset.Asset) SummaryPage {
	if r.impact == nil || len(page.Rules) == 0 {
		return page
	}
	imp := r.impact.RuntimeImpact(ctx, a, page.Rules)
	page.Impact = &imp
	return page
}

// markTarget is the owner workload when the pod has one that is in the
// inventory, else the pod.
func (r *Reader) markTarget(ctx context.Context, pod asset.Asset, owner string) string {
	if owner == pod.ID || r.assets == nil {
		return pod.ID
	}
	if _, err := r.assets.Get(ctx, owner); err != nil {
		return pod.ID
	}
	return owner
}

// withExpectations attaches marks to the page. assetIDs are the assets a mark
// may sit on, the asset itself first. Of the marks on one rule, one that counts
// (confirmed and not lapsed) wins over any that does not, so an agent's
// proposal on a pod never hides its workload's confirmed mark; otherwise the
// asset's own mark wins over its owner's. Only the page's rules are read. A
// failed read leaves the page without marks and ExpectationsKnown false.
func (r *Reader) withExpectations(ctx context.Context, page SummaryPage, assetIDs ...string) SummaryPage {
	if r.expects == nil {
		return page
	}
	rules := make([]RuleKey, len(page.Rules))
	for i, s := range page.Rules {
		rules[i] = RuleKey{s.Source, s.Rule}
	}
	marks, err := r.expects.ForAssets(ctx, slices.Compact(slices.Clone(assetIDs)), rules)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("asset_id", assetIDs[0]).Msg("runtimeevent: expected marks read failed; expectations_known=false")
		return page
	}
	now := r.now()
	best := make(map[RuleKey]Expectation, len(marks))
	for _, m := range marks {
		m.Lapsed = !now.Before(m.ExpiresAt)
		k := RuleKey{m.Source, m.Rule}
		cur, ok := best[k]
		switch {
		case !ok,
			m.Counts() != cur.Counts() && m.Counts(),
			m.Counts() == cur.Counts() && slices.Index(assetIDs, m.AssetID) < slices.Index(assetIDs, cur.AssetID):
			best[k] = m
		}
	}
	for i := range page.Rules {
		if m, ok := best[RuleKey{page.Rules[i].Source, page.Rules[i].Rule}]; ok {
			page.Rules[i].Expected = &m
		}
	}
	slices.SortStableFunc(page.Rules, func(a, b RuleSummary) int {
		return boolRank(a.Expected != nil && a.Expected.Counts()) - boolRank(b.Expected != nil && b.Expected.Counts())
	})
	page.ExpectationsKnown = true
	return page
}

func boolRank(b bool) int {
	if b {
		return 1
	}
	return 0
}

// ForAssetID is ForAsset for an asset named by id; an unknown id is
// asset.ErrNotFound.
func (r *Reader) ForAssetID(ctx context.Context, id string) (SummaryPage, error) {
	a, err := r.assets.Get(ctx, id)
	if err != nil {
		return SummaryPage{}, fmt.Errorf("ForAssetID: %w", err)
	}
	return r.ForAsset(ctx, a)
}

// Unmatched summarises the cluster's events that matched no asset over Retention.
func (r *Reader) Unmatched(ctx context.Context, cluster string) (SummaryPage, error) {
	out, err := r.store.Unmatched(ctx, cluster, windowStart(r.now()))
	if err != nil {
		return SummaryPage{}, fmt.Errorf("Unmatched: %w", err)
	}
	return out, nil
}
