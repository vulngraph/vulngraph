package runtimeevent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
)

var expectNow = time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

func TestNewExpectation_Normalize(t *testing.T) {
	ok := NewExpectation{AssetID: "a", Source: SourceFalco, Rule: "Terminal shell in container", Reason: "  release job  "}
	tests := []struct {
		name   string
		mutate func(*NewExpectation)
		want   error
	}{
		{"valid, reason trimmed", func(*NewExpectation) {}, nil},
		{"tetragon is a source", func(n *NewExpectation) { n.Source = SourceTetragon }, nil},
		{"unknown source", func(n *NewExpectation) { n.Source = "crowdstrike" }, ErrInvalidSource},
		{"empty source", func(n *NewExpectation) { n.Source = "" }, ErrInvalidSource},
		{"empty rule", func(n *NewExpectation) { n.Rule = "" }, ErrInvalidRule},
		{"rule at 200 bytes", func(n *NewExpectation) { n.Rule = strings.Repeat("r", 200) }, nil},
		{"rule over 200 bytes", func(n *NewExpectation) { n.Rule = strings.Repeat("r", 201) }, ErrInvalidRule},
		{"rule with NUL", func(n *NewExpectation) { n.Rule = "a\x00b" }, ErrInvalidRule},
		{"rule not UTF-8", func(n *NewExpectation) { n.Rule = "a\xffb" }, ErrInvalidRule},
		{"blank reason", func(n *NewExpectation) { n.Reason = " \n\t " }, ErrInvalidReason},
		{"reason at 500 characters", func(n *NewExpectation) { n.Reason = strings.Repeat("é", 500) }, nil},
		{"reason over 500 characters", func(n *NewExpectation) { n.Reason = strings.Repeat("é", 501) }, ErrInvalidReason},
		{"reason with NUL", func(n *NewExpectation) { n.Reason = "a\x00" }, ErrInvalidReason},
		{"reason not UTF-8", func(n *NewExpectation) { n.Reason = "\xc3\x28" }, ErrInvalidReason},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			in := ok
			tt.mutate(&in)
			got, err := in.normalize()
			if tt.want != nil {
				require.ErrorIs(t, err, tt.want)
				return
			}
			require.NoError(t, err)
			require.Equal(t, strings.TrimSpace(in.Reason), got.Reason)
		})
	}
}

func TestValidateExpiry(t *testing.T) {
	day := 24 * time.Hour
	tests := []struct {
		name   string
		at     time.Time
		agent  bool
		wanted error
	}{
		{"missing", time.Time{}, false, ErrExpiryMissing},
		{"now", expectNow, false, ErrExpiryInPast},
		{"past", expectNow.Add(-time.Hour), false, ErrExpiryInPast},
		{"person, 30 days", expectNow.Add(30 * day), false, nil},
		{"person, 365 days", expectNow.Add(365 * day), false, nil},
		{"person, 365 days plus the picker's grace", expectNow.Add(366 * day), false, nil},
		{"person, over a year", expectNow.Add(367 * day), false, ErrExpiryTooFar},
		{"agent, 30 days", expectNow.Add(30 * day), true, nil},
		{"agent, 31 days is inside the grace", expectNow.Add(31 * day), true, nil},
		{"agent, 32 days", expectNow.Add(32 * day), true, ErrAgentExpiryTooFar},
		{"agent, over a year reports the general cap", expectNow.Add(400 * day), true, ErrExpiryTooFar},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateExpiry(expectNow, tt.at, tt.agent)
			if tt.wanted == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, tt.wanted)
		})
	}
}

func TestActiveDays(t *testing.T) {
	d := func(day, hour int) time.Time { return time.Date(2026, 12, day, hour, 0, 0, 0, time.UTC) }
	tests := []struct {
		name  string
		hours []time.Time
		want  int
	}{
		{"none", nil, 0},
		{"one hour", []time.Time{d(8, 3)}, 1},
		{"several hours on one day", []time.Time{d(8, 0), d(8, 12), d(8, 23)}, 1},
		{"hours straddling midnight are two days", []time.Time{d(7, 23), d(8, 0)}, 2},
		{"four days", []time.Time{d(2, 9), d(2, 10), d(4, 9), d(6, 9), d(8, 9)}, 4},
		{"a zone offset does not move the UTC day", []time.Time{d(8, 0).In(time.FixedZone("x", -5*3600))}, 1},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, activeDays(tt.hours))
			require.Equal(t, tt.want, RuleSummary{ActiveHourStarts: tt.hours}.ActiveDays())
		})
	}
}

func TestExpectation_Counts(t *testing.T) {
	require.True(t, Expectation{Status: StatusConfirmed}.Counts())
	require.False(t, Expectation{Status: StatusConfirmed, Lapsed: true}.Counts(), "a lapsed mark is not expected")
	require.False(t, Expectation{Status: StatusProposed}.Counts(), "a proposed mark is a suggestion")
}

type expectKey struct{ asset, source, rule string }

// fakeExpectRepo mirrors the Postgres repo: a new revision on every write, the
// per-asset cap, the lapsed-proposal prune and the confirmed-mark guard.
type fakeExpectRepo struct {
	mu   sync.Mutex
	rows map[expectKey]Expectation
	err  error
	n    int
}

func newFakeExpectRepo() *fakeExpectRepo { return &fakeExpectRepo{rows: map[expectKey]Expectation{}} }

func (f *fakeExpectRepo) nextRevision() string {
	f.n++
	return fmt.Sprintf("00000000-0000-4000-8000-%012d", f.n)
}

func (f *fakeExpectRepo) Put(_ context.Context, e Expectation, now time.Time) (Expectation, *Expectation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return Expectation{}, nil, f.err
	}
	for k, m := range f.rows {
		if k.asset == e.AssetID && m.Status == StatusProposed && m.ExpiresAt.Before(now.Add(-ProposalRetention)) {
			delete(f.rows, k)
		}
	}
	k := expectKey{e.AssetID, e.Source, e.Rule}
	cur, had := f.rows[k]
	others := 0
	for rk := range f.rows {
		if rk.asset == e.AssetID && rk != k {
			others++
		}
	}
	if !had && others >= MaxMarksPerAsset {
		return Expectation{}, nil, ErrTooManyMarks
	}
	if had && e.Status == StatusProposed && cur.Status == StatusConfirmed && now.Before(cur.ExpiresAt) {
		return Expectation{}, nil, ErrConfirmedMarkExists
	}
	e.Revision = f.nextRevision()
	f.rows[k] = e
	if had {
		return e, &cur, nil
	}
	return e, nil, nil
}

func (f *fakeExpectRepo) ForAssets(_ context.Context, ids []string, _ []RuleKey) ([]Expectation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	var out []Expectation
	for _, e := range f.rows {
		for _, id := range ids {
			if e.AssetID == id {
				out = append(out, e)
			}
		}
	}
	return out, nil
}

func (f *fakeExpectRepo) whyNoRow(k MarkKey) error {
	cur, ok := f.rows[expectKey{k.AssetID, k.Source, k.Rule}]
	switch {
	case !ok:
		return ErrExpectationNotFound
	case cur.Revision != k.Revision:
		return ErrStaleRevision
	}
	return ErrExpectationNotFound
}

func (f *fakeExpectRepo) Confirm(_ context.Context, k MarkKey, by string, now time.Time) (Expectation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rk := expectKey{k.AssetID, k.Source, k.Rule}
	e, ok := f.rows[rk]
	if ok && e.Revision == k.Revision && e.Status == StatusConfirmed && now.Before(e.ExpiresAt) {
		return e, nil
	}
	if !ok || e.Revision != k.Revision || e.Status != StatusProposed || !now.Before(e.ExpiresAt) {
		return Expectation{}, f.whyNoRow(k)
	}
	e.Status, e.ConfirmedBy, e.ConfirmedAt, e.Revision = StatusConfirmed, by, now, f.nextRevision()
	f.rows[rk] = e
	return e, nil
}

func (f *fakeExpectRepo) Remove(_ context.Context, k MarkKey) (Expectation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rk := expectKey{k.AssetID, k.Source, k.Rule}
	e, ok := f.rows[rk]
	if !ok || e.Revision != k.Revision {
		return Expectation{}, f.whyNoRow(k)
	}
	delete(f.rows, rk)
	return e, nil
}

func (f *fakeExpectRepo) only(assetID, source, rule string) Expectation {
	return f.rows[expectKey{assetID, source, rule}]
}

// fakeObserver says a rule was seen unless it is listed as unseen or fails.
type fakeObserver struct {
	unseen map[string]bool
	err    error
	since  time.Time
}

func (f *fakeObserver) RuleSeen(_ context.Context, _, _, rule string, since time.Time) (bool, error) {
	f.since = since
	return !f.unseen[rule], f.err
}

type expectRig struct {
	svc      *ExpectService
	repo     *fakeExpectRepo
	audit    *fakeAudit
	observed *fakeObserver
	assets   *fakeAssets
}

const workloadID = "prod/deployment/shop/web"

func newExpectRig() *expectRig {
	repo, audit, observed := newFakeExpectRepo(), &fakeAudit{}, &fakeObserver{unseen: map[string]bool{}}
	ownedPod := podAsset("prod", "shop", "web-1", "Deployment", "web")
	barePod := podAsset("prod", "shop", "solo", "", "")
	assets := &fakeAssets{assets: map[string]asset.Asset{
		workloadID:  {ID: workloadID, Type: "k8s_deployment"},
		ownedPod.ID: ownedPod, barePod.ID: barePod,
	}}
	svc := NewExpectService(repo, assets, observed, audit)
	svc.now = func() time.Time { return expectNow }
	return &expectRig{svc: svc, repo: repo, audit: audit, observed: observed, assets: assets}
}

func apiKeyCtx() context.Context {
	return auth.ContextWithAPIKey(context.Background(), auth.APIKeyRecord{ID: "k1", UserID: "u1", Scope: "admin"})
}

func newMark(days int) NewExpectation {
	return NewExpectation{
		AssetID: workloadID, Source: SourceFalco, Rule: "Terminal shell in container",
		Reason: "release job", SetBy: "admin@x.example", ExpiresAt: expectNow.Add(time.Duration(days) * 24 * time.Hour),
	}
}

func keyOf(e Expectation) MarkKey {
	return MarkKey{AssetID: e.AssetID, Source: e.Source, Rule: e.Rule, Revision: e.Revision}
}

func TestExpectService_Set(t *testing.T) {
	ctx := context.Background()

	t.Run("a person's mark is confirmed and audited with its reason", func(t *testing.T) {
		r := newExpectRig()
		got, err := r.svc.Set(ctx, newMark(30))
		require.NoError(t, err)
		require.Equal(t, StatusConfirmed, got.Status)
		require.Equal(t, AuthorPerson, got.AuthorKind)
		require.Equal(t, "admin@x.example", got.ConfirmedBy)
		require.NotEmpty(t, got.Revision)
		require.Len(t, r.audit.rows, 1)
		require.Equal(t, AuditActionExpectedSet, r.audit.rows[0].action)
		require.Equal(t, workloadID, r.audit.rows[0].targetID)
		require.Equal(t, StatusConfirmed, r.audit.rows[0].details["status"])
		require.Equal(t, "release job", r.audit.rows[0].details["reason"])
		require.NotContains(t, r.audit.rows[0].details, "replaced_status", "nothing was replaced")
	})

	t.Run("replacing a mark audits what it replaced", func(t *testing.T) {
		r := newExpectRig()
		in := newMark(10)
		in.Agent, in.SetBy = true, "mcp:bot@x.example"
		_, err := r.svc.Set(ctx, in)
		require.NoError(t, err)
		_, err = r.svc.Set(ctx, newMark(20))
		require.NoError(t, err)
		d := r.audit.rows[1].details
		require.Equal(t, StatusProposed, d["replaced_status"])
		require.Equal(t, AuthorAgent, d["replaced_author_kind"])
		require.Equal(t, "mcp:bot@x.example", d["replaced_set_by"])
	})

	t.Run("a person may last a year", func(t *testing.T) {
		_, err := newExpectRig().svc.Set(ctx, newMark(365))
		require.NoError(t, err)
	})

	t.Run("a person past a year is refused", func(t *testing.T) {
		_, err := newExpectRig().svc.Set(ctx, newMark(400))
		require.ErrorIs(t, err, ErrExpiryTooFar)
	})

	t.Run("a flagged agent's mark is proposed", func(t *testing.T) {
		r := newExpectRig()
		in := newMark(30)
		in.Agent = true
		got, err := r.svc.Set(ctx, in)
		require.NoError(t, err)
		require.Equal(t, StatusProposed, got.Status)
		require.Equal(t, AuthorAgent, got.AuthorKind)
		require.Empty(t, got.ConfirmedBy)
		require.True(t, got.ConfirmedAt.IsZero())
		require.False(t, got.Counts())
		require.Equal(t, windowStart(expectNow), r.observed.since, "the rule is looked for in the read window")
	})

	t.Run("any request on an API key is an agent's", func(t *testing.T) {
		r := newExpectRig()
		got, err := r.svc.Set(apiKeyCtx(), newMark(10))
		require.NoError(t, err)
		require.Equal(t, StatusProposed, got.Status)
		_, err = r.svc.Set(apiKeyCtx(), newMark(90))
		require.ErrorIs(t, err, ErrAgentExpiryTooFar)
	})

	t.Run("an agent cannot replace a person's live mark", func(t *testing.T) {
		r := newExpectRig()
		_, err := r.svc.Set(ctx, newMark(30))
		require.NoError(t, err)
		in := newMark(10)
		in.Agent = true
		_, err = r.svc.Set(ctx, in)
		require.ErrorIs(t, err, ErrConfirmedMarkExists)
		stored := r.repo.only(in.AssetID, in.Source, in.Rule)
		require.Equal(t, StatusConfirmed, stored.Status)
		require.Len(t, r.audit.rows, 1, "a refused set is not audited as a change")
	})

	t.Run("an agent may replace a lapsed confirmed mark", func(t *testing.T) {
		r := newExpectRig()
		_, err := r.svc.Set(ctx, newMark(1))
		require.NoError(t, err)
		r.svc.now = func() time.Time { return expectNow.Add(2 * 24 * time.Hour) }
		in := newMark(12)
		in.ExpiresAt = expectNow.Add(14 * 24 * time.Hour)
		in.Agent = true
		got, err := r.svc.Set(ctx, in)
		require.NoError(t, err)
		require.Equal(t, StatusProposed, got.Status)
	})

	t.Run("a person's mark replaces a proposed one", func(t *testing.T) {
		r := newExpectRig()
		in := newMark(10)
		in.Agent = true
		_, err := r.svc.Set(ctx, in)
		require.NoError(t, err)
		edited := newMark(20)
		edited.Reason = "the person's own words"
		edited.SetBy = "boss@x.example"
		got, err := r.svc.Set(ctx, edited)
		require.NoError(t, err)
		require.Equal(t, StatusConfirmed, got.Status)
		require.Equal(t, AuthorPerson, got.AuthorKind, "the agent is no longer the author")
		require.Equal(t, "the person's own words", got.Reason)
		require.Equal(t, "boss@x.example", got.SetBy)
		require.Equal(t, "boss@x.example", got.ConfirmedBy)
		require.Equal(t, edited.ExpiresAt, got.ExpiresAt)
		require.Len(t, r.repo.rows, 1)
	})

	t.Run("the asset must exist", func(t *testing.T) {
		r := newExpectRig()
		in := newMark(30)
		in.AssetID = "prod/deployment/shop/missing"
		_, err := r.svc.Set(ctx, in)
		require.ErrorIs(t, err, asset.ErrNotFound)
		require.Empty(t, r.repo.rows)
		require.Empty(t, r.audit.rows)
	})

	t.Run("an asset id no asset can have is not found, never storage's problem", func(t *testing.T) {
		for _, id := range []string{"", "  ", "a\x00b", "a\xffb", strings.Repeat("x", 513)} {
			r := newExpectRig()
			in := newMark(30)
			in.AssetID = id
			_, err := r.svc.Set(ctx, in)
			require.ErrorIs(t, err, asset.ErrNotFound)
			require.Zero(t, r.assets.calls, "refused before any lookup")
		}
	})

	t.Run("invalid input is refused before storage", func(t *testing.T) {
		r := newExpectRig()
		in := newMark(30)
		in.Source = "other"
		_, err := r.svc.Set(ctx, in)
		require.ErrorIs(t, err, ErrInvalidSource)
		in = newMark(30)
		in.ExpiresAt = time.Time{}
		_, err = r.svc.Set(ctx, in)
		require.ErrorIs(t, err, ErrExpiryMissing)
		require.Empty(t, r.repo.rows)
	})

	t.Run("a storage failure is returned and not audited", func(t *testing.T) {
		r := newExpectRig()
		r.repo.err = errors.New("db down")
		_, err := r.svc.Set(ctx, newMark(30))
		require.Error(t, err)
		require.Empty(t, r.audit.rows)
	})
}

func TestExpectService_AgentLimits(t *testing.T) {
	ctx := context.Background()
	agent := func(in NewExpectation) NewExpectation { in.Agent = true; return in }
	pod := podAsset("prod", "shop", "web-1", "Deployment", "web")

	t.Run("an agent cannot mark a pod that belongs to a workload", func(t *testing.T) {
		r := newExpectRig()
		in := agent(newMark(10))
		in.AssetID = pod.ID
		_, err := r.svc.Set(ctx, in)
		require.ErrorIs(t, err, ErrPodHasOwner)
		var po *PodOwnerError
		require.ErrorAs(t, err, &po)
		require.Equal(t, workloadID, po.Owner)
		require.Empty(t, r.repo.rows)
	})

	t.Run("an agent may mark a pod whose owner is not in the inventory, or a bare pod", func(t *testing.T) {
		r := newExpectRig()
		delete(r.assets.assets, workloadID)
		in := agent(newMark(10))
		in.AssetID = pod.ID
		_, err := r.svc.Set(ctx, in)
		require.NoError(t, err)
		in.AssetID = podAsset("prod", "shop", "solo", "", "").ID
		_, err = r.svc.Set(ctx, in)
		require.NoError(t, err)
	})

	t.Run("a person may still mark the pod itself", func(t *testing.T) {
		r := newExpectRig()
		in := newMark(10)
		in.AssetID = pod.ID
		_, err := r.svc.Set(ctx, in)
		require.NoError(t, err)
	})

	t.Run("an agent's rule must have events on the asset", func(t *testing.T) {
		r := newExpectRig()
		r.observed.unseen["Terminal shell in container"] = true
		_, err := r.svc.Set(ctx, agent(newMark(10)))
		require.ErrorIs(t, err, ErrRuleNotObserved)
		require.Empty(t, r.repo.rows)
		_, err = r.svc.Set(ctx, newMark(10))
		require.NoError(t, err, "a person may mark a rule before any event arrives")
	})

	t.Run("a failed event lookup is an error, not an unobserved rule", func(t *testing.T) {
		r := newExpectRig()
		r.observed.err = errors.New("clickhouse down")
		_, err := r.svc.Set(ctx, agent(newMark(10)))
		require.Error(t, err)
		require.NotErrorIs(t, err, ErrRuleNotObserved)
		require.Empty(t, r.repo.rows)
	})

	t.Run("an asset holds at most 200 marks, replacing one is not adding", func(t *testing.T) {
		r := newExpectRig()
		for i := range MaxMarksPerAsset {
			in := newMark(10)
			in.Rule = fmt.Sprintf("rule %d", i)
			_, err := r.svc.Set(ctx, in)
			require.NoError(t, err)
		}
		over := newMark(10)
		over.Rule = "one too many"
		_, err := r.svc.Set(ctx, over)
		require.ErrorIs(t, err, ErrTooManyMarks)
		again := newMark(20)
		again.Rule = "rule 7"
		_, err = r.svc.Set(ctx, again)
		require.NoError(t, err)
		require.Len(t, r.repo.rows, MaxMarksPerAsset)
	})

	t.Run("a write drops proposals that lapsed over 30 days ago and keeps confirmed marks", func(t *testing.T) {
		r := newExpectRig()
		old := agent(newMark(5))
		old.Rule = "old proposal"
		_, err := r.svc.Set(ctx, old)
		require.NoError(t, err)
		kept := newMark(5)
		kept.Rule = "old confirmed"
		_, err = r.svc.Set(ctx, kept)
		require.NoError(t, err)
		r.svc.now = func() time.Time { return expectNow.Add(36 * 24 * time.Hour) }
		later := newMark(5)
		later.ExpiresAt = expectNow.Add(40 * 24 * time.Hour)
		_, err = r.svc.Set(ctx, later)
		require.NoError(t, err)
		require.Empty(t, r.repo.only(workloadID, SourceFalco, "old proposal").AssetID)
		require.NotEmpty(t, r.repo.only(workloadID, SourceFalco, "old confirmed").AssetID)
	})
}

func TestExpectService_Confirm(t *testing.T) {
	ctx := context.Background()
	in := newMark(10)
	in.Agent = true

	t.Run("a person confirms the proposal they read, without extending it", func(t *testing.T) {
		r := newExpectRig()
		proposed, err := r.svc.Set(ctx, in)
		require.NoError(t, err)
		got, err := r.svc.Confirm(ctx, keyOf(proposed), "boss@x.example")
		require.NoError(t, err)
		require.Equal(t, StatusConfirmed, got.Status)
		require.Equal(t, AuthorAgent, got.AuthorKind, "who wrote it does not change")
		require.Equal(t, "boss@x.example", got.ConfirmedBy)
		require.True(t, proposed.ExpiresAt.Equal(got.ExpiresAt))
		last := r.audit.rows[len(r.audit.rows)-1]
		require.Equal(t, AuditActionExpectedConfirm, last.action)
		require.Equal(t, proposed.Revision, last.details["confirmed_revision"])
		require.Equal(t, "release job", last.details["reason"])
	})

	t.Run("a proposal replaced after it was read is not confirmed", func(t *testing.T) {
		r := newExpectRig()
		a, err := r.svc.Set(ctx, in)
		require.NoError(t, err)
		b := in
		b.Reason, b.ExpiresAt = "something else entirely", expectNow.Add(29*24*time.Hour)
		_, err = r.svc.Set(ctx, b)
		require.NoError(t, err)
		_, err = r.svc.Confirm(ctx, keyOf(a), "boss@x.example")
		require.ErrorIs(t, err, ErrStaleRevision)
		stored := r.repo.only(in.AssetID, in.Source, in.Rule)
		require.Equal(t, StatusProposed, stored.Status, "nothing was confirmed")
		require.Empty(t, stored.ConfirmedBy)
		require.Len(t, r.audit.rows, 2, "a refused confirm is not audited as one")
	})

	t.Run("confirming a mark already confirmed at the revision read changes and audits nothing", func(t *testing.T) {
		r := newExpectRig()
		set, err := r.svc.Set(ctx, newMark(10))
		require.NoError(t, err)
		got, err := r.svc.Confirm(ctx, keyOf(set), "boss@x.example")
		require.NoError(t, err)
		require.Equal(t, set.Revision, got.Revision)
		require.Equal(t, "admin@x.example", got.ConfirmedBy)
		require.Len(t, r.audit.rows, 1)
	})

	t.Run("an API key cannot confirm", func(t *testing.T) {
		r := newExpectRig()
		p, err := r.svc.Set(ctx, in)
		require.NoError(t, err)
		_, err = r.svc.Confirm(apiKeyCtx(), keyOf(p), "x")
		require.ErrorIs(t, err, ErrNeedsPerson)
	})

	t.Run("a lapsed proposal cannot be confirmed", func(t *testing.T) {
		r := newExpectRig()
		p, err := r.svc.Set(ctx, in)
		require.NoError(t, err)
		r.svc.now = func() time.Time { return expectNow.Add(11 * 24 * time.Hour) }
		_, err = r.svc.Confirm(ctx, keyOf(p), "boss@x.example")
		require.ErrorIs(t, err, ErrExpectationNotFound)
	})

	t.Run("no mark is not found", func(t *testing.T) {
		k := MarkKey{AssetID: in.AssetID, Source: in.Source, Rule: in.Rule, Revision: "00000000-0000-4000-8000-000000000001"}
		_, err := newExpectRig().svc.Confirm(ctx, k, "x")
		require.ErrorIs(t, err, ErrExpectationNotFound)
	})

	t.Run("a bad key, revision or asset id is invalid, never storage's problem", func(t *testing.T) {
		good := MarkKey{AssetID: in.AssetID, Source: in.Source, Rule: in.Rule, Revision: "00000000-0000-4000-8000-000000000001"}
		for name, tc := range map[string]struct {
			mutate func(*MarkKey)
			want   error
		}{
			"source":          {func(k *MarkKey) { k.Source = "nope" }, ErrInvalidSource},
			"rule":            {func(k *MarkKey) { k.Rule = "a\x00" }, ErrInvalidRule},
			"no revision":     {func(k *MarkKey) { k.Revision = "" }, ErrInvalidRevision},
			"revision shape":  {func(k *MarkKey) { k.Revision = "not-a-uuid" }, ErrInvalidRevision},
			"revision braces": {func(k *MarkKey) { k.Revision = "{" + k.Revision + "}" }, ErrInvalidRevision},
			"asset NUL":       {func(k *MarkKey) { k.AssetID = "a\x00b" }, asset.ErrNotFound},
			"asset UTF-8":     {func(k *MarkKey) { k.AssetID = "a\xffb" }, asset.ErrNotFound},
			"asset empty":     {func(k *MarkKey) { k.AssetID = " " }, asset.ErrNotFound},
		} {
			t.Run(name, func(t *testing.T) {
				k := good
				tc.mutate(&k)
				_, err := newExpectRig().svc.Confirm(ctx, k, "x")
				require.ErrorIs(t, err, tc.want)
				require.ErrorIs(t, newExpectRig().svc.Clear(ctx, k), tc.want)
			})
		}
	})
}

func TestExpectService_Clear(t *testing.T) {
	ctx := context.Background()
	in := newMark(10)

	t.Run("a person clears the mark they read and the audit row describes it", func(t *testing.T) {
		r := newExpectRig()
		saved, err := r.svc.Set(ctx, in)
		require.NoError(t, err)
		require.NoError(t, r.svc.Clear(ctx, keyOf(saved)))
		require.Empty(t, r.repo.rows)
		last := r.audit.rows[len(r.audit.rows)-1]
		require.Equal(t, AuditActionExpectedClear, last.action)
		require.Equal(t, "release job", last.details["reason"])
		require.Equal(t, saved.Revision, last.details["revision"])
		require.Equal(t, "admin@x.example", last.details["set_by"])
	})

	t.Run("a mark replaced after it was read is not cleared", func(t *testing.T) {
		r := newExpectRig()
		a, err := r.svc.Set(ctx, in)
		require.NoError(t, err)
		other := in
		other.Reason = "a different reason"
		_, err = r.svc.Set(ctx, other)
		require.NoError(t, err)
		require.ErrorIs(t, r.svc.Clear(ctx, keyOf(a)), ErrStaleRevision)
		require.Len(t, r.repo.rows, 1)
		require.Len(t, r.audit.rows, 2)
	})

	t.Run("an API key cannot clear", func(t *testing.T) {
		r := newExpectRig()
		saved, err := r.svc.Set(ctx, in)
		require.NoError(t, err)
		require.ErrorIs(t, r.svc.Clear(apiKeyCtx(), keyOf(saved)), ErrNeedsPerson)
		require.Len(t, r.repo.rows, 1)
	})

	t.Run("no mark is not found and not audited", func(t *testing.T) {
		r := newExpectRig()
		k := MarkKey{AssetID: in.AssetID, Source: in.Source, Rule: in.Rule, Revision: "00000000-0000-4000-8000-000000000001"}
		require.ErrorIs(t, r.svc.Clear(ctx, k), ErrExpectationNotFound)
		require.Empty(t, r.audit.rows)
	})
}
