package runtimeevent

import (
	"context"
	"errors"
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
		{"unknown source", func(n *NewExpectation) { n.Source = "sysdig" }, ErrInvalidSource},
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

type fakeExpectRepo struct {
	mu   sync.Mutex
	rows map[expectKey]Expectation
	err  error
}

func newFakeExpectRepo() *fakeExpectRepo { return &fakeExpectRepo{rows: map[expectKey]Expectation{}} }

func (f *fakeExpectRepo) Put(_ context.Context, e Expectation, now time.Time) (Expectation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return Expectation{}, f.err
	}
	k := expectKey{e.AssetID, e.Source, e.Rule}
	if cur, ok := f.rows[k]; ok && e.Status == StatusProposed && cur.Status == StatusConfirmed && now.Before(cur.ExpiresAt) {
		return Expectation{}, ErrConfirmedMarkExists
	}
	f.rows[k] = e
	return e, nil
}

func (f *fakeExpectRepo) Get(_ context.Context, assetID, source, rule string) (Expectation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	e, ok := f.rows[expectKey{assetID, source, rule}]
	if !ok {
		return Expectation{}, ErrExpectationNotFound
	}
	return e, nil
}

func (f *fakeExpectRepo) ForAssets(_ context.Context, ids []string) ([]Expectation, error) {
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

func (f *fakeExpectRepo) Confirm(_ context.Context, assetID, source, rule, by string, reviewed, now time.Time) (Expectation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := expectKey{assetID, source, rule}
	e, ok := f.rows[k]
	if !ok || e.Status != StatusProposed || !e.SetAt.Equal(reviewed) || !now.Before(e.ExpiresAt) {
		return Expectation{}, ErrExpectationNotFound
	}
	e.Status, e.ConfirmedBy, e.ConfirmedAt = StatusConfirmed, by, now
	f.rows[k] = e
	return e, nil
}

func (f *fakeExpectRepo) Delete(_ context.Context, assetID, source, rule string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := expectKey{assetID, source, rule}
	if _, ok := f.rows[k]; !ok {
		return ErrExpectationNotFound
	}
	delete(f.rows, k)
	return nil
}

type expectRig struct {
	svc   *ExpectService
	repo  *fakeExpectRepo
	audit *fakeAudit
}

func newExpectRig() *expectRig {
	repo, audit := newFakeExpectRepo(), &fakeAudit{}
	assets := &fakeAssets{assets: map[string]asset.Asset{"prod/deployment/shop/web": {ID: "prod/deployment/shop/web", Type: "k8s_deployment"}}}
	svc := NewExpectService(repo, assets, audit)
	svc.now = func() time.Time { return expectNow }
	return &expectRig{svc: svc, repo: repo, audit: audit}
}

func apiKeyCtx() context.Context {
	return auth.ContextWithAPIKey(context.Background(), auth.APIKeyRecord{ID: "k1", UserID: "u1", Scope: "admin"})
}

func newMark(days int) NewExpectation {
	return NewExpectation{
		AssetID: "prod/deployment/shop/web", Source: SourceFalco, Rule: "Terminal shell in container",
		Reason: "release job", SetBy: "admin@x.example", ExpiresAt: expectNow.Add(time.Duration(days) * 24 * time.Hour),
	}
}

func TestExpectService_Set(t *testing.T) {
	ctx := context.Background()

	t.Run("a person's mark is confirmed and audited", func(t *testing.T) {
		r := newExpectRig()
		got, err := r.svc.Set(ctx, newMark(30))
		require.NoError(t, err)
		require.Equal(t, StatusConfirmed, got.Status)
		require.Equal(t, AuthorPerson, got.AuthorKind)
		require.Equal(t, "admin@x.example", got.ConfirmedBy)
		require.Len(t, r.audit.rows, 1)
		require.Equal(t, AuditActionExpectedSet, r.audit.rows[0].action)
		require.Equal(t, "prod/deployment/shop/web", r.audit.rows[0].targetID)
		require.Equal(t, StatusConfirmed, r.audit.rows[0].details["status"])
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
		stored, err := r.repo.Get(ctx, in.AssetID, in.Source, in.Rule)
		require.NoError(t, err)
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
		got, err := r.svc.Set(ctx, newMark(20))
		require.NoError(t, err)
		require.Equal(t, StatusConfirmed, got.Status)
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

func TestExpectService_Confirm(t *testing.T) {
	ctx := context.Background()
	in := newMark(10)
	in.Agent = true

	t.Run("a person confirms a proposed mark without extending it", func(t *testing.T) {
		r := newExpectRig()
		proposed, err := r.svc.Set(ctx, in)
		require.NoError(t, err)
		got, err := r.svc.Confirm(ctx, in.AssetID, in.Source, in.Rule, "boss@x.example", expectNow)
		require.NoError(t, err)
		require.Equal(t, StatusConfirmed, got.Status)
		require.Equal(t, AuthorAgent, got.AuthorKind, "who wrote it does not change")
		require.Equal(t, "boss@x.example", got.ConfirmedBy)
		require.True(t, proposed.ExpiresAt.Equal(got.ExpiresAt))
		require.Equal(t, AuditActionExpectedConfirm, r.audit.rows[len(r.audit.rows)-1].action)
	})

	t.Run("a replacement proposal must be reviewed again", func(t *testing.T) {
		r := newExpectRig()
		first, err := r.svc.Set(ctx, in)
		require.NoError(t, err)
		r.svc.now = func() time.Time { return expectNow.Add(time.Second) }
		changed := in
		changed.Reason = "different reason"
		second, err := r.svc.Set(ctx, changed)
		require.NoError(t, err)
		_, err = r.svc.Confirm(ctx, in.AssetID, in.Source, in.Rule, "reviewer", first.SetAt)
		require.ErrorIs(t, err, ErrProposalChanged)
		saved, err := r.svc.Confirm(ctx, in.AssetID, in.Source, in.Rule, "reviewer", second.SetAt)
		require.NoError(t, err)
		require.Equal(t, changed.Reason, saved.Reason)
	})
	t.Run("an API key cannot confirm", func(t *testing.T) {
		r := newExpectRig()
		_, err := r.svc.Set(ctx, in)
		require.NoError(t, err)
		_, err = r.svc.Confirm(apiKeyCtx(), in.AssetID, in.Source, in.Rule, "x", expectNow)
		require.ErrorIs(t, err, ErrNeedsPerson)
	})

	t.Run("confirming a confirmed mark changes and audits nothing", func(t *testing.T) {
		r := newExpectRig()
		_, err := r.svc.Set(ctx, newMark(10))
		require.NoError(t, err)
		_, err = r.svc.Confirm(ctx, in.AssetID, in.Source, in.Rule, "boss@x.example", expectNow)
		require.NoError(t, err)
		require.Len(t, r.audit.rows, 1)
	})

	t.Run("a lapsed proposal cannot be confirmed", func(t *testing.T) {
		r := newExpectRig()
		_, err := r.svc.Set(ctx, in)
		require.NoError(t, err)
		r.svc.now = func() time.Time { return expectNow.Add(11 * 24 * time.Hour) }
		_, err = r.svc.Confirm(ctx, in.AssetID, in.Source, in.Rule, "boss@x.example", expectNow)
		require.ErrorIs(t, err, ErrExpectationNotFound)
	})

	t.Run("no mark is not found", func(t *testing.T) {
		_, err := newExpectRig().svc.Confirm(ctx, in.AssetID, in.Source, in.Rule, "x", expectNow)
		require.ErrorIs(t, err, ErrExpectationNotFound)
	})

	t.Run("a bad key is invalid", func(t *testing.T) {
		_, err := newExpectRig().svc.Confirm(ctx, in.AssetID, "nope", in.Rule, "x", expectNow)
		require.ErrorIs(t, err, ErrInvalidSource)
	})
}

func TestExpectService_Clear(t *testing.T) {
	ctx := context.Background()
	in := newMark(10)

	t.Run("a person clears a mark and it is audited", func(t *testing.T) {
		r := newExpectRig()
		_, err := r.svc.Set(ctx, in)
		require.NoError(t, err)
		require.NoError(t, r.svc.Clear(ctx, in.AssetID, in.Source, in.Rule))
		require.Empty(t, r.repo.rows)
		last := r.audit.rows[len(r.audit.rows)-1]
		require.Equal(t, AuditActionExpectedClear, last.action)
		require.Equal(t, "release job", last.details["reason"])
	})

	t.Run("an API key cannot clear", func(t *testing.T) {
		r := newExpectRig()
		_, err := r.svc.Set(ctx, in)
		require.NoError(t, err)
		require.ErrorIs(t, r.svc.Clear(apiKeyCtx(), in.AssetID, in.Source, in.Rule), ErrNeedsPerson)
		require.Len(t, r.repo.rows, 1)
	})

	t.Run("no mark is not found and not audited", func(t *testing.T) {
		r := newExpectRig()
		require.ErrorIs(t, r.svc.Clear(ctx, in.AssetID, in.Source, in.Rule), ErrExpectationNotFound)
		require.Empty(t, r.audit.rows)
	})
}
