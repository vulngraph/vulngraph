package note

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/estatescope"
)

// fakeGapStore keeps what RecordGap and TopGaps were asked.
type fakeGapStore struct {
	mu        sync.Mutex
	recorded  []Gap
	days      []time.Time
	rows      []GapRow
	since     time.Time
	minCreds  int
	limit     int
	deleted   time.Time
	recordErr error
	topErr    error
	panicOn   string
	block     chan struct{}
}

func (f *fakeGapStore) RecordGap(_ context.Context, at time.Time, g Gap) error {
	if f.block != nil {
		<-f.block
	}
	if g.SubjectID == f.panicOn {
		panic("boom")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.recorded, f.days = append(f.recorded, g), append(f.days, at)
	return f.recordErr
}

func (f *fakeGapStore) TopGaps(_ context.Context, since time.Time, minCredentials, limit int) ([]GapRow, error) {
	f.since, f.minCreds, f.limit = since, minCredentials, limit
	return f.rows, f.topErr
}

func (f *fakeGapStore) DeleteGapsBefore(_ context.Context, before time.Time) (int64, error) {
	f.deleted = before
	return 0, nil
}

func (f *fakeGapStore) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.recorded)
}

func gap(subject, credential string) Gap {
	return Gap{SubjectKind: SubjectAsset, SubjectID: subject, Account: "111", Credential: credential}
}

func TestGapRecorder_WritesBehindTheRequest(t *testing.T) {
	store := &fakeGapStore{}
	r := NewGapRecorder(store)
	r.now = func() time.Time { return testNow }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.Run(ctx); close(done) }()

	require.True(t, r.Record(gap("a-1", "k1")))
	require.True(t, r.Record(gap("a-1", "k2")))
	require.Eventually(t, func() bool { return store.count() == 2 }, 2*time.Second, time.Millisecond)
	cancel()
	<-done
	require.Equal(t, []Gap{gap("a-1", "k1"), gap("a-1", "k2")}, store.recorded)
	require.Equal(t, testNow, store.days[0])
}

func TestGapRecorder_RecordNeverWaitsAndDropsWhenFull(t *testing.T) {
	store := &fakeGapStore{}
	r := NewGapRecorder(store) // Run never started: nothing drains the buffer
	accepted := 0
	start := time.Now()
	for range gapBuffer + 100 {
		if r.Record(gap("a-1", "k1")) {
			accepted++
		}
	}
	require.Less(t, time.Since(start), time.Second, "Record never blocks on a full buffer")
	require.Equal(t, gapBuffer, accepted)
	require.EqualValues(t, 100, r.Dropped())
	require.Zero(t, store.count(), "a request wrote nothing itself")
}

func TestGapRecorder_AFailedOrPanickingWriteDoesNotStopTheNext(t *testing.T) {
	store := &fakeGapStore{recordErr: errors.New("pg down"), panicOn: "a-panic"}
	r := NewGapRecorder(store)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go r.Run(ctx)

	r.Record(gap("a-panic", "k1"))
	r.Record(gap("a-1", "k1"))
	r.Record(gap("a-2", "k1"))
	require.Eventually(t, func() bool { return store.count() == 2 }, 2*time.Second, time.Millisecond)
}

func TestGaps_ListsOnlyWhatTheStoreReturnsForTheWindowAndThreshold(t *testing.T) {
	store := &fakeGapStore{rows: []GapRow{{SubjectKind: SubjectAsset, SubjectID: "a-1", Lookups: 9, Credentials: 3}}}
	svc, _ := clockedService(newFakeRepo())
	svc.WithGaps(store)

	got, err := svc.Gaps(context.Background())
	require.NoError(t, err)
	require.Equal(t, testNow.Add(-7*24*time.Hour), store.since)
	require.Equal(t, 2, store.minCreds, "one credential asking again and again is not a gap")
	require.Equal(t, MaxGapRows+1, store.limit)
	require.Len(t, got.Gaps, 1)
	require.Equal(t, 3, got.Gaps[0].Credentials)
	require.Nil(t, got.Gaps[0].Suggestion)
	require.True(t, got.SuggestionsKnown, "no account to look up is no failure")

	t.Run("a failed read is an error, not an empty list", func(t *testing.T) {
		store.topErr = errors.New("pg down")
		_, err := svc.Gaps(context.Background())
		require.Error(t, err)
	})
	t.Run("a gap with an account and no attribution source says the suggestions are unknown", func(t *testing.T) {
		store.topErr = nil
		store.rows[0].Account = "111"
		got, err := svc.Gaps(context.Background())
		require.NoError(t, err)
		require.False(t, got.SuggestionsKnown)
		require.Len(t, got.Gaps, 1)
	})
	t.Run("no store", func(t *testing.T) {
		_, err := NewService(newFakeRepo()).Gaps(context.Background())
		require.ErrorIs(t, err, ErrGapsUnavailable)
	})
}

func TestGaps_ReportsTruncationAndCredentialFloor(t *testing.T) {
	store := &fakeGapStore{rows: make([]GapRow, MaxGapRows+1)}
	store.rows[0] = GapRow{Credentials: 8, CredentialsAtLeast: true}
	svc, _ := clockedService(newFakeRepo())
	svc.WithGaps(store)
	got, err := svc.Gaps(context.Background())
	require.NoError(t, err)
	require.True(t, got.Truncated)
	require.Len(t, got.Gaps, MaxGapRows)
	wire := NewGapsResponse(got)
	require.True(t, wire.Truncated)
	require.True(t, wire.Gaps[0].CredentialsAtLeast)
	store.rows = store.rows[:MaxGapRows]
	got, err = svc.Gaps(context.Background())
	require.NoError(t, err)
	require.False(t, got.Truncated)
}

func TestGapCredentialCapInQuery(t *testing.T) {
	q, err := os.ReadFile("../../db/sqlcgen/note.sql.go")
	require.NoError(t, err)
	require.Contains(t, string(q), "bool_or(cardinality(credentials) >= $4::int)::boolean AS credentials_at_least")
}

func TestGaps_EachGapCarriesItsAccountsDeploysFromSuggestion(t *testing.T) {
	att := &fakeAttribution{
		accounts: []string{"111", "222"},
		att: map[string]asset.AccountAttribution{
			"111": bigAccount(asset.AttributionGroup{Repo: "acme/infra", Resources: 50, Samples: samples("r", 3)}),
			"222": bigAccount(asset.AttributionGroup{Repo: "acme/a", Resources: 12}, asset.AttributionGroup{Repo: "acme/b", Resources: 12}),
		},
	}
	svc, _ := suggestService(att)
	svc.WithGaps(&fakeGapStore{rows: []GapRow{
		{SubjectKind: SubjectAsset, SubjectID: "a-1", Account: "111", Lookups: 5, Credentials: 2},
		{SubjectKind: SubjectAsset, SubjectID: "a-2", Account: "222", Lookups: 4, Credentials: 2},
		{SubjectKind: SubjectAsset, SubjectID: "a-3", Account: "", Lookups: 3, Credentials: 2},
	}})

	got, err := svc.Gaps(context.Background())
	require.NoError(t, err)
	require.True(t, got.SuggestionsKnown)
	require.NotNil(t, got.Gaps[0].Suggestion)
	require.Equal(t, RelationDeploysFrom, got.Gaps[0].Suggestion.Relation)
	require.JSONEq(t, `{"repo":"acme/infra"}`, string(got.Gaps[0].Suggestion.Value))
	require.Nil(t, got.Gaps[1].Suggestion, "no repo leads that account")
	require.Nil(t, got.Gaps[2].Suggestion, "a gap with no account has none")
	require.Equal(t, 1, att.reads, "one read for all the accounts")

	t.Run("unreadable suggestions are said, not hidden", func(t *testing.T) {
		att.readErr = errors.New("ch down")
		got, err := svc.Gaps(context.Background())
		require.NoError(t, err)
		require.False(t, got.SuggestionsKnown)
		require.Len(t, got.Gaps, 3, "the gaps themselves are still listed")
	})
}

func TestPurgeExpired_DropsOldGapDays(t *testing.T) {
	store := &fakeGapStore{}
	svc, _ := clockedService(newFakeRepo())
	svc.WithGaps(store)
	_, err := svc.PurgeExpired(context.Background())
	require.NoError(t, err)
	require.Equal(t, testNow.Add(-14*24*time.Hour), store.deleted)
}

func gapsRequest(h *Handler, ctx context.Context) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	gated := auth.RequireRole(auth.RoleAdmin, h.Gaps)
	gated(rec, httptest.NewRequest(http.MethodGet, "/api/notes/gaps", nil).WithContext(ctx))
	return rec
}

func TestGapsHandler(t *testing.T) {
	svc, _ := suggestService(&fakeAttribution{att: map[string]asset.AccountAttribution{"111": bigAccount()}})
	svc.WithGaps(&fakeGapStore{rows: []GapRow{{SubjectKind: SubjectAsset, SubjectID: "a-1", Account: "111", Lookups: 5, Credentials: 3}}})
	h := NewHandler(svc)

	t.Run("an admin reads them", func(t *testing.T) {
		rec := gapsRequest(h, personCtx("u1"))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.JSONEq(t, `{"window_days":7,"min_credentials":2,"suggestions_known":true,"truncated":false,"gaps":[
			{"subject_kind":"asset","subject_id":"a-1","account":"111","lookups":5,"credentials":3,"credentials_at_least":false,"suggestion":null}]}`, rec.Body.String())
	})
	t.Run("a viewer gets 403", func(t *testing.T) {
		ctx := auth.ContextWithUser(context.Background(), auth.User{ID: "u2", Role: auth.RoleViewer})
		rec := gapsRequest(h, ctx)
		require.Equal(t, http.StatusForbidden, rec.Code)
		require.NotContains(t, rec.Body.String(), "a-1")
	})
	t.Run("an admin's API key gets 403, as the route's session gate would", func(t *testing.T) {
		rec := gapsRequest(h, keyCtx())
		require.Equal(t, http.StatusForbidden, rec.Code)
		require.NotContains(t, rec.Body.String(), "a-1")
	})
	t.Run("a credential limited to some accounts gets 403", func(t *testing.T) {
		sc, _ := estatescope.New([]string{"111"})
		rec := gapsRequest(h, estatescope.With(personCtx("u1"), sc))
		require.Equal(t, http.StatusForbidden, rec.Code)
	})
	t.Run("an unconfigured store is 503", func(t *testing.T) {
		rec := gapsRequest(NewHandler(NewService(newFakeRepo())), personCtx("u1"))
		require.Equal(t, http.StatusServiceUnavailable, rec.Code)
	})
	t.Run("an unreadable store is 500", func(t *testing.T) {
		bad, _ := clockedService(newFakeRepo())
		bad.WithGaps(&fakeGapStore{topErr: errors.New("pg down")})
		require.Equal(t, http.StatusInternalServerError, gapsRequest(NewHandler(bad), personCtx("u1")).Code)
	})
	t.Run("an empty list is an array", func(t *testing.T) {
		empty, _ := clockedService(newFakeRepo())
		empty.WithGaps(&fakeGapStore{})
		rec := gapsRequest(NewHandler(empty), personCtx("u1"))
		require.Contains(t, rec.Body.String(), `"gaps":[]`)
	})
}
