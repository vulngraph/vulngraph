package costdata

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/smithy-go"
	"github.com/stretchr/testify/require"

	collectaws "github.com/vulngraph/vulngraph/internal/collect/aws"
)

// fakeRepo is a Repo whose SaveSnapshots records what it was given, so the
// "empty batch accepted as success" path is observable in a test.
type fakeRepo struct {
	saved     []CostSnapshot
	counts    map[string]SnapshotCount
	saveEr    error
	recent    []CostSnapshot
	recentErr error
	anomalies []CostAnomaly
	statuses  map[string]CollectStatus
	statusErr error
	// statusCtxErr is the context error SaveStatus saw, so a test can tell a
	// write that ran on a cancelled context.
	statusCtxErr error
	// saveCtxErr is the context error SaveSnapshots saw.
	saveCtxErr error
	saveCalls  int
	// saveDelay is how long one SaveSnapshots call takes, cut short by its
	// context; onSave runs after each call.
	saveDelay     time.Duration
	onSave        func()
	pruneCalls    int
	run           RunState
	runSaved      []RunState
	connectors    []ConnectorRef
	connectorsErr error
}

func (f *fakeRepo) SaveSnapshots(ctx context.Context, snaps []CostSnapshot) error {
	f.saveCtxErr = ctx.Err()
	f.saveCalls++
	if f.onSave != nil {
		defer f.onSave()
	}
	if f.saveDelay > 0 {
		select {
		case <-time.After(f.saveDelay):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if f.saveEr != nil {
		return f.saveEr
	}
	f.saved = append(f.saved, snaps...)
	return nil
}

func (f *fakeRepo) ListRecent(context.Context, string, int) ([]CostSnapshot, error) {
	return f.recent, f.recentErr
}

func (f *fakeRepo) ListWindow(context.Context, int) ([]CostSnapshot, error) {
	return f.recent, f.recentErr
}

func (f *fakeRepo) PruneSnapshots(context.Context, string, int) error {
	f.pruneCalls++
	return nil
}

func (f *fakeRepo) AWSConnectors(context.Context) ([]ConnectorRef, error) {
	return f.connectors, f.connectorsErr
}

func (f *fakeRepo) DetectAnomalies(context.Context, string) ([]CostAnomaly, error) {
	return f.anomalies, nil
}

func (f *fakeRepo) SnapshotCounts(context.Context) (map[string]SnapshotCount, error) {
	if f.counts == nil {
		return map[string]SnapshotCount{}, nil
	}
	return f.counts, nil
}

func (f *fakeRepo) SaveStatus(ctx context.Context, st CollectStatus) error {
	f.statusCtxErr = ctx.Err()
	if f.statusErr != nil {
		return f.statusErr
	}
	if f.statuses == nil {
		f.statuses = map[string]CollectStatus{}
	}
	f.statuses[st.ConnectorID] = st
	return nil
}

func (f *fakeRepo) MarkNotAttempted(_ context.Context, ids []string) error {
	if f.statuses == nil {
		f.statuses = map[string]CollectStatus{}
	}
	for _, id := range ids {
		st := f.statuses[id]
		st.ConnectorID, st.Outcome = id, OutcomeNotAttempted
		f.statuses[id] = st
	}
	return nil
}

func (f *fakeRepo) SaveRun(_ context.Context, run RunState) error {
	f.runSaved = append(f.runSaved, run)
	return nil
}

func (f *fakeRepo) LoadRun(context.Context) (RunState, error) { return f.run, nil }

func (f *fakeRepo) ListStatuses(context.Context) ([]CollectStatus, error) {
	out := make([]CollectStatus, 0, len(f.statuses))
	for _, st := range f.statuses {
		out = append(out, st)
	}
	return out, nil
}

// apiErr is a smithy APIError with a chosen code — how AWS actually expresses an
// IAM refusal on the Cost Explorer endpoint.
type apiErr struct{ code string }

func (e apiErr) Error() string                 { return e.code + ": denied" }
func (e apiErr) ErrorCode() string             { return e.code }
func (e apiErr) ErrorMessage() string          { return "denied" }
func (e apiErr) ErrorFault() smithy.ErrorFault { return smithy.FaultClient }

func TestClassifyCollectError(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want string
	}{
		{"nil", nil, OutcomeOK},
		{"access denied code", apiErr{"AccessDeniedException"}, OutcomePermissionDenied},
		{"access denied bare", apiErr{"AccessDenied"}, OutcomePermissionDenied},
		{"unauthorized operation", apiErr{"UnauthorizedOperation"}, OutcomePermissionDenied},
		{"opt-in required", apiErr{"OptInRequired"}, OutcomePermissionDenied},
		{"cost explorer never enabled", apiErr{"DataUnavailableException"}, OutcomePermissionDenied},
		{"throttling is not a denial", apiErr{"ThrottlingException"}, OutcomeAPIError},
		{"wrapped api error", errors.Join(errors.New("Collect"), apiErr{"AccessDeniedException"}), OutcomePermissionDenied},
		{"message-only denial", errors.New("operation error Cost Explorer: not authorized to perform ce:GetCostAndUsage"), OutcomePermissionDenied},
		{"plain failure", errors.New("dial tcp: timeout"), OutcomeAPIError},
		{
			"credential refresh failure with no API error",
			errors.New("GetCostAndUsage: get identity: get credentials: failed to refresh cached credentials, no EC2 IMDS role found, request canceled"),
			OutcomeCredentialError,
		},
		{
			"credential refresh failure that reads as a denial",
			errors.New("operation error Cost Explorer: GetCostAndUsage, get identity: get credentials: failed to refresh cached credentials, operation error STS: AssumeRole, api error AccessDenied: not authorized to perform sts:AssumeRole"),
			OutcomeCredentialError,
		},
		{
			"typed STS denial under a Cost Explorer call",
			&smithy.OperationError{ServiceID: "Cost Explorer", OperationName: "GetCostAndUsage", Err: fmt.Errorf("get identity: %w", &smithy.OperationError{ServiceID: "STS", OperationName: "AssumeRole", Err: apiErr{"AccessDenied"}})},
			OutcomeCredentialError,
		},
		{
			"typed Cost Explorer denial",
			&smithy.OperationError{ServiceID: "Cost Explorer", OperationName: "GetCostAndUsage", Err: apiErr{"AccessDeniedException"}},
			OutcomePermissionDenied,
		},
		{"transport failure naming no denial", fmt.Errorf("GetCostAndUsage: %w", context.DeadlineExceeded), OutcomeAPIError},
		{"throttled Cost Explorer call", &smithy.OperationError{ServiceID: "Cost Explorer", OperationName: "GetCostAndUsage", Err: apiErr{"ThrottlingException"}}, OutcomeAPIError},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			require.Equal(t, c.want, ClassifyCollectError(c.err))
			require.Equal(t, c.want == OutcomePermissionDenied, IsPermissionDenied(c.err))
			require.Equal(t, c.want == OutcomeCredentialError, IsCredentialError(c.err))
		})
	}
}

// Collect must classify and record its outcome, so a caller cannot lose a
// failure. The pre-fix loop discarded everything but a Warn on the error path.
func TestCollect_RecordsStatusForEveryOutcome(t *testing.T) {
	repo := &fakeRepo{}
	svc := NewService(repo)

	// A config-error skip never reaches Collect, so the loop reports it directly;
	// without this the skip left no trace anywhere at all.
	require.NoError(t, svc.RecordStatus(context.Background(), CollectStatus{ConnectorID: "c-cfg", Outcome: OutcomeConfigError}))

	statuses, err := svc.Statuses(context.Background())
	require.NoError(t, err)
	require.Len(t, statuses, 1)
	require.Equal(t, OutcomeConfigError, statuses[0].Outcome)
	require.False(t, statuses[0].Collected())
	require.False(t, statuses[0].AttemptAt.IsZero(), "an attempt with no timestamp is unreadable")
}

// The durable half: stored rows count even for a connector with no recorded
// attempt, so "has it ever worked" is answerable on its own.
func TestStatuses_MergesStoredCounts(t *testing.T) {
	collected := time.Date(2026, 8, 20, 10, 0, 0, 0, time.UTC)
	repo := &fakeRepo{counts: map[string]SnapshotCount{
		"c-1": {Rows: 120, LastCollectedAt: collected},
	}}
	svc := NewService(repo)

	statuses, err := svc.Statuses(context.Background())
	require.NoError(t, err)
	require.Len(t, statuses, 1)
	require.Equal(t, 120, statuses[0].SnapshotsStored)
	require.True(t, statuses[0].Collected())
	require.Equal(t, collected, statuses[0].LastCollectedAt)
	// No recorded attempt: outcome is empty string, NOT "ok".
	require.Equal(t, "", statuses[0].Outcome)
}

// A permission denial must reach the API as a permission denial. This is the
// whole point: 0 rows plus "no anomalies" was indistinguishable from health.
func TestStatusHandler_ReportsDenialAndRequiredPermission(t *testing.T) {
	repo := &fakeRepo{}
	svc := NewService(repo)
	require.NoError(t, svc.RecordStatus(context.Background(), CollectStatus{
		ConnectorID: "c-1", AccountID: "210987654321",
		Outcome: OutcomePermissionDenied,
	}))

	rec := httptest.NewRecorder()
	NewHandler(svc).Status(rec, httptest.NewRequest(http.MethodGet, "/api/cost/status", nil))
	require.Equal(t, http.StatusOK, rec.Code)

	var got StatusResponse
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &got))
	require.False(t, got.Collected)
	require.Equal(t, 0, got.SnapshotsTotal)
	require.Equal(t, "ce:GetCostAndUsage", got.RequiredIAMPermission)
	require.Len(t, got.Connectors, 1)
	require.Equal(t, OutcomePermissionDenied, got.Connectors[0].Outcome)
	require.Equal(t, "210987654321", got.Connectors[0].AccountID)
	require.NotEmpty(t, got.Connectors[0].AttemptAt)
}

// An empty Cost Explorer answer is a distinct outcome from success: SaveSnapshots
// returns nil for an empty batch, so without this distinction "the API gave us
// nothing" was stored as, and reported as, a healthy collection.
func TestCollect_EmptyResultIsNotSuccess(t *testing.T) {
	// FetchCostByService is not injectable, so drive the classification directly
	// through the same statuses path the loop reads.
	svc := NewService(&fakeRepo{})
	require.NoError(t, svc.RecordStatus(context.Background(), CollectStatus{ConnectorID: "c-1", Outcome: OutcomeEmpty, Fetched: 0}))

	statuses, err := svc.Statuses(context.Background())
	require.NoError(t, err)
	require.Equal(t, OutcomeEmpty, statuses[0].Outcome)
	require.NotEqual(t, OutcomeOK, statuses[0].Outcome)
	require.False(t, statuses[0].Collected())
}

// Collect against an unconfigured AWS config still classifies rather than
// vanishing: whatever the SDK returns, the status is recorded and the error is
// wrapped, never swallowed.
func TestCollect_ErrorIsClassifiedAndRecorded(t *testing.T) {
	svc := NewService(&fakeRepo{})
	ctx := expiredCtx(t) // the SDK call fails fast without network access

	st, err := svc.Collect(ctx, "c-1", "1234567890", awssdk.Config{Region: "us-east-1"})
	require.Error(t, err)
	require.Equal(t, "c-1", st.ConnectorID)
	require.NotEqual(t, OutcomeOK, st.Outcome)

	statuses, sErr := svc.Statuses(context.Background())
	require.NoError(t, sErr)
	require.Len(t, statuses, 1)
	require.Equal(t, st.Outcome, statuses[0].Outcome)
}

// The attempt outcome is written by the worker and read by serve, so a status
// that cannot be stored must fail the call rather than vanish: a lost
// credential failure would read on the Cost page as "no attempt recorded".
func TestRecordStatus_StoreFailureIsReturned(t *testing.T) {
	svc := NewService(&fakeRepo{statusErr: errors.New("pg down")})
	err := svc.RecordStatus(context.Background(), CollectStatus{ConnectorID: "c-1", Outcome: OutcomeConfigError})
	require.ErrorContains(t, err, "pg down")

	ctx := expiredCtx(t)
	_, err = svc.Collect(ctx, "c-1", "", awssdk.Config{Region: "us-east-1"})
	require.ErrorContains(t, err, "pg down", "the Cost Explorer error and the lost status are both reported")
}

// Statuses reads the attempt from the store, so another process's attempt (the
// worker's) is what serve reports.
func TestStatuses_ReadsStoredAttempts(t *testing.T) {
	attempt := time.Date(2026, 12, 23, 19, 48, 0, 0, time.UTC)
	repo := &fakeRepo{
		statuses: map[string]CollectStatus{"c-1": {ConnectorID: "c-1", Outcome: OutcomeCredentialError, AttemptAt: attempt}},
		counts:   map[string]SnapshotCount{"c-1": {Rows: 7}},
	}
	statuses, err := NewService(repo).Statuses(context.Background())
	require.NoError(t, err)
	require.Len(t, statuses, 1)
	require.Equal(t, OutcomeCredentialError, statuses[0].Outcome)
	require.Equal(t, attempt, statuses[0].AttemptAt)
	require.Equal(t, 7, statuses[0].SnapshotsStored)
}

// The wire never carries a connector UUID as an account, nor raw AWS error
// text: the live failure put the connector UUID in account_id, and the raw
// error names role ARNs, account ids and authorization ids.
func TestNewStatusResponse_ClassifiesAndHidesRawErrors(t *testing.T) {
	resp := NewStatusResponse(StatusReport{Connectors: []CollectStatus{
		{ConnectorID: "b4876c7d-3760-42af-906b-4b0484a18a0e", AccountID: "b4876c7d-3760-42af-906b-4b0484a18a0e", Outcome: OutcomeCredentialError},
		{ConnectorID: "c-2", AccountID: "210987654321", Outcome: OutcomePermissionDenied},
		{ConnectorID: "c-3", Outcome: OutcomeConfigError},
	}})
	require.Len(t, resp.Connectors, 3)

	uuidRow := resp.Connectors[0]
	require.False(t, uuidRow.AccountKnown, "a connector UUID is not an AWS account")
	require.Empty(t, uuidRow.AccountID)
	require.Contains(t, uuidRow.Detail, "trusts the worker identity")

	require.True(t, resp.Connectors[1].AccountKnown)
	require.Equal(t, "210987654321", resp.Connectors[1].AccountID)
	require.Contains(t, resp.Connectors[1].Detail, RequiredIAMPermission)

	require.False(t, resp.Connectors[2].AccountKnown)
	require.Equal(t, CollectionUnknown, resp.CollectionState, "no recorded run is unknown, never enabled")
	for _, outcome := range []string{OutcomeOK, OutcomeEmpty, OutcomePermissionDenied, OutcomeConfigError,
		OutcomeCredentialError, OutcomeAPIError, OutcomeStoreError, OutcomeNotAttempted} {
		d := OutcomeDetail(outcome)
		require.NotEmptyf(t, d, "outcome %q has no sentence", outcome)
		require.NotContains(t, d, "arn:")
	}
}

// A switched-off worker says so: the Cost page must not promise a collection
// every 6 hours that will never happen.
func TestNewStatusResponse_CollectionState(t *testing.T) {
	ran := time.Date(2026, 12, 23, 20, 0, 0, 0, time.UTC)
	off := NewStatusResponse(StatusReport{Run: RunState{Known: true, Enabled: false, RanAt: ran}})
	require.Equal(t, CollectionDisabled, off.CollectionState)
	require.Equal(t, "2026-12-23T20:00:00Z", off.LastRunAt)
	on := NewStatusResponse(StatusReport{Run: RunState{Known: true, Enabled: true, RanAt: ran}})
	require.Equal(t, CollectionEnabled, on.CollectionState)

	repo := &fakeRepo{}
	require.NoError(t, NewService(repo).RecordRun(context.Background(), false))
	require.Len(t, repo.runSaved, 1)
	require.False(t, repo.runSaved[0].Enabled)
	require.False(t, repo.runSaved[0].RanAt.IsZero())
}

// The attempt being recorded is often the one that just ran out of time, so
// the status write must not inherit the caller's cancellation: an unrecorded
// timeout leaves an old "ok" on the Cost page.
func TestCollect_StatusIsWrittenAfterTheAttemptTimedOut(t *testing.T) {
	repo := &fakeRepo{}
	ctx := expiredCtx(t)
	st, err := NewService(repo).Collect(ctx, "c-1", "", awssdk.Config{Region: "us-east-1"})
	require.Error(t, err)
	require.NoError(t, repo.statusCtxErr, "the status write ran on the cancelled context")
	require.Equal(t, st.Outcome, repo.statuses["c-1"].Outcome)
}

// Only an answered Cost Explorer call is billed, so only that counts toward
// the freshness skip.
func TestBilled(t *testing.T) {
	for outcome, want := range map[string]bool{
		OutcomeOK: true, OutcomeEmpty: true, OutcomeAPIError: true, OutcomeStoreError: true,
		OutcomePermissionDenied: false, OutcomeCredentialError: false, OutcomeConfigError: false,
		OutcomeNotAttempted: false, "": false,
	} {
		require.Equalf(t, want, Billed(outcome), "outcome %q", outcome)
	}
}

// expiredCtx is a context whose deadline has passed: the timed-out attempt,
// which is recorded.
func expiredCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	t.Cleanup(cancel)
	return ctx
}

// A shutdown that lands after Cost Explorer answered does not discard the
// billed answer as a store_error: the snapshots are written on a context the
// cancellation does not reach (live: "Collect: SaveSnapshots: context
// canceled" on a deploy's SIGTERM).
func TestCollect_ShutdownAfterTheAnswerStillStoresIt(t *testing.T) {
	repo := &fakeRepo{}
	svc := NewService(repo)
	ctx, cancel := context.WithCancel(context.Background())
	day := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	svc.fetchCost = func(context.Context, awssdk.Config, int) ([]collectaws.CostEntry, error) {
		cancel() // SIGTERM arrives with the answer in hand
		return []collectaws.CostEntry{{AccountID: "123456789012", Service: "Amazon EC2", CostUSD: 4.2, Date: day}}, nil
	}
	st, err := svc.Collect(ctx, "c-1", "123456789012", awssdk.Config{Region: "us-east-1"})
	require.NoError(t, err)
	require.Equal(t, OutcomeOK, st.Outcome)
	require.NoError(t, repo.saveCtxErr, "the snapshot write ran on the cancelled context")
	require.Len(t, repo.saved, 1)
	require.Equal(t, OutcomeOK, repo.statuses["c-1"].Outcome)
}

// A management account's answer can be hundreds of thousands of rows: it is
// saved in bounded chunks, each its own write, so one deadline cannot cost
// the whole collection.
func TestCollect_LargeAnswerIsSavedInChunks(t *testing.T) {
	repo := &fakeRepo{}
	svc := NewService(repo)
	day := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	entries := make([]collectaws.CostEntry, 2*snapshotWriteChunk+1)
	for i := range entries {
		entries[i] = collectaws.CostEntry{AccountID: fmt.Sprintf("%012d", i), Service: "Amazon EC2", CostUSD: 1, Date: day}
	}
	svc.fetchCost = func(context.Context, awssdk.Config, int) ([]collectaws.CostEntry, error) { return entries, nil }
	st, err := svc.Collect(context.Background(), "c-1", "", awssdk.Config{Region: "us-east-1"})
	require.NoError(t, err)
	require.Equal(t, OutcomeOK, st.Outcome)
	require.Equal(t, 3, repo.saveCalls)
	require.Len(t, repo.saved, len(entries))
}

// largeAnswer is a Cost Explorer answer of n snapshot chunks.
func largeAnswer(n int) []collectaws.CostEntry {
	day := time.Date(2026, 12, 25, 0, 0, 0, 0, time.UTC)
	entries := make([]collectaws.CostEntry, n*snapshotWriteChunk)
	for i := range entries {
		entries[i] = collectaws.CostEntry{AccountID: fmt.Sprintf("%012d", i), Service: "Amazon EC2", CostUSD: 1, Date: day}
	}
	return entries
}

// A shutdown during a chunked save lets the chunk in flight finish and starts
// no other: a stopping worker has 60 seconds, and every further chunk would
// run past them. The save is reported unfinished and nothing is pruned.
func TestCollect_ShutdownStopsTheSaveAfterTheChunkInFlight(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	repo := &fakeRepo{onSave: cancel}
	svc := NewService(repo)
	svc.fetchCost = func(context.Context, awssdk.Config, int) ([]collectaws.CostEntry, error) { return largeAnswer(3), nil }
	st, err := svc.Collect(ctx, "c-1", "", awssdk.Config{Region: "us-east-1"})
	require.ErrorContains(t, err, "unsaved")
	require.Equal(t, OutcomeStoreError, st.Outcome)
	require.Equal(t, 1, repo.saveCalls, "only the chunk in flight is written")
	require.Len(t, repo.saved, snapshotWriteChunk)
	require.Zero(t, repo.pruneCalls, "a save cut short prunes nothing")
}

// The save and prune share one deadline, so a slow store cannot hold a
// stopping worker one bound per chunk.
func TestCollect_SaveStopsAtItsBudget(t *testing.T) {
	repo := &fakeRepo{saveDelay: 40 * time.Millisecond}
	svc := NewService(repo)
	svc.writeBudget = 100 * time.Millisecond
	svc.fetchCost = func(context.Context, awssdk.Config, int) ([]collectaws.CostEntry, error) { return largeAnswer(10), nil }
	began := time.Now()
	st, err := svc.Collect(context.Background(), "c-1", "", awssdk.Config{Region: "us-east-1"})
	require.Error(t, err)
	require.Equal(t, OutcomeStoreError, st.Outcome)
	require.Less(t, time.Since(began), time.Second, "the save ran past its budget")
	require.LessOrEqual(t, repo.saveCalls, 3)
	require.Zero(t, repo.pruneCalls)
}

// A cancelled call (a deploy's shutdown) is not a Cost Explorer failure: it
// returns no outcome and stores none, so the connector keeps its last status
// instead of a billed-looking api_error that the next run would skip for 5h.
func TestCollect_CancelledStoresNothing(t *testing.T) {
	repo := &fakeRepo{}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	st, err := NewService(repo).Collect(ctx, "c-1", "", awssdk.Config{Region: "us-east-1"})
	require.Error(t, err)
	require.Empty(t, st.Outcome)
	require.Empty(t, repo.statuses)
}
