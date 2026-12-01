package loadset_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/loadset"
	"github.com/vulngraph/vulngraph/internal/app/loadset/loadsettest"
)

func newService() (*loadset.Service, *loadsettest.Repo) {
	repo := loadsettest.NewRepo()
	return loadset.NewService(repo), repo
}

func state(t *testing.T, svc *loadset.Service) loadset.State {
	t.Helper()
	st, err := svc.State(context.Background())
	require.NoError(t, err)
	return st
}

// write runs one complete keyed write and reports whether it was a restamp.
func write(t *testing.T, svc *loadset.Service, key, digest string) bool {
	t.Helper()
	w, err := svc.Begin(context.Background(), key, []byte(digest), 0)
	require.NoError(t, err)
	require.NoError(t, svc.End(context.Background(), w, []byte(digest)))
	return w.Restamp
}

// claim runs a keyed write whose caller, told it is a restamp, wrote nothing.
func claim(t *testing.T, svc *loadset.Service, key, digest string) bool {
	t.Helper()
	w, err := svc.Begin(context.Background(), key, []byte(digest), 0)
	require.NoError(t, err)
	require.NoError(t, svc.End(context.Background(), w, nil))
	return w.Restamp
}

// The crash-ordering argument, as the worker sees it: at every point of a
// content-changing write, a worker that loaded then either sees an open intent
// or a version different from the one it loaded at. It can never take the
// cheap path over a load that missed part of the write.
func TestChangedWriteIsNeverInvisibleToTheWorker(t *testing.T) {
	ctx := context.Background()
	svc, _ := newService()
	loadedAt := state(t, svc)
	require.False(t, loadedAt.WritesOpen)

	w, err := svc.Begin(ctx, "connector:a", []byte("d1"), 0)
	require.NoError(t, err)

	// The ClickHouse write is running, or its writer died here.
	during := state(t, svc)
	assert.True(t, during.WritesOpen, "an intent must be open before the first row is written")
	assert.Equal(t, loadedAt.Version, during.Version,
		"no bump before the write: a worker loading now must not be able to record a new version over a partial load")

	require.NoError(t, svc.End(ctx, w, []byte("d1")))
	after := state(t, svc)
	assert.False(t, after.WritesOpen)
	assert.NotEqual(t, loadedAt.Version, after.Version, "a completed changing write must bump")
	assert.NotEqual(t, during.Version, after.Version, "a worker that loaded mid-write must load again")
}

func TestRestampDoesNotBumpOrOpen(t *testing.T) {
	ctx := context.Background()
	svc, repo := newService()
	assert.False(t, write(t, svc, "connector:a", "d1"), "the first write of a key is never a restamp")
	before := state(t, svc)
	stored, _ := repo.Row("connector:a")
	require.False(t, stored.WrittenAt.IsZero(), "a complete write records when it was made")

	w, err := svc.Begin(ctx, "connector:a", []byte("d1"), 0)
	require.NoError(t, err)
	assert.True(t, w.Restamp)
	assert.Equal(t, stored.WrittenAt, w.WrittenAt, "a restamp is told how old the stored rows are")
	assert.False(t, state(t, svc).WritesOpen, "a restamp records no intent")
	require.NoError(t, svc.End(ctx, w, []byte("d1")))
	assert.Equal(t, before, state(t, svc))

	assert.False(t, write(t, svc, "connector:a", "d2"), "changed content is not a restamp")
	assert.Equal(t, before.Version+1, state(t, svc).Version)
}

// Rows a writer has not re-stamped for longer than a liveness window have left
// the load set. Writing them again re-creates them, whatever the digest says.
func TestRestampClaimExpiresWithTheLivenessWindow(t *testing.T) {
	svc, repo := newService()
	write(t, svc, "connector:a", "d1")
	repo.Age("connector:a", loadset.RestampWindow-time.Minute)
	assert.True(t, write(t, svc, "connector:a", "d1"))
	repo.Age("connector:a", loadset.RestampWindow-time.Minute)
	assert.True(t, write(t, svc, "connector:a", "d1"), "a restamp that wrote the rows again renews the claim")

	before := state(t, svc).Version
	repo.Age("connector:a", loadset.RestampWindow+time.Minute)
	assert.False(t, write(t, svc, "connector:a", "d1"))
	assert.Equal(t, before+1, state(t, svc).Version)
}

// A restamp may write nothing. A chain of such claims must not keep the claim
// alive: nobody stamped the rows, so they age out of the load set all the same.
func TestRestampWindowCountsFromTheLastPhysicalWrite(t *testing.T) {
	svc, repo := newService()
	write(t, svc, "connector:a", "d1")
	written, _ := repo.Row("connector:a")

	third := loadset.RestampWindow / 3
	repo.Age("connector:a", third)
	require.True(t, claim(t, svc, "connector:a", "d1"))
	repo.Age("connector:a", third)
	require.True(t, claim(t, svc, "connector:a", "d1"))
	row, _ := repo.Row("connector:a")
	assert.Equal(t, written.WrittenAt.Add(-2*third), row.WrittenAt, "a claim that wrote nothing must not move the write time")
	assert.True(t, row.OpenedAt.After(row.WrittenAt), "the claim itself is still recorded")

	before := state(t, svc).Version
	repo.Age("connector:a", third+time.Minute)
	assert.False(t, claim(t, svc, "connector:a", "d1"),
		"the rows were last written a full window ago, however recent the last claim")
	assert.Equal(t, before+1, state(t, svc).Version)
}

// The write time is evidence only when the whole set went in cleanly.
func TestOnlyACompleteWriteRecordsWhenItWasMade(t *testing.T) {
	ctx := context.Background()
	svc, repo := newService()
	writtenAt := func() time.Time {
		row, _ := repo.Row("k")
		return row.WrittenAt
	}

	failed, err := svc.Begin(ctx, "k", []byte("d1"), 0)
	require.NoError(t, err)
	require.NoError(t, svc.End(ctx, failed, nil))
	assert.True(t, writtenAt().IsZero(), "a write that failed part-way")

	a, err := svc.Begin(ctx, "k", []byte("d1"), 0)
	require.NoError(t, err)
	b, err := svc.Begin(ctx, "k", []byte("d1"), 0)
	require.NoError(t, err)
	require.NoError(t, svc.End(ctx, a, []byte("d1")))
	require.NoError(t, svc.End(ctx, b, []byte("d1")))
	assert.True(t, writtenAt().IsZero(), "two runs that overlapped")

	write(t, svc, "k", "d1")
	first := writtenAt()
	require.False(t, first.IsZero())
	repo.Age("k", time.Hour)

	w, err := svc.Begin(ctx, "k", []byte("d1"), 0)
	require.NoError(t, err)
	require.True(t, w.Restamp)
	require.NoError(t, svc.End(ctx, w, nil))
	assert.Equal(t, first.Add(-time.Hour), writtenAt(), "a restamp whose write failed or was left out")

	require.True(t, write(t, svc, "k", "d1"))
	assert.True(t, writtenAt().After(first.Add(-time.Hour)), "a restamp that wrote the set again")

	last := writtenAt()
	crashed, err := svc.Begin(ctx, "k", []byte("d2"), 0) // dies before End
	require.NoError(t, err)
	require.False(t, crashed.Restamp)
	assert.Equal(t, last, writtenAt(), "an intent left open carries the digest it found, and so the time of the write that digest describes")

	// What keeps that carried pair from being claimed is the open intent, not a
	// missing time.
	over, err := svc.Begin(ctx, "k", []byte("d1"), 0)
	require.NoError(t, err)
	assert.False(t, over.Restamp, "an identical set is still written while another run of the key is in flight")
}

func TestStreamedWriteBumpsOnlyWhenDigestDiffers(t *testing.T) {
	ctx := context.Background()
	svc, _ := newService()
	run := func(digest []byte) uint64 {
		w, err := svc.Begin(ctx, "correlate", nil, 0)
		require.NoError(t, err)
		require.False(t, w.Restamp, "a write with no digest up front always records its intent")
		require.True(t, state(t, svc).WritesOpen)
		require.NoError(t, svc.End(ctx, w, digest))
		return state(t, svc).Version
	}
	v1 := run([]byte("e1"))
	assert.Equal(t, v1, run([]byte("e1")), "same edge set: no bump")
	v2 := run([]byte("e2"))
	assert.Greater(t, v2, v1)
	v3 := run(nil)
	assert.Greater(t, v3, v2, "unknown content always bumps")
	assert.Greater(t, run([]byte("e2")), v3, "a digest is not trusted after an unknown write")
}

// A writer that died leaves its intent open. The next run of the same key must
// bump even when its digest equals the stored one: the dead run may have left
// different rows behind.
func TestRunAfterCrashedRunBumps(t *testing.T) {
	ctx := context.Background()
	svc, _ := newService()
	write(t, svc, "connector:a", "d1")

	_, err := svc.Begin(ctx, "connector:a", []byte("d2"), 0) // dies before End
	require.NoError(t, err)
	crashed := state(t, svc)
	require.True(t, crashed.WritesOpen)

	assert.False(t, write(t, svc, "connector:a", "d1"), "an open intent forbids the restamp claim")
	recovered := state(t, svc)
	assert.False(t, recovered.WritesOpen)
	assert.Greater(t, recovered.Version, crashed.Version)

	assert.False(t, write(t, svc, "connector:a", "d1"), "the overlapped run stored no digest")
	assert.True(t, write(t, svc, "connector:a", "d1"), "restamps resume after one clean run")
}

func TestOverlappingRunsStoreNoDigest(t *testing.T) {
	ctx := context.Background()
	svc, repo := newService()
	a, err := svc.Begin(ctx, "k", []byte("da"), 0)
	require.NoError(t, err)
	b, err := svc.Begin(ctx, "k", []byte("db"), 0)
	require.NoError(t, err)
	require.NoError(t, svc.End(ctx, a, []byte("da")))
	assert.True(t, state(t, svc).WritesOpen, "the later run is still writing")
	require.NoError(t, svc.End(ctx, b, []byte("db")))

	row, ok := repo.Row("k")
	require.True(t, ok)
	assert.Nil(t, row.Digest, "interleaved rows match neither digest")
	assert.False(t, row.Open)
	assert.Equal(t, uint64(3), state(t, svc).Version, "both ends bump")
}

// A run that begins after a restamp was claimed may have had its rows
// overwritten by the restamp's older copies.
func TestRestampInterleavedWithChangedRunInvalidates(t *testing.T) {
	ctx := context.Background()
	svc, repo := newService()
	write(t, svc, "k", "d1")

	restamp, err := svc.Begin(ctx, "k", []byte("d1"), 0)
	require.NoError(t, err)
	require.True(t, restamp.Restamp)
	changed, err := svc.Begin(ctx, "k", []byte("d2"), 0)
	require.NoError(t, err)
	before := state(t, svc).Version
	require.NoError(t, svc.End(ctx, restamp, []byte("d1")))
	assert.Greater(t, state(t, svc).Version, before)
	require.NoError(t, svc.End(ctx, changed, []byte("d2")))

	row, _ := repo.Row("k")
	assert.Nil(t, row.Digest)
	assert.False(t, write(t, svc, "k", "d2"))
}

func TestOnceWriteAlwaysBumpsAndLeavesNoRow(t *testing.T) {
	ctx := context.Background()
	svc, _ := newService()
	before := state(t, svc)
	w, err := svc.BeginOnce(ctx)
	require.NoError(t, err)
	assert.True(t, state(t, svc).WritesOpen)
	require.NoError(t, svc.End(ctx, w, nil))
	after := state(t, svc)
	assert.False(t, after.WritesOpen)
	assert.Equal(t, before.Version+1, after.Version)
}

// A delete can remove rows any key owns. The owner's next identical write
// re-creates them, which is a content change its own digest cannot see.
func TestDestructiveWriteForgetsEveryDigest(t *testing.T) {
	ctx := context.Background()
	svc, _ := newService()
	write(t, svc, "connector:a", "d1")
	inFlight, err := svc.Begin(ctx, "connector:b", []byte("d9"), 0)
	require.NoError(t, err)

	w, err := svc.BeginOnce(ctx)
	require.NoError(t, err)
	require.NoError(t, svc.EndDestructive(ctx, w))

	assert.False(t, write(t, svc, "connector:a", "d1"), "a restamp after a delete would hide re-created rows")
	require.NoError(t, svc.End(ctx, inFlight, []byte("d9")))
	assert.False(t, write(t, svc, "connector:b", "d9"), "a run open during the delete stored no digest")
}

func TestHoldKeepsTheWorkerLoadingUntilReaped(t *testing.T) {
	ctx := context.Background()
	repo := loadsettest.NewRepo()
	svc := loadset.NewService(repo)
	write(t, svc, "connector:a", "d1")
	require.NoError(t, svc.Hold(ctx))
	held := state(t, svc)
	assert.True(t, held.WritesOpen)
	assert.False(t, write(t, svc, "connector:a", "d1"), "the hold forgets digests")
	assert.True(t, write(t, svc, "connector:a", "d1"))

	// Reaped once it is older than the abandonment bound.
	require.NoError(t, repo.Reap(ctx, time.Now().Add(time.Hour)))
	reaped := state(t, svc)
	assert.False(t, reaped.WritesOpen)
	assert.Greater(t, reaped.Version, held.Version, "the reap bumps: the last load under the hold may predate the delete")
	assert.False(t, write(t, svc, "connector:a", "d1"), "the reap forgets digests again")
}

func TestStateLeavesRecentIntentsOpen(t *testing.T) {
	ctx := context.Background()
	svc, _ := newService()
	_, err := svc.BeginOnce(ctx)
	require.NoError(t, err)
	assert.True(t, state(t, svc).WritesOpen)
	assert.True(t, state(t, svc).WritesOpen, "State must not reap an intent younger than the bound")
}

// The overlap hazard of skipping an identical publication: a newer run that
// restamps writes nothing, so an older overlapping run that began later would
// publish older rows last. seq refuses it.
func TestOlderSourceVersionIsSupersededByAcknowledgedNewerOne(t *testing.T) {
	ctx := context.Background()
	svc, _ := newService()
	first, err := svc.Begin(ctx, "finding_risk", []byte("d1"), 10)
	require.NoError(t, err)
	require.NoError(t, svc.End(ctx, first, []byte("d1")))
	version := state(t, svc).Version

	newer, err := svc.Begin(ctx, "finding_risk", []byte("d1"), 30)
	require.NoError(t, err)
	require.True(t, newer.Restamp)

	older, err := svc.Begin(ctx, "finding_risk", []byte("d2"), 20)
	require.NoError(t, err)
	assert.True(t, older.Superseded, "an older source version must not write after a newer one was acknowledged")
	require.NoError(t, svc.End(ctx, older, []byte("d2")))
	require.NoError(t, svc.End(ctx, newer, []byte("d1")))
	assert.Equal(t, version, state(t, svc).Version)

	// The older run first: it is in flight, so the newer one may not restamp.
	slow, err := svc.Begin(ctx, "finding_risk", []byte("d3"), 40)
	require.NoError(t, err)
	require.False(t, slow.Restamp)
	fresh, err := svc.Begin(ctx, "finding_risk", []byte("d1"), 50)
	require.NoError(t, err)
	assert.False(t, fresh.Restamp, "a restamp while an older run is in flight would let that run publish last")
	assert.False(t, fresh.Superseded)
}

func TestBeginRejectsEmptyKey(t *testing.T) {
	svc, _ := newService()
	_, err := svc.Begin(context.Background(), "", nil, 0)
	require.Error(t, err)
}
