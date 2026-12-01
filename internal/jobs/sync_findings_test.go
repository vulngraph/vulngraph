package jobs

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// chunkRecorder keeps a copy of every chunk it is handed and reports the
// chunk's first finding as new and its last as changed. failAt is the 1-based
// call that fails; 0 never fails.
type chunkRecorder struct {
	fakeRecorder
	failAt int
}

func (c *chunkRecorder) RecordObservedChanges(ctx context.Context, fs []finding.Finding, diff finding.ObservationDiff) (finding.ObservedChanges, error) {
	if _, err := c.fakeRecorder.RecordObservedChanges(ctx, fs, diff); err != nil {
		return finding.ObservedChanges{}, err
	}
	if len(c.batches) == c.failAt {
		return finding.ObservedChanges{}, errChunkFailed
	}
	return finding.ObservedChanges{
		New:     []finding.ObservedRef{{ID: fs[0].ID, Source: fs[0].Source}},
		Changed: []finding.ObservedRef{{ID: fs[len(fs)-1].ID, Source: fs[len(fs)-1].Source}},
	}, nil
}

var errChunkFailed = errors.New("stored versions unreadable")

func chunkFixture(prefix string, n int) []finding.Finding {
	out := make([]finding.Finding, n)
	for i := range out {
		out[i] = finding.Finding{ID: fmt.Sprintf("%s-%d", prefix, i), Source: "aws_guardduty", Title: "t",
			Metadata: map[string]string{"k": "v"}}
	}
	return out
}

func noDiff() finding.ObservationDiff { return observationDiff(map[string]bool{}) }

func TestRecordedFindings_ChunkBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name   string
		n      int
		chunks []int
	}{
		{"none", 0, nil},
		{"one finding", 1, []int{1}},
		{"exactly one chunk", findingRecordChunk, []int{findingRecordChunk}},
		{"one over", findingRecordChunk + 1, []int{findingRecordChunk, 1}},
		{"two chunks and a tail", 2*findingRecordChunk + 3, []int{findingRecordChunk, findingRecordChunk, 3}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			found := chunkFixture("f", tc.n)
			rec := &chunkRecorder{}
			var recorded recordedFindings
			require.NoError(t, recorded.record(context.Background(), rec, nil, found, noDiff(), ""))

			var sizes []int
			var wantNew, wantChanged []finding.ObservedRef
			for _, b := range rec.batches {
				sizes = append(sizes, len(b))
				wantNew = append(wantNew, finding.ObservedRef{ID: b[0].ID, Source: "aws_guardduty"})
				wantChanged = append(wantChanged, finding.ObservedRef{ID: b[len(b)-1].ID, Source: "aws_guardduty"})
			}
			require.Equal(t, tc.chunks, sizes)
			require.Equal(t, tc.n, recorded.count)
			require.Equal(t, wantNew, recorded.changes.New, "every chunk's changes are kept, in order")
			require.Equal(t, wantChanged, recorded.changes.Changed)

			require.Len(t, recorded.emitted, tc.n)
			for i, f := range rec.all() {
				require.Equal(t, fmt.Sprintf("f-%d", i), f.ID, "chunks are recorded in order, none skipped or repeated")
				require.Equal(t, "v", f.Metadata["k"], "the recorder is handed the payload, not a cleared row")
				require.True(t, recorded.emitted[f.ID])
			}
			for i := range found {
				require.Zero(t, found[i], "a recorded finding's payload is released")
			}
		})
	}
}

// A sweep records several inputs (check, provider-native and CIEM findings)
// into one accumulator: the changes and IDs of all of them are kept.
func TestRecordedFindings_AccumulatesAcrossInputs(t *testing.T) {
	rec := &chunkRecorder{}
	var recorded recordedFindings
	require.NoError(t, recorded.record(context.Background(), rec, nil, chunkFixture("check", 2), noDiff(), ""))
	require.NoError(t, recorded.record(context.Background(), rec, nil, chunkFixture("provider", 3), noDiff(), ""))
	require.NoError(t, recorded.record(context.Background(), rec, nil, nil, noDiff(), ""))

	require.Equal(t, 5, recorded.count)
	require.Equal(t, findingIDs(append(chunkFixture("check", 2), chunkFixture("provider", 3)...)), recorded.emitted)
	require.Equal(t, []finding.ObservedRef{{ID: "check-0", Source: "aws_guardduty"}, {ID: "provider-0", Source: "aws_guardduty"}}, recorded.changes.New)
	require.Equal(t, []finding.ObservedRef{{ID: "check-1", Source: "aws_guardduty"}, {ID: "provider-2", Source: "aws_guardduty"}}, recorded.changes.Changed)
}

// The carry reads a finding's check and resource, so it must run on each chunk
// before the chunk is cleared, and on every chunk.
func TestRecordedFindings_CarriesSuppressionsInEveryChunk(t *testing.T) {
	found := chunkFixture("f", findingRecordChunk+1)
	superseding := func(resource string) finding.Finding {
		return finding.Finding{ID: dbutil.DeterministicID("aws-s3-public-read", resource), CheckID: "aws-s3-public-read", ResourceID: resource}
	}
	found[0], found[findingRecordChunk] = superseding("first"), superseding("second")
	want := [][2]string{
		{found[0].ID, dbutil.DeterministicID("aws-s3-public-bucket", "first")},
		{found[findingRecordChunk].ID, dbutil.DeterministicID("aws-s3-public-bucket", "second")},
	}

	carrier := &recordingCarrier{}
	var recorded recordedFindings
	require.NoError(t, recorded.record(context.Background(), &chunkRecorder{}, carrier, found, noDiff(), ""))
	require.Equal(t, want, carrier.calls)
}

// Provenance is stamped on the chunk the recorder is handed, keeping metadata
// the collector set; an input with no provenance is stored as it came.
func TestRecordedFindings_StampsProvenancePerChunk(t *testing.T) {
	found := chunkFixture("f", findingRecordChunk+1)
	found[0].Metadata = nil
	rec := &chunkRecorder{}
	var recorded recordedFindings
	require.NoError(t, recorded.record(context.Background(), rec, nil, found, noDiff(), "conn-a"))
	got := rec.all()
	require.Len(t, got, findingRecordChunk+1)
	for _, f := range got {
		require.Equal(t, "conn-a", f.Metadata[finding.ProvenanceConnectorKey])
	}
	require.Equal(t, "v", got[1].Metadata["k"], "existing metadata is kept")

	plain := &chunkRecorder{}
	require.NoError(t, recorded.record(context.Background(), plain, nil, []finding.Finding{{ID: "check"}}, noDiff(), ""))
	require.Nil(t, plain.all()[0].Metadata)
}

// A failing chunk is returned and nothing after it is attempted. What the
// accumulator holds is the chunks that were stored and no more: the failing
// chunk is not counted, not carried, and not in the emitted set.
func TestRecordedFindings_FailingChunkStopsAndIsReturned(t *testing.T) {
	found := chunkFixture("f", 2*findingRecordChunk+1)
	found[findingRecordChunk] = finding.Finding{ID: "superseding", CheckID: "aws-s3-public-read", ResourceID: "site"}
	rec := &chunkRecorder{failAt: 2}
	carrier := &recordingCarrier{}
	var recorded recordedFindings

	err := recorded.record(context.Background(), rec, carrier, found, noDiff(), "")
	require.ErrorIs(t, err, errChunkFailed)
	require.Len(t, rec.batches, 2, "the chunk after the failure is not attempted")
	require.Equal(t, findingRecordChunk, recorded.count)
	require.Len(t, recorded.emitted, findingRecordChunk)
	require.False(t, recorded.emitted["superseding"])
	require.Equal(t, []finding.ObservedRef{{ID: "f-0", Source: "aws_guardduty"}}, recorded.changes.New)
	require.Empty(t, carrier.calls, "a chunk that was not stored carries nothing")
}

func TestFindingIDs(t *testing.T) {
	require.Empty(t, findingIDs(nil))
	require.Equal(t, map[string]bool{"a": true, "b": true}, findingIDs([]finding.Finding{{ID: "a"}, {ID: "b"}, {ID: "a"}}))
}
