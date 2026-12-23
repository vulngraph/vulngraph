package jobs

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
)

// scriptedStreamer hands its batches to emit in order and then returns res and
// err. swallow makes it break the contract: it ignores emit's error.
type scriptedStreamer struct {
	batches [][]finding.Finding
	res     collect.Result
	err     error
	swallow bool
	handed  int
}

func (s *scriptedStreamer) Collect(ctx context.Context, cfg map[string]string) (collect.Result, error) {
	return collect.CollectAll(ctx, s, cfg)
}

func (s *scriptedStreamer) CollectStream(_ context.Context, _ map[string]string, emit func([]finding.Finding) error) (collect.Result, error) {
	for _, batch := range s.batches {
		s.handed++
		if err := emit(batch); err != nil && !s.swallow {
			return collect.Result{}, err
		}
	}
	return s.res, s.err
}

// wholeResultCollector returns its findings in the Result.
type wholeResultCollector struct{ res collect.Result }

func (c wholeResultCollector) Collect(context.Context, map[string]string) (collect.Result, error) {
	return c.res, nil
}

// diffRecorder is chunkRecorder that also keeps the diff of every call.
type diffRecorder struct {
	chunkRecorder
	diffs []finding.ObservationDiff
}

func (d *diffRecorder) RecordObservedChanges(ctx context.Context, fs []finding.Finding, diff finding.ObservationDiff) (finding.ObservedChanges, error) {
	d.diffs = append(d.diffs, diff)
	return d.chunkRecorder.RecordObservedChanges(ctx, fs, diff)
}

func onAsset(found []finding.Finding, resourceID string) []finding.Finding {
	for i := range found {
		found[i].ResourceID = resourceID
	}
	return found
}

// A streamed batch is recorded as it arrives, stamped with the connector, and
// released. Everything else of the Result reaches the sync untouched, and the
// accumulator holds every streamed ID: the reconciles read it to decide what
// the listing did not return.
func TestCollectInventory_RecordsAndReleasesStreamedBatches(t *testing.T) {
	first, second := onAsset(chunkFixture("a", 3), "asset-1"), onAsset(chunkFixture("b", 2), "asset-2")
	streamer := &scriptedStreamer{batches: [][]finding.Finding{first, second, nil},
		res: collect.Result{Assets: []asset.Asset{{ID: "asset-1"}, {ID: "asset-2"}}, Edges: []asset.Edge{{SrcID: "asset-1"}}, Partial: true}}
	rec := &diffRecorder{}
	var recorded recordedFindings

	res, stream, err := collectInventory(t.Context(), t.Context(), streamer, nil, &recorded, rec, nil, "conn-a")
	require.NoError(t, err)
	require.Equal(t, streamer.res, res)
	require.Empty(t, res.Findings, "streamed findings are not in the Result")
	require.Equal(t, streamedFindings{used: true, recorded: 5, largestBatch: 3}, stream)

	got := rec.all()
	require.Len(t, rec.batches, 2, "an empty batch records nothing")
	require.Len(t, got, 5)
	for i, id := range []string{"a-0", "a-1", "a-2", "b-0", "b-1"} {
		require.Equal(t, id, got[i].ID)
		require.Equal(t, "v", got[i].Metadata["k"], "the recorder is handed the payload")
		require.Equal(t, "conn-a", got[i].Metadata[finding.ProvenanceConnectorKey])
		require.True(t, recorded.emitted[id])
	}
	require.Len(t, recorded.emitted, 5)
	require.Equal(t, 5, recorded.count)
	require.Equal(t, []finding.ObservedRef{{ID: "a-0", Source: "aws_guardduty"}, {ID: "b-0", Source: "aws_guardduty"}}, recorded.changes.New)
	require.Equal(t, []finding.ObservedRef{{ID: "a-2", Source: "aws_guardduty"}, {ID: "b-1", Source: "aws_guardduty"}}, recorded.changes.Changed)
	for _, batch := range [][]finding.Finding{first, second} {
		for i := range batch {
			require.Zero(t, batch[i], "a recorded batch's payload is released")
		}
	}

	// The asset diff is not known while the collector runs, so no asset is
	// treated as changed: an identical row is unchanged whatever its asset.
	same := finding.Finding{ID: "a-0", Source: "aws_guardduty", ResourceID: "asset-1"}
	require.Len(t, rec.diffs, 2)
	for _, diff := range rec.diffs {
		require.True(t, diff.Unchanged(same, same))
	}
}

func TestCollectInventory_CarriesSuppressionsOfStreamedFindings(t *testing.T) {
	batch := []finding.Finding{{ID: "new", CheckID: "aws-s3-public-read", ResourceID: "site"}}
	carrier := &recordingCarrier{}
	var recorded recordedFindings
	_, _, err := collectInventory(t.Context(), t.Context(), &scriptedStreamer{batches: [][]finding.Finding{batch}}, nil, &recorded, &chunkRecorder{}, carrier, "conn-a")
	require.NoError(t, err)
	require.Len(t, carrier.calls, 1)
	require.Equal(t, "new", carrier.calls[0][0])
}

// A collector that does not stream is collected as before: its findings stay in
// the Result for the sync to record once the asset diff is known.
func TestCollectInventory_WholeResultCollectorRecordsNothing(t *testing.T) {
	want := collect.Result{Assets: []asset.Asset{{ID: "asset-1"}}, Findings: chunkFixture("f", 2)}
	rec := &chunkRecorder{}
	var recorded recordedFindings

	res, stream, err := collectInventory(t.Context(), t.Context(), wholeResultCollector{res: want}, nil, &recorded, rec, nil, "conn-a")
	require.NoError(t, err)
	require.Equal(t, want, res)
	require.Equal(t, streamedFindings{}, stream)
	require.Empty(t, rec.batches)
	require.Zero(t, recorded.count)
}

// A batch that could not be stored fails the collection. The batches before it
// stay stored and stay in the accumulator, so the sync can still offer them;
// the failing batch and everything after it are in neither.
func TestCollectInventory_FailedBatchStopsTheCollection(t *testing.T) {
	for name, swallow := range map[string]bool{
		"the collector returns emit's error":  false,
		"the collector swallows emit's error": true,
	} {
		t.Run(name, func(t *testing.T) {
			streamer := &scriptedStreamer{swallow: swallow,
				batches: [][]finding.Finding{chunkFixture("a", 2), chunkFixture("b", 2), chunkFixture("c", 2)}}
			rec := &chunkRecorder{failAt: 2}
			var recorded recordedFindings

			_, stream, err := collectInventory(t.Context(), t.Context(), streamer, nil, &recorded, rec, nil, "conn-a")
			require.ErrorIs(t, err, errChunkFailed, "a sync whose findings were not all stored must not read as collected")
			require.Len(t, rec.batches, 2, "nothing is recorded after the failure, even when the collector carries on")
			if !swallow {
				require.Equal(t, 2, streamer.handed, "emit's error stops the collector")
			}
			require.Equal(t, map[string]bool{"a-0": true, "a-1": true}, recorded.emitted)
			require.Equal(t, 2, stream.recorded)
			require.Equal(t, []finding.ObservedRef{{ID: "a-0", Source: "aws_guardduty"}}, recorded.changes.New)
			require.Equal(t, []finding.ObservedRef{{ID: "a-1", Source: "aws_guardduty"}}, recorded.changes.Changed)
		})
	}
}

// A collector that fails after streaming returns its own error, unwrapped as
// from Collect, and what it streamed stays stored and offerable.
func TestCollectInventory_CollectorErrorAfterBatchesKeepsWhatWasStored(t *testing.T) {
	denied := errors.New("AccessDenied")
	streamer := &scriptedStreamer{batches: [][]finding.Finding{chunkFixture("a", 2)}, err: denied}
	rec := &chunkRecorder{}
	var recorded recordedFindings

	_, stream, err := collectInventory(t.Context(), t.Context(), streamer, nil, &recorded, rec, nil, "conn-a")
	require.Equal(t, denied, err)
	require.True(t, stream.used)
	require.Len(t, rec.all(), 2)
	require.Equal(t, map[string]bool{"a-0": true, "a-1": true}, recorded.emitted)
	require.Len(t, recorded.changes.New, 1)
}

// What was offered is forgotten, so the accumulator cannot offer it twice.
func TestRecordedFindings_OfferForgetsWhatItOffered(t *testing.T) {
	rec := &chunkRecorder{}
	var recorded recordedFindings
	require.NoError(t, recorded.record(t.Context(), rec, nil, chunkFixture("a", 2), noDiff(), ""))
	require.NotEmpty(t, recorded.changes.New)

	recorded.offer(t.Context(), rec)
	require.Equal(t, finding.ObservedChanges{}, recorded.changes)
	require.Len(t, recorded.emitted, 2, "the emitted set is what the reconciles read; it is kept")
	require.Equal(t, 2, recorded.count)
}

func TestChangedAssetsToOffer(t *testing.T) {
	assets := []asset.Asset{{ID: "new"}, {ID: "changed"}, {ID: "unchanged"}}
	stored := map[string]connector.StoredAssetHash{"changed": {}, "unchanged": {}, "gone": {}}
	for _, tc := range []struct {
		name    string
		changed map[string]bool
		stored  map[string]connector.StoredAssetHash
		allNew  bool
		want    []string
	}{
		{"every streamed finding was new: only an asset that was stored and changed",
			map[string]bool{"new": true, "changed": true}, stored, true, []string{"changed"}},
		{"nothing changed", map[string]bool{}, stored, false, nil},
		{"a first sync has only new assets and new findings",
			map[string]bool{"new": true, "changed": true, "unchanged": true}, nil, true, nil},
		{"a failed asset diff is every asset", nil, nil, true, []string{"new", "changed", "unchanged"}},
		// An earlier attempt stored findings for an asset it never ingested.
		// This attempt reads them as unchanged, so only the asset can bring them back.
		{"a streamed finding was already stored: a new asset is offered too",
			map[string]bool{"new": true, "changed": true}, stored, false, []string{"new", "changed"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, changedAssetsToOffer(assets, tc.changed, tc.stored, tc.allNew))
		})
	}
}

// The open findings on the changed assets are offered as one change batch, and
// nothing is read for any other asset.
func TestOfferChangedAssetFindings(t *testing.T) {
	stored := map[string][]finding.Finding{
		"changed":   {{ID: "f-changed", Source: "aws_guardduty"}},
		"unchanged": {{ID: "f-unchanged", Source: "aws_guardduty"}},
	}
	findings, queue := &recheckFindings{byResource: stored}, &recheckQueue{}
	offerChangedAssetFindings(t.Context(), findings, queue, []string{"changed"})
	require.Equal(t, [][]string{{"changed"}}, findings.reads)
	require.Len(t, queue.started, 1)
	require.Equal(t, []finding.ObservedRef{{ID: "f-changed", Source: "aws_guardduty"}}, findings.recorded[queue.started[0]])

	t.Run("no changed asset reads nothing", func(t *testing.T) {
		findings, queue := &recheckFindings{byResource: stored}, &recheckQueue{}
		offerChangedAssetFindings(t.Context(), findings, queue, nil)
		require.Empty(t, findings.reads)
		require.Empty(t, queue.started)
	})
	t.Run("a failed read offers nothing and does not fail the sync", func(t *testing.T) {
		findings, queue := &recheckFindings{byResource: stored, readErr: errChunkFailed}, &recheckQueue{}
		offerChangedAssetFindings(t.Context(), findings, queue, []string{"changed"})
		require.Empty(t, findings.recorded)
		require.Empty(t, queue.started)
	})
	t.Run("without durable admission nothing is recorded", func(t *testing.T) {
		findings := &recheckFindings{byResource: stored}
		offerChangedAssetFindings(t.Context(), findings, nil, []string{"changed"})
		require.Empty(t, findings.reads)
		require.Empty(t, findings.recorded)
	})
}

func TestKubernetesIdentityMissingFromCollectionPreventsPublication(t *testing.T) {
	ctx := collect.WithKubernetesIdentityGate(t.Context(), func(context.Context, string, string) error { return nil })
	batch := chunkFixture("unverified", 2)
	want := collect.Result{Findings: batch}
	for _, producer := range []collect.Collector{wholeResultCollector{res: want}, &scriptedStreamer{batches: [][]finding.Finding{batch}, res: want, swallow: true}} {
		var recorded recordedFindings
		rec := new(chunkRecorder)
		_, _, err := collectInventory(ctx, ctx, producer, nil, &recorded, rec, nil, "wrong-cluster")
		require.ErrorContains(t, err, "before verifying cluster identity")
		require.Empty(t, rec.all())
	}
}
