package jobs

import (
	"testing"

	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/assert"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
)

func TestHeldKeyNamesOnlyConnectorSyncs(t *testing.T) {
	cases := map[string]struct {
		job  rivertype.JobRow
		want string
	}{
		"a connector sync is keyed by its connector": {
			rivertype.JobRow{Kind: "sync_connector", EncodedArgs: []byte(`{"connector_id":"c-1"}`)}, "c-1"},
		"another sync-class job is not keyed": {
			rivertype.JobRow{Kind: "discover_aws_orgs", EncodedArgs: []byte(`{"connector_id":"c-1"}`)}, ""},
		"an enrichment job is not keyed": {
			rivertype.JobRow{Kind: "enrich_batch", EncodedArgs: []byte(`{"shard":3}`)}, ""},
		"arguments that do not parse are not keyed": {
			rivertype.JobRow{Kind: "sync_connector", EncodedArgs: []byte(`{`)}, ""},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, tc.want, heldKey(&tc.job))
		})
	}
}

func TestSyncHeldBytesCountsEveryCollectedRow(t *testing.T) {
	res := collect.Result{
		Assets:      make([]asset.Asset, 3),
		Edges:       make([]asset.Edge, 2),
		Findings:    make([]finding.Finding, 5),
		OCITerminal: make([]collect.TerminalAsset, 1),
	}
	assert.Equal(t, int64(11*syncHeldBytesPerRow), syncHeldBytes(res, streamedFindings{}))
	assert.Zero(t, syncHeldBytes(collect.Result{}, streamedFindings{}))
}

// A streamed sync holds one batch of findings at a time and, of the rest, only
// what it keeps once they are recorded: far less than a row each.
func TestSyncHeldBytesOfAStreamedCollection(t *testing.T) {
	res := collect.Result{Assets: make([]asset.Asset, 3), Edges: make([]asset.Edge, 2)}
	streamed := streamedFindings{used: true, recorded: 1000, largestBatch: 10}
	want := int64(15*syncHeldBytesPerRow + 1000*syncHeldBytesPerRecordedFinding)
	assert.Equal(t, want, syncHeldBytes(res, streamed))

	res.Findings = make([]finding.Finding, 1000)
	assert.Less(t, want, syncHeldBytes(res, streamedFindings{}), "the same findings held as one slice claim more")
}
