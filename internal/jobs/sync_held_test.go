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
		Assets:   make([]asset.Asset, 3),
		Edges:    make([]asset.Edge, 2),
		Findings: make([]finding.Finding, 5),
	}
	assert.Equal(t, int64(10*syncHeldBytesPerRow), syncHeldBytes(res))
	assert.Zero(t, syncHeldBytes(collect.Result{}))
}
