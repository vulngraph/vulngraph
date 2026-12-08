package jobs

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/collect/aws"
)

type refreshRows map[int64]*rivertype.JobRow

func (r refreshRows) JobGet(_ context.Context, id int64) (*rivertype.JobRow, error) {
	if row, ok := r[id]; ok {
		return row, nil
	}
	return nil, river.ErrNotFound
}
func TestRefreshStatusRequiresCompletedLinkedStages(t *testing.T) {
	row := func(id int64, args river.JobArgs, out any) *rivertype.JobRow {
		a, err := json.Marshal(args)
		require.NoError(t, err)
		md, err := json.Marshal(map[string]any{"output": out})
		require.NoError(t, err)
		return &rivertype.JobRow{ID: id, Kind: args.Kind(), EncodedArgs: a, State: rivertype.JobStateCompleted, Metadata: md}
	}
	jobs := refreshRows{1: row(1, SyncConnectorArgs{TrackRefresh: true, SecurityGroupChange: &aws.SecurityGroupChange{}}, 2),
		2: row(2, CorrelateArgs{ChangedIDs: []string{"sg-example"}, RefreshID: 1}, 3),
		3: row(3, LadybugRebuildArgs{RefreshID: 1}, "worker_graph_ready")}
	status := func(stage, state string) {
		t.Helper()
		s, v, err := groupRefreshStatus(t.Context(), jobs, 1)
		require.NoError(t, err)
		require.Equal(t, stage, s)
		require.Equal(t, state, v)
	}
	status("worker_graph", "worker_graph_ready")
	jobs[1].State = rivertype.JobStateRetryable
	status("provider_read_and_findings", "retryable")
	jobs[1].State = rivertype.JobStateCompleted
	jobs[2].State = rivertype.JobStateDiscarded
	status("partial_correlation", "discarded")
	jobs[2].State = rivertype.JobStateCompleted
	jobs[3].State = rivertype.JobStateRunning
	status("worker_graph", "running")
	jobs[3] = row(3, LadybugRebuildArgs{RefreshID: 1}, "graph_disabled")
	status("worker_graph", "graph_disabled")
	jobs[3].Metadata = []byte("{}")
	status("worker_graph", "unconfirmed")
	jobs[3] = row(3, LadybugRebuildArgs{RefreshID: 123}, "worker_graph_ready")
	_, _, err := groupRefreshStatus(t.Context(), jobs, 1)
	require.Error(t, err)
	_, _, err = groupRefreshStatus(t.Context(), jobs, 2)
	require.Error(t, err)

	jobs[1] = row(1, SyncConnectorArgs{ConnectorID: "project", ConnectorReceipt: true}, 2)
	_, _, err = groupRefreshStatus(t.Context(), jobs, 1)
	require.Error(t, err, "a partial correlate cannot complete a full inventory receipt")
	jobs[2] = row(2, CorrelateArgs{RefreshID: 1}, 3)
	jobs[2].State = rivertype.JobStateRetryable
	status("full_correlation", "retryable")
	jobs[2].State = rivertype.JobStateCompleted
	jobs[3] = row(3, LadybugRebuildArgs{RefreshID: 1}, "worker_graph_ready")
	status("worker_graph", "worker_graph_ready")
	jobs[1] = row(1, SyncConnectorArgs{ConnectorID: "project", ConnectorReceipt: true}, "partial_inventory")
	status("connector_inventory", "partial_inventory")
}
