package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/vulngraph/vulngraph/internal/collect/aws"
)

// Requests share a queued read. A running read might already predate the discrepancy.
func (e *Enqueuer) RequestGroupRefresh(ctx context.Context, connectorID, account, region, groupID string) (int64, error) {
	change := aws.SecurityGroupChange{Account: account, Region: region, GroupID: groupID}
	if !change.Valid() {
		return 0, errors.New("invalid security group identity")
	}
	r, err := e.client.Insert(ctx, SyncConnectorArgs{ConnectorID: connectorID, SecurityGroupChange: &change, TrackRefresh: true, Trigger: syncTriggerManual}, nil)
	if err != nil {
		return 0, fmt.Errorf("enqueue group refresh: %w", err)
	}
	if !futureSyncCoversChange(r) {
		return 0, nil // already fetched; no future observation promised
	}
	return r.Job.ID, nil
}

// RequestConnectorRefresh shares the ordinary full-sync unique key. A future
// untracked job can reread the connector but cannot supply a graph receipt.
func (e *Enqueuer) RequestConnectorRefresh(ctx context.Context, id string) (int64, error) {
	r, err := e.client.Insert(ctx, SyncConnectorArgs{ConnectorID: id, ConnectorReceipt: true, Trigger: syncTriggerManual}, nil)
	if err != nil {
		return 0, fmt.Errorf("enqueue connector refresh: %w", err)
	}
	var a SyncConnectorArgs
	if err := json.Unmarshal(r.Job.EncodedArgs, &a); err != nil {
		return 0, err
	}
	if !a.ConnectorReceipt || !futureSyncCoversChange(r) {
		return 0, nil
	}
	return r.Job.ID, nil
}

// Only the completed parent's recorded output is followed. Failed attempts can
// leave an idempotent child queued but cannot certify any stage of a later read.
func queueRefreshStage(ctx context.Context, args river.JobArgs) error {
	client, err := river.ClientFromContextSafely[pgx.Tx](ctx)
	if err != nil {
		return err
	}
	r, err := client.Insert(ctx, args, nil)
	if err != nil {
		return fmt.Errorf("queue refresh successor: %w", err)
	}
	return river.RecordOutput(ctx, r.Job.ID)
}

type refreshJobReader interface {
	JobGet(context.Context, int64) (*rivertype.JobRow, error)
}

func (e *Enqueuer) GroupRefreshStatus(ctx context.Context, id int64) (string, string, error) {
	return groupRefreshStatus(ctx, e.client, id)
}

func groupRefreshStatus(ctx context.Context, client refreshJobReader, id int64) (string, string, error) {
	next := id
	stages := []string{"provider_read_and_findings", "partial_correlation", "worker_graph"}
	for index := range stages {
		stage := stages[index]
		job, err := client.JobGet(ctx, next)
		if errors.Is(err, river.ErrNotFound) {
			return stage, "unavailable", nil
		}
		if err != nil {
			return "", "", fmt.Errorf("read refresh job: %w", err)
		}
		if index == 0 && refreshJobMatches(job, "connector_inventory", id) {
			stage = "connector_inventory"
			stages[1] = "full_correlation"
		}
		if !refreshJobMatches(job, stage, id) {
			return "", "", errors.New("unknown refresh")
		}
		if job.State != rivertype.JobStateCompleted {
			return stage, string(job.State), nil
		}
		if stage == "connector_inventory" && string(job.Output()) == `"partial_inventory"` {
			return stage, "partial_inventory", nil
		}
		if stage == "worker_graph" {
			var result string
			if json.Unmarshal(job.Output(), &result) == nil && (result == "worker_graph_ready" || result == "graph_disabled") {
				return stage, result, nil
			}
		} else if json.Unmarshal(job.Output(), &next) == nil && next > 0 && next != job.ID {
			continue
		}
		return stage, "unconfirmed", nil
	}
	return "", "", errors.New("invalid refresh chain")
}

func refreshJobMatches(j *rivertype.JobRow, stage string, id int64) bool {
	switch stage {
	case "connector_inventory":
		var a SyncConnectorArgs
		return j.Kind == a.Kind() && json.Unmarshal(j.EncodedArgs, &a) == nil && a.ConnectorReceipt && a.SecurityGroupChange == nil && !a.TrackRefresh
	case "provider_read_and_findings":
		var a SyncConnectorArgs
		return j.Kind == a.Kind() && json.Unmarshal(j.EncodedArgs, &a) == nil && a.TrackRefresh && a.SecurityGroupChange != nil
	case "partial_correlation", "full_correlation":
		var a CorrelateArgs
		return j.Kind == a.Kind() && json.Unmarshal(j.EncodedArgs, &a) == nil && a.RefreshID == id && (stage == "partial_correlation" && len(a.ChangedIDs) == 1 || stage == "full_correlation" && len(a.ChangedIDs) == 0)
	default:
		var a EngineRebuildArgs
		return j.Kind == a.Kind() && json.Unmarshal(j.EncodedArgs, &a) == nil && a.RefreshID == id
	}
}
