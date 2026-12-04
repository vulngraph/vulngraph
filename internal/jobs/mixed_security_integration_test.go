//go:build integration

package jobs

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
)

// The three input files are produced by TestMixedAWSInventory,
// TestMixedGitHubInventory and TestMixedHelmInventory.
// Replay each through its normal connector type. The background uses the SDK.
type mixedCollector struct {
	kind       connector.Type
	background collect.Collector
}

func (m mixedCollector) Collect(ctx context.Context, cfg map[string]string) (collect.Result, error) {
	if m.kind == connector.TypeAWS && cfg["mixed"] != "true" {
		return m.background.Collect(ctx, cfg)
	}
	if m.kind == connector.TypeKubernetes {
		if err := collect.ObserveKubernetesIdentity(ctx, "mixed", "fixture-mixed-uid"); err != nil {
			return collect.Result{}, err
		}
	}
	var result collect.Result
	b, err := os.ReadFile(filepath.Join(os.Getenv("PERF_ENVELOPE_DIR"), string(m.kind)+".json"))
	if err != nil {
		return result, err
	}
	err = json.Unmarshal(b, &result)
	return result, err
}

func verifyMixedSecurity(t *testing.T, ctx context.Context, pool *pgxpool.Pool, client *river.Client[pgx.Tx], cipher *connector.Cipher, findings *finding.Service, inv *asset.Service, product *deploymentObservation) {
	t.Helper()
	start := time.Now()
	wait := func(id int64) {
		t.Helper()
		deadline := time.Now().Add(45 * time.Second)
		for {
			var state string
			var errors int
			require.NoError(t, pool.QueryRow(ctx, "SELECT state,COALESCE(cardinality(errors),0) FROM river_job WHERE id=$1", id).Scan(&state, &errors))
			require.Zero(t, errors, "job %d (%s)", id, state)
			if state == "completed" {
				return
			}
			require.True(t, time.Now().Before(deadline), "job %d still %s", id, state)
			time.Sleep(100 * time.Millisecond)
		}
	}
	var ids []int64
	for _, kind := range []connector.Type{connector.TypeAWS, connector.TypeGitHub, connector.TypeKubernetes} {
		id := uuid.NewString()
		encrypted, err := cipher.EncryptWithAAD([]byte(`{"mixed":"true","cluster_name":"mixed"}`), []byte("connector:"+id))
		require.NoError(t, err)
		_, err = pool.Exec(ctx, "INSERT INTO connectors(id,type,name,config_enc) VALUES($1,$2,$3,$4)", id, kind, "mixed-"+string(kind), encrypted)
		require.NoError(t, err)
		job, err := client.Insert(ctx, SyncConnectorArgs{ConnectorID: id}, nil)
		require.NoError(t, err)
		ids = append(ids, job.Job.ID)
	}
	for _, id := range ids {
		wait(id)
	}
	// Stage correctness: dispatch the ordinary advisory worker after the three
	// syncs. Automatic discovery latency is measured by TestAWSDeploymentObservation.
	job, err := client.Insert(ctx, RefreshOSVArgs{}, nil)
	require.NoError(t, err)
	if job.UniqueSkippedAsDuplicate {
		// Startup already scheduled the daily singleton. Move that same row
		// forward for this explicitly dispatched stage measurement.
		require.Equal(t, "scheduled", string(job.Job.State))
		_, err = client.JobRetry(ctx, job.Job.ID)
		require.NoError(t, err)
	}
	wait(job.Job.ID)
	require.Positive(t, product.queries.Load())
	handler := finding.NewHandler(findings, nil)
	for _, c := range []struct{ source, check, positive, negative string }{
		{"cspm", "aws-ec2-imdsv2-not-required", "i-exposed", "i-restricted"},
		{"cspm", "aws-security-group-world-open-admin-port", "sg-exposed", "sg-restricted"},
		{"cspm", "k8s-privileged-container", "mixed/pod/payments/privileged", "mixed/pod/payments/restricted"},
		{"supply_chain", fixtureCVE, "pkg:pypi/requests@2.19.0", "pkg:pypi/requests@2.32.0"},
	} {
		for i, id := range []string{c.positive, c.negative} {
			// Wire fields use snake_case.
			var wire struct {
				Items []struct {
					Source     string
					CheckID    string `json:"check_id"`
					ResourceID string `json:"resource_id"`
				}
				NextCursor string `json:"next_cursor"`
			}
			vals := url.Values{"source": {c.source}, "resource_id": {id}, "check_id": {c.check}}
			observedJSON(t, ctx, handler.List, "GET", "/api/findings?"+vals.Encode(), nil, &wire)
			require.Empty(t, wire.NextCursor)
			require.Len(t, wire.Items, 1-i, "%s %s", c.check, id)
			if i == 0 {
				item := wire.Items[0]
				require.Equal(t, c.source, item.Source)
				require.Equal(t, c.check, item.CheckID)
				require.Equal(t, id, item.ResourceID)
			}
		}
		t.Logf("%s: %s detected, %s clear", c.check, c.positive, c.negative)
	}
	for i, id := range []string{"pkg:pypi/requests@2.19.0", "pkg:pypi/requests@2.32.0"} {
		edges, err := inv.EdgesOut(ctx, fmt.Sprintf("org/repo%d", i), "depends_on")
		require.NoError(t, err)
		require.Len(t, edges, 1)
		require.Equal(t, id, edges[0].DstID)
	}
	t.Logf("mixed syncs, explicit advisory refresh and eight finding reads verified in %s", time.Since(start))
}
