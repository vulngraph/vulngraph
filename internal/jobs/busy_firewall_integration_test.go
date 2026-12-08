//go:build integration

package jobs

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
	"github.com/vulngraph/vulngraph/internal/app/webhook"
	"github.com/vulngraph/vulngraph/pkg/webhooksig"
)

type firewallReadBarrier struct{ read, release chan struct{} }

// Exercise ordinary change jobs, which carry no tracked administrative refresh receipt.
func checkBusyFirewallDelivery(t *testing.T, client *river.Client[pgx.Tx], conns *connector.Service, id string, source *projectFirewallFixture, graph *graphstore.Service, findings *finding.Service, pool *pgxpool.Pool) {
	ctx := t.Context()
	queue := NewEnqueuer(client)
	receiver := http.NewServeMux()
	receiver.Handle("POST /api/webhooks/connectors/{id}", webhook.NewChangeHandler(conns, queue))
	send := func(delivery string) *httptest.ResponseRecorder {
		body, err := json.Marshal(map[string]string{"connector_id": id, "delivery_id": delivery})
		require.NoError(t, err)
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/webhooks/connectors/"+id, bytes.NewReader(body))
		webhooksig.SetHeaders(req.Header, "local-firewall-relay", time.Now(), body)
		w := httptest.NewRecorder()
		receiver.ServeHTTP(w, req)
		return w
	}
	workerMux := http.NewServeMux()
	graphstore.NewHandler(graph).Register(workerMux)
	worker := httptest.NewServer(workerMux)
	defer worker.Close()
	query := explore.NewHandler(nil, explore.NewLadybugRPCRepo(worker.URL, ""))
	assertExposure := func(net string, want bool) {
		t.Helper()
		body, err := json.Marshal(map[string]string{"query": "MATCH (v:Asset)-[:ExposedToInternet]->(i:Asset) WHERE v.id='project/vm/" + net + "' AND i.id='internet' RETURN count(*) AS n"})
		require.NoError(t, err)
		w := httptest.NewRecorder()
		query.Cypher(w, httptest.NewRequestWithContext(ctx, http.MethodPost, "/api/graph/cypher", bytes.NewReader(body)))
		require.Equal(t, 200, w.Code, w.Body.String())
		var result explore.Result
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &result))
		require.Len(t, result.Rows, 1)
		expected := 0.0
		if want {
			expected = 1
		}
		require.Equal(t, expected, result.Rows[0]["n"], net)
	}
	assertFindings := func(wantOpen bool) {
		t.Helper()
		for _, net := range []string{"target", "control"} {
			rows, err := findings.List(ctx, finding.Filter{ResourceID: "project/firewall/" + net, CheckID: "gcp-firewall-ssh-open-internet"})
			require.NoError(t, err)
			wantCount := 0
			if net == "control" || wantOpen {
				wantCount = 1
			}
			require.Len(t, rows, wantCount, net)
		}
	}
	waitJob := func(jobID int64) {
		t.Helper()
		require.Eventually(t, func() bool {
			job, err := client.JobGet(ctx, jobID)
			require.NoError(t, err)
			require.Empty(t, job.Errors)
			return string(job.State) == "completed"
		}, 30*time.Second, 50*time.Millisecond)
	}
	for _, wantOpen := range []bool{true, false} {
		gate := &firewallReadBarrier{make(chan struct{}), make(chan struct{})}
		source.afterRead.Store(gate)
		busy, err := client.Insert(ctx, SyncConnectorArgs{ConnectorID: id}, nil)
		require.NoError(t, err)
		select {
		case <-gate.read:
		case <-time.After(15 * time.Second):
			t.Fatal("sync did not read provider")
		}
		source.deny.Store(!wantOpen)
		delivery := map[bool]string{true: "reopened", false: "closed"}[wantOpen]
		refused := send(delivery)
		close(gate.release)
		require.Equal(t, http.StatusServiceUnavailable, refused.Code)
		require.Equal(t, "15", refused.Header().Get("Retry-After"))
		waitJob(busy.Job.ID)
		assertFindings(!wantOpen)
		assertExposure("target", !wantOpen)
		assertExposure("control", true)
		retry := send(delivery)
		require.Equal(t, http.StatusAccepted, retry.Code, retry.Body.String())
		require.Equal(t, http.StatusAccepted, send(delivery).Code)
		if !wantOpen {
			// A late replay of the opening hint must not reopen the target.
			require.Equal(t, http.StatusAccepted, send("reopened").Code)
		}
		var ids []int64
		var scheduledAt, lastSynced time.Time
		require.NoError(t, pool.QueryRow(ctx, `SELECT array_agg(j.id),min(j.scheduled_at),max(c.last_synced_at) FROM river_job j JOIN connectors c ON j.args->>'connector_id'=c.id::text WHERE c.id=$1 AND j.kind='sync_connector' AND j.state='scheduled'`, id).Scan(&ids, &scheduledAt, &lastSynced))
		require.Len(t, ids, 1)
		require.WithinDuration(t, lastSynced.Add(5*time.Minute), scheduledAt, time.Millisecond)
		// Advance only the already-verified timer. River fetches and executes the original job.
		_, err = client.JobRetry(ctx, ids[0])
		require.NoError(t, err)
		waitJob(ids[0])
		assertFindings(wantOpen)
		// Flush the coalesced changes and wait for the real partial worker.
		partialCorrelateCoalescer.flushWithAdmission(ctx, client, client, true)
		var partialID int64
		require.NoError(t, pool.QueryRow(ctx, "SELECT max(id) FROM river_job WHERE kind='correlate' AND id>$1 AND jsonb_array_length(args->'changed_ids')>0", ids[0]).Scan(&partialID))
		waitJob(partialID)
		// Drive the normal full correlate tick. An inventory acknowledgement does
		// not certify publication; observe the user-facing query across worker RPC.
		correlateJob, err := client.Insert(ctx, CorrelateArgs{}, nil)
		require.NoError(t, err)
		waitJob(correlateJob.Job.ID)
		var rebuildID int64
		require.NoError(t, pool.QueryRow(ctx, "SELECT max(id) FROM river_job WHERE kind='ladybug_rebuild' AND id>$1", correlateJob.Job.ID).Scan(&rebuildID))
		waitJob(rebuildID)
		assertExposure("target", wantOpen)
		assertExposure("control", true)
	}
}
