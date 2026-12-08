//go:build integration

package jobs

import (
	"context"
	"os"
	"os/exec"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/webhook"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/db"
)

type changeObservation struct {
	tc   changeCase
	id   string
	open atomic.Bool
}

func (f *changeObservation) Collect(ctx context.Context, cfg map[string]string) (collect.Result, error) {
	if f.tc.kind == connector.TypeKubernetes {
		if err := collect.ObserveKubernetesIdentity(ctx, cfg["cluster_name"], f.id); err != nil {
			return collect.Result{}, err
		}
	}
	value := f.tc.after
	if f.open.Load() {
		value = f.tc.before
	}
	meta := map[string]string{f.tc.field: value}
	if f.tc.kind == connector.TypeGoogleWorkspace {
		meta["suspended"] = "false"
	}
	now := time.Now()
	a := asset.Asset{Provider: f.tc.provider, ID: f.id, Name: "test-resource", Region: "global", Type: f.tc.assetType, Metadata: meta, DiscoveredAt: now, LastSeen: now}
	return collect.Result{Assets: []asset.Asset{a}}, nil
}

func TestConnectorChangeInventoryLifecycle(t *testing.T) {
	if os.Getenv("TEST_DATABASE_URL") == "" || os.Getenv("TEST_CLICKHOUSE_URL") == "" {
		t.Skip("requires migrated Postgres and ClickHouse")
	}
	ctx := t.Context()
	pool, err := db.NewPool(ctx, os.Getenv("TEST_DATABASE_URL"), db.MaxConnsWorker)
	require.NoError(t, err)
	defer pool.Close()
	ch, err := db.NewCH(ctx, os.Getenv("TEST_CLICKHOUSE_URL"), 0)
	require.NoError(t, err)
	defer ch.Close()
	cipher, err := connector.NewCipher(testKey(t))
	require.NoError(t, err)
	conns := connector.NewService(connector.NewPGRepo(pool), cipher)
	fs := finding.NewService(finding.NewCHRepo(ch))
	assets := asset.NewService(asset.NewCHRepo(ch))
	for _, tc := range changeCases {
		t.Run(string(tc.kind), func(t *testing.T) {
			id := uuid.NewString()
			source := &changeObservation{tc: tc, id: "event-resource-" + id}
			cfg := map[string]string{"change_event_secret": "relay-test-secret"}
			for k, v := range tc.config {
				cfg[k] = v
			}
			if tc.kind == connector.TypeKubernetes {
				cfg["cluster_name"] = id
			}
			c, err := conns.Create(ctx, tc.kind, "event-"+id, cfg, "")
			require.NoError(t, err)
			t.Cleanup(func() {
				_, err := pool.Exec(ctx, "DELETE FROM connectors WHERE id=$1", c.ID)
				require.NoError(t, err)
				require.NoError(t, ch.Exec(ctx, "ALTER TABLE assets DELETE WHERE id = ?", source.id))
				require.NoError(t, ch.Exec(ctx, "ALTER TABLE findings DELETE WHERE resource_id = ?", source.id))
			})
			reg := collect.NewRegistry()
			reg.Register(tc.kind, source)
			workers := river.NewWorkers()
			river.AddWorker(workers, &SyncWorker{connectors: conns, registry: reg, assets: assets, findings: fs, checks: checks.Default()})
			jobPool, schema := capacityFairnessPool(t, ctx)
			// Expose just this connector to the real periodic listing in the
			// isolated River schema, even when other fixtures share Postgres.
			_, err = jobPool.Exec(ctx, "CREATE TABLE sweep_target (id uuid PRIMARY KEY)")
			require.NoError(t, err)
			_, err = jobPool.Exec(ctx, "INSERT INTO sweep_target VALUES ($1)", c.ID)
			require.NoError(t, err)
			_, err = jobPool.Exec(ctx, "CREATE VIEW connectors AS SELECT c.* FROM public.connectors c JOIN sweep_target t USING (id)")
			require.NoError(t, err)
			listing := connector.NewService(connector.NewPGRepo(jobPool), cipher)
			river.AddWorker(workers, &EnqueueWorker{connectors: listing})
			addRescueOnlyWorkers(workers)
			client, err := river.NewClient(riverpgxv5.New(jobPool), &river.Config{Schema: schema, Workers: workers, Queues: map[string]river.QueueConfig{queueSync: {MaxWorkers: 1}}})
			require.NoError(t, err)
			require.NoError(t, client.Start(ctx))
			defer func() {
				stop, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				require.NoError(t, client.Stop(stop))
			}()
			origin, cert := changeTestEndpoint(t, webhook.NewChangeHandler(conns, NewEnqueuer(client)))
			for i, step := range []struct {
				event string
				open  bool
			}{{"open", true}, {"closed", false}, {"open", false}, {"", true}} {
				source.open.Store(step.open)
				// The receiver holds a sync back until five minutes after the
				// connector's last one. Age the stamp so each step syncs now.
				_, err := pool.Exec(ctx, "UPDATE connectors SET last_synced_at = now() - interval '13 hours' WHERE id=$1", c.ID)
				require.NoError(t, err)
				if step.event == "" {
					// The provider changed again but its notification was lost.
					_, err = client.Insert(ctx, EnqueueSyncsArgs{}, nil)
					require.NoError(t, err)
				} else {
					sender := exec.CommandContext(ctx, "python3", "testdata/send_change.py", string(tc.kind), step.event)
					sender.Env = append(os.Environ(), "PYTHONPATH=../../deploy/change-events", "PYTHONDONTWRITEBYTECODE=1", "VG_CONNECTOR_ID="+c.ID, "VG_ORIGIN="+origin,
						"VG_CHANGE_SECRET="+cfg["change_event_secret"], "SSL_CERT_FILE="+cert, "NO_PROXY=127.0.0.1",
						"VG_AWS_ACCOUNT=123456789012", "VG_AWS_REGION=us-east-1", "VG_PUBSUB_SOURCE=//pubsub.googleapis.com/projects/test-project/topics/feed",
						"VG_AZURE_TOPIC=/subscriptions/test-subscription", "VG_OCI_COMPARTMENT=compartment")
					output, err := sender.CombinedOutput()
					require.NoError(t, err, string(output))
				}
				require.Eventually(t, func() bool {
					var n int
					return jobPool.QueryRow(ctx, "SELECT count(*) FROM river_job WHERE kind='sync_connector' AND state='completed'").Scan(&n) == nil && n == i+1
				}, 20*time.Second, 100*time.Millisecond)
				observed, err := assets.Get(ctx, source.id)
				require.NoError(t, err)
				want := tc.after
				if step.open {
					want = tc.before
				}
				require.Equal(t, want, observed.Metadata[tc.field])
				if tc.check == "" {
					continue
				}
				rows, err := fs.List(ctx, finding.Filter{ResourceID: source.id, CheckID: tc.check, IncludeResolved: true})
				require.NoError(t, err)
				require.Len(t, rows, 1)
				require.Equal(t, !step.open, rows[0].Resolved())
				if !step.open {
					require.Equal(t, finding.ReasonFixed, rows[0].ResolutionReason)
				}
			}
		})
	}
}
