//go:build integration

package jobs

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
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
	"github.com/vulngraph/vulngraph/pkg/webhooksig"
)

// The controlled source returns the collector's normalized firewall observation.
// The signed hint contains no posture data, so replay can only read current state.
type changeFirewall struct {
	provider asset.Provider
	id       string
	open     atomic.Bool
}

func (f *changeFirewall) Collect(context.Context, map[string]string) (collect.Result, error) {
	now := time.Now()
	a := asset.Asset{Provider: f.provider, ID: f.id, Name: "test-firewall", Region: "global", DiscoveredAt: now, LastSeen: now}
	if f.provider == asset.ProviderGCP {
		a.Type = "gcp_firewall"
		a.Metadata = map[string]string{"ssh_open_to_internet": strconv.FormatBool(f.open.Load())}
	} else {
		a.Type = "security_group"
		ingress := "[]"
		if f.open.Load() {
			ingress = `[{"protocol":"tcp","from_port":22,"to_port":22,"cidrs":["*"],"access":"allow","priority":100}]`
		}
		a.Metadata = map[string]string{"ingress": ingress}
	}
	return collect.Result{Assets: []asset.Asset{a}}, nil
}
func TestChangeRefreshFirewallFinding(t *testing.T) {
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
	for _, tc := range []struct {
		provider        connector.Type
		scopeKey, check string
	}{{connector.TypeGCP, "project_id", "gcp-firewall-ssh-open-internet"}, {connector.TypeAzure, "subscription_id", "azure-nsg-ssh-not-open-internet"}} {
		t.Run(string(tc.provider), func(t *testing.T) {
			id := uuid.NewString()
			source := &changeFirewall{provider: asset.Provider(tc.provider), id: "event-firewall-" + id}
			cfg := map[string]string{tc.scopeKey: id, "change_event_secret": "relay-test-secret"}
			c, err := conns.Create(ctx, tc.provider, "event-"+id, cfg, "")
			require.NoError(t, err)
			t.Cleanup(func() {
				_, err := pool.Exec(ctx, "DELETE FROM connectors WHERE id=$1", c.ID)
				require.NoError(t, err)
				require.NoError(t, ch.Exec(ctx, "ALTER TABLE assets DELETE WHERE id = ?", source.id))
				require.NoError(t, ch.Exec(ctx, "ALTER TABLE findings DELETE WHERE resource_id = ?", source.id))
			})
			reg := collect.NewRegistry()
			reg.Register(tc.provider, source)
			workers := river.NewWorkers()
			river.AddWorker(workers, &SyncWorker{connectors: conns, registry: reg, assets: asset.NewService(asset.NewCHRepo(ch)), findings: fs, checks: checks.Default()})
			addRescueOnlyWorkers(workers)
			jobPool, schema := capacityFairnessPool(t, ctx)
			client, err := river.NewClient(riverpgxv5.New(jobPool), &river.Config{Schema: schema, Workers: workers, Queues: map[string]river.QueueConfig{queueSync: {MaxWorkers: 1}}})
			require.NoError(t, err)
			require.NoError(t, client.Start(ctx))
			defer func() {
				stop, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				require.NoError(t, client.Stop(stop))
			}()
			h := webhook.NewChangeHandler(conns, NewEnqueuer(client))
			for i, step := range []struct {
				event string
				open  bool
			}{{"open", true}, {"closed", false}, {"open", false}} {
				source.open.Store(step.open)
				body, err := json.Marshal(map[string]string{"connector_id": c.ID, "delivery_id": step.event})
				require.NoError(t, err)
				r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(string(body)))
				r.SetPathValue("id", c.ID)
				webhooksig.SetHeaders(r.Header, cfg["change_event_secret"], time.Now(), body)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				require.Equal(t, 202, w.Code, w.Body.String())
				require.Eventually(t, func() bool {
					var n int
					return jobPool.QueryRow(ctx, "SELECT count(*) FROM river_job WHERE kind='sync_connector' AND state='completed'").Scan(&n) == nil && n == i+1
				}, 20*time.Second, 100*time.Millisecond)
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
