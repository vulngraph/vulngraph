//go:build integration

package jobs

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/correlate"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/db"
)

// Normalized provider observations; TestProjectFirewallRefreshPages separately
// exercises SDK pagination and the collector's priority calculation.
type projectFirewallFixture struct {
	deny, partial atomic.Bool
	afterRead     atomic.Pointer[firewallReadBarrier]
}

func (f *projectFirewallFixture) Collect(ctx context.Context, _ map[string]string) (collect.Result, error) {
	now := time.Now()
	res := collect.Result{Partial: f.partial.Load()}
	// A single legitimate retirement stays within the production graph's 85% fidelity floor.
	networks := []string{"target", "control"}
	for i := range 6 {
		networks = append(networks, fmt.Sprintf("stable-%d", i))
	}
	for _, net := range networks {
		changed := net == "target" && f.deny.Load()
		numeric := map[bool]string{true: "true", false: "false"}
		meta := map[string]string{"network": net, "direction": "INGRESS", "disabled": "false", "priority": "200", "source_ranges": "0.0.0.0/0", "allowed": "tcp:22", "open_to_internet": "true", "ssh_open_to_internet": numeric[!changed], "shadowed_by_deny": numeric[changed], "rdp_open_to_internet": "false", "all_ports_open_to_internet": "false", "open_ports": "tcp:22"}
		if changed {
			meta["open_ports"] = ""
		}
		fw := asset.Asset{ID: "project/firewall/" + net, Name: net, Type: "gcp_firewall", AccountID: "project", Provider: asset.ProviderGCP, Metadata: meta, DiscoveredAt: now, LastSeen: now}
		vm := asset.Asset{ID: "project/vm/" + net, Type: "gce_instance", Name: net, AccountID: "project", Provider: asset.ProviderGCP, PublicIP: "203.0.113.4", Metadata: map[string]string{"firewall_rules_complete": "true", "network": net, "network_interfaces": fmt.Sprintf(`[{"network_project":"project","network":"%s","private_ipv4":"10.0.0.2","public_ipv4":"203.0.113.4"}]`, net)}, DiscoveredAt: now, LastSeen: now}
		res.Assets = append(res.Assets, fw, vm)
		if changed {
			fw.ID += "-deny"
			fw.Name += "-deny"
			fw.Metadata = map[string]string{"direction": "INGRESS", "priority": "100", "network": net, "disabled": "false", "denied": "tcp:22", "source_ranges": "0.0.0.0/0", "deny_world": "true"}
			res.Assets = append(res.Assets, fw)
		}
		// The production reader captures one effective revision for a region
		// and network; the VM must read the matching revision in the staged view.
		rules := []map[string]string{{"id": fw.ID + "-allow", "priority": "4294967496", "source_ranges": "0.0.0.0/0", "allowed": "tcp:22", "network": net}}
		if changed {
			rules = append(rules, map[string]string{"id": "org-deny", "priority": "900", "source_ranges": "0.0.0.0/0", "denied": "tcp:22", "network": net})
		}
		raw, err := json.Marshal(rules)
		if err != nil {
			return collect.Result{}, err
		}
		rev := fmt.Sprintf("%x", sha256.Sum256(raw))
		key := "project/effective-firewalls/host/region/" + net
		vm.Metadata["network_interfaces"] = fmt.Sprintf(`[{"network_project":"host","network":"%s","private_ipv4":"10.0.0.2","public_ipv4":"203.0.113.4","effective_scope":"%s#%s"}]`, net, key, rev)
		res.Assets = append(res.Assets, asset.Asset{ID: key, Type: "gcp_effective_firewalls", AccountID: "project", Provider: asset.ProviderGCP, DiscoveredAt: now, LastSeen: now, Metadata: map[string]string{"network": net, "network_owner": "host", "effective_rules": string(raw), "effective_revision": rev}})

	}
	if gate := f.afterRead.Swap(nil); gate != nil {
		close(gate.read)
		select {
		case <-gate.release:
		case <-ctx.Done():
			return collect.Result{}, ctx.Err()
		}
	}
	return res, nil
}

func TestTrackedProjectFirewallLifecycle(t *testing.T) {
	if os.Getenv("PERF_ENVELOPE_ISOLATED") != "1" || os.Getenv("PERF_POSTGRES_URL") == "" {
		t.Skip("requires isolated migrated envelope stores")
	}
	ctx := t.Context()
	pool, err := db.NewPool(ctx, os.Getenv("PERF_POSTGRES_URL"), db.MaxConnsWorker)
	require.NoError(t, err)
	defer pool.Close()
	ch, err := db.NewCH(ctx, os.Getenv("PERF_APP_CLICKHOUSE_URL"), 4)
	require.NoError(t, err)
	defer ch.Close()
	cipher, err := connector.NewCipher(testKey(t))
	require.NoError(t, err)
	conns := connector.NewService(connector.NewPGRepo(pool), cipher)
	c, err := conns.Create(ctx, connector.TypeGCP, "project", map[string]string{"project_id": "project", "change_event_secret": "local-firewall-relay"}, "")
	require.NoError(t, err)
	inv := asset.NewService(asset.NewCHRepo(ch))
	fs := finding.NewService(finding.NewCHRepo(ch))
	graph, err := graphstore.Open(512, 2, "")
	require.NoError(t, err)
	defer graph.Close()
	sample := new(projectFirewallFixture)
	reg := collect.NewRegistry()
	reg.Register(connector.TypeGCP, sample)
	azureFixture := new(azureAttachmentFixture)
	sources := make(map[connector.Type]*changeObservation)
	for _, tc := range changeCases {
		switch tc.kind {
		case connector.TypeAWS, connector.TypeAzure, connector.TypeKubernetes, connector.TypeCloudflare, connector.TypeOCI:
			source := &changeObservation{tc: tc, id: "refresh-" + string(tc.kind)}
			sources[tc.kind] = source
			switch tc.kind {
			case connector.TypeAzure:
				azureFixture.base = source
				reg.Register(tc.kind, azureFixture)
			case connector.TypeOCI:
				reg.Register(tc.kind, ociPathFixture{source})
			default:
				reg.Register(tc.kind, source)
			}
		}
	}
	workers := river.NewWorkers()
	river.AddWorker(workers, &SyncWorker{pool: pool, connectors: conns, assets: inv, findings: fs, registry: reg, checks: checks.Default(), pending: newCorrelatePendingRepo(pool)})
	rule := correlate.NewService(correlate.NewCHRepo(ch), inv, []correlate.Rule{correlate.InternetReachability{}}).WithStagedViews(correlate.DefaultStagedViewLimits())
	syncGraph := EngineSyncFn(func(ctx context.Context) error { return graph.SyncFromSources(ctx, 0, inv, inv, soakSignals{fs}) })
	river.AddWorker(workers, &CorrelateWorker{correlate: rule, refresh: syncRequester{syncGraph}})
	river.AddWorker(workers, &EngineRebuildWorker{refresh: trackedRefreshFn(syncGraph)})
	addRescueOnlyWorkers(workers)
	client, err := river.NewClient(riverpgxv5.New(pool), &river.Config{Workers: workers, Queues: map[string]river.QueueConfig{queueSync: {MaxWorkers: 1}, queueCorrelate: {MaxWorkers: 1}, queueGraph: {MaxWorkers: 1}}})
	require.NoError(t, err)
	q := NewEnqueuer(client)
	// A scheduled ordinary sync cannot issue an agent receipt.
	require.NoError(t, q.EnqueueSync(ctx, c.ID))
	busy, err := q.RequestConnectorRefresh(ctx, c.ID)
	require.NoError(t, err)
	require.Zero(t, busy)
	require.NoError(t, client.Start(ctx))
	defer func() {
		stop, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		require.NoError(t, client.StopAndCancel(stop))
	}()
	request := func(connectorID, expected string) {
		t.Helper()
		var id int64
		require.Eventually(t, func() bool {
			var err error
			id, err = q.RequestConnectorRefresh(ctx, connectorID)
			require.NoError(t, err)
			return id > 0
		}, time.Minute, 100*time.Millisecond)
		require.Eventually(t, func() bool {
			_, state, err := q.GroupRefreshStatus(ctx, id)
			require.NoError(t, err)
			return state == expected
		}, time.Minute, 100*time.Millisecond)
	}
	for _, blocked := range []bool{false, true} {
		sample.deny.Store(blocked)
		request(c.ID, "worker_graph_ready")
		for _, net := range []string{"target", "control"} {
			want := int64(1)
			if net == "target" && blocked {
				want = 0
			}
			open, err := fs.List(ctx, finding.Filter{ResourceID: "project/firewall/" + net, CheckID: "gcp-firewall-ssh-open-internet"})
			require.NoError(t, err)
			require.Len(t, open, int(want))
			n := envelopeNativeCount(t, ctx, graph, "MATCH (v:Asset)-[:ExposedToInternet]->(i:Asset) WHERE v.id='project/vm/"+net+"' AND i.id='internet' RETURN count(*) AS n")
			require.Equal(t, want, n, net)
		}
	}
	t.Run("change_after_provider_read", func(t *testing.T) { checkBusyFirewallDelivery(t, client, conns, c.ID, sample, graph, fs, pool) })
	sample.partial.Store(true)
	request(c.ID, "partial_inventory")
	require.Len(t, sources, 5)
	for kind, source := range sources {
		cfg := make(map[string]string)
		for k, v := range source.tc.config {
			cfg[k] = v
		}
		if kind == connector.TypeKubernetes {
			cfg["cluster_name"] = source.id
		}
		conn, err := conns.Create(ctx, kind, source.id, cfg, "")
		require.NoError(t, err)
		for _, open := range []bool{true, false} {
			source.open.Store(open)
			request(conn.ID, "worker_graph_ready")
			a, err := inv.Get(ctx, source.id)
			require.NoError(t, err)
			want := source.tc.after
			if open {
				want = source.tc.before
			}
			require.Equal(t, want, a.Metadata[source.tc.field], kind)
			if kind == connector.TypeOCI {
				wantCount := int64(0)
				if open {
					wantCount = 1
				}
				got := envelopeNativeCount(t, ctx, graph, "MATCH (v:Asset)-[:ExposedToInternet]->(i:Asset) WHERE v.id='oci-path-vm' AND i.id='internet' RETURN count(*) AS n")
				require.Equal(t, wantCount, got)
			}
			if source.tc.check != "" {
				rows, err := fs.List(ctx, finding.Filter{ResourceID: source.id, CheckID: source.tc.check, IncludeResolved: true})
				require.NoError(t, err)
				require.Len(t, rows, 1)
				require.Equal(t, !open, rows[0].Resolved(), kind)
			}
		}
		if kind == connector.TypeAzure {
			for _, closed := range []int32{1, 0, 2, 0} {
				azureFixture.closed.Store(closed)
				request(conn.ID, "worker_graph_ready")
				for _, name := range []string{"target", "control"} {
					want := int64(1)
					if name == "target" && closed != 0 {
						want = 0
					}
					got := envelopeNativeCount(t, ctx, graph, "MATCH (v:Asset)-[:ExposedToInternet]->(i:Asset) WHERE v.id='az-vm-"+name+"' AND i.id='internet' RETURN count(*) AS n")
					require.Equal(t, want, got, "attachment %d, VM %s", closed, name)
				}
			}
		}
	}
}

// TestSignedVCNPathEvidence covers the Oracle-signed VNIC, routing and security reads.
type ociPathFixture struct{ *changeObservation }

func (f ociPathFixture) Collect(ctx context.Context, cfg map[string]string) (collect.Result, error) {
	res, err := f.changeObservation.Collect(ctx, cfg)
	if err != nil {
		return collect.Result{}, err
	}
	now := time.Now()
	m := map[string]string{"oci_primary_ipv4_path": "unmatched"}
	if f.open.Load() {
		m["oci_primary_ipv4_path"] = "matched"
		m["public_access"] = asset.PublicAccessPossible
	}
	res.Assets = append(res.Assets, asset.Asset{ID: "oci-path-vm", Type: "oci_instance", Provider: asset.ProviderOCI, AccountID: "tenant", Metadata: m, LastSeen: now, DiscoveredAt: now})
	return res, nil
}
