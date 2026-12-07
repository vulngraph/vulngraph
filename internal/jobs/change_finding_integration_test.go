//go:build integration

package jobs

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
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
	"github.com/vulngraph/vulngraph/internal/checks/benchmarks"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/db"
	"github.com/vulngraph/vulngraph/pkg/webhooksig"
	"gopkg.in/yaml.v3"
)

// Each case supplies two normalized observations of the same provider resource.
// The worker, checks, finding resolution and both databases use the production path.
type changeCase struct {
	kind                            connector.Type
	provider                        asset.Provider
	assetType, field, before, after string
	config                          map[string]string
	check, benchmark, control       string
}

var changeCases = []changeCase{
	{
		kind: connector.TypeAWS, provider: "aws", assetType: "security_group",
		field: "ingress", before: `[{"protocol":"tcp","from_port":22,"to_port":22,"cidrs":["0.0.0.0/0"]}]`, after: "[]",
		config:    map[string]string{"region": "us-east-1", "role_arn": "arn:aws:iam::123456789012:role/test"},
		check:     "aws-security-group-world-open-admin-port",
		benchmark: "cis-aws-foundations", control: "6.3",
	},
	{
		kind: connector.TypeGCP, provider: "gcp", assetType: "gcp_firewall",
		field: "ssh_open_to_internet", before: "true", after: "false",
		config:    map[string]string{"project_id": "test-project"},
		check:     "gcp-firewall-ssh-open-internet",
		benchmark: "cis-gcp-foundation", control: "3.6",
	},
	{
		kind: connector.TypeAzure, provider: "azure", assetType: "security_group",
		field: "ingress", before: `[{"protocol":"tcp","from_port":22,"to_port":22,"cidrs":["*"],"access":"allow","priority":100}]`, after: "[]",
		config:    map[string]string{"subscription_id": "test-subscription"},
		check:     "azure-nsg-ssh-not-open-internet",
		benchmark: "cis-azure-foundations", control: "7.2",
	},
	{
		kind: connector.TypeKubernetes, provider: "kubernetes", assetType: "k8s_pod",
		field: "privileged", before: "true", after: "false",
		check:     "k8s-privileged-container",
		benchmark: "cis-kubernetes", control: "5.2.2",
	},
	{
		kind: connector.TypeGitHub, provider: "github", assetType: "github_repo",
		field: "visibility", before: "public", after: "private",
		config: map[string]string{"app_id": "1", "installation_id": "1", "private_key_pem": "fixture"},
		check:  "github-public-repo",
	},
	{
		kind: connector.TypeGoogleWorkspace, provider: "google", assetType: "human_identity",
		field: "two_step_enrolled", before: "false", after: "true",
		config: map[string]string{"admin_email": "test@example.org", "service_account_json": "{}"},
		check:  "google-user-no-2sv", benchmark: "cis-gcp-foundation", control: "1.3",
	},
	{
		kind: connector.TypeOkta, provider: "okta", assetType: "human_identity",
		field: "mfa_enabled", before: "false", after: "true",
		config: map[string]string{"domain": "example.okta.com", "api_token": "fixture"},
	},
	{
		kind: "oci", provider: "oci", assetType: "oci_bucket",
		field: "public_access_type", before: "ObjectRead", after: "NoPublicAccess",
		config: map[string]string{"tenancy_id": "tenant", "user_id": "user", "compartment_id": "compartment", "namespace": "testns", "region": "eu-frankfurt-1", "fingerprint": "aa:bb", "private_key_pem": "fixture"}, check: "oci-bucket-public-read",
	},
	{
		kind: "cloudflare", provider: "cloudflare", assetType: "dns_record",
		field: "values", before: "old.example.org", after: "new.example.org",
		config: map[string]string{"zone_id": "0123456789abcdef0123456789abcdef", "account_id": "0123456789abcdef0123456789abcdef", "api_token": "fixture"},
	},
}

func TestChangeCasesCoverInventoryConnectors(t *testing.T) {
	raw, err := os.ReadFile("../../openapi/domains/connector.yaml")
	require.NoError(t, err)
	var spec struct {
		Components struct {
			Schemas map[string]struct{ Enum []connector.Type }
		}
	}
	require.NoError(t, yaml.Unmarshal(raw, &spec))
	inventory := []connector.Type{}
	for _, kind := range spec.Components.Schemas["ConnectorType"].Enum {
		if kind != connector.TypeAWSOrg && kind != connector.TypeDemo {
			inventory = append(inventory, kind)
		}
	}
	var covered []connector.Type
	matrices, err := benchmarks.Load()
	require.NoError(t, err)
	for _, tc := range changeCases {
		// The DNS and OCI collector PRs can land independently.
		if (tc.kind == "cloudflare" || tc.kind == "oci") && !tc.kind.Valid() {
			continue
		}
		covered = append(covered, tc.kind)
		if tc.benchmark == "" {
			continue
		}
		mapped := false
		for _, b := range matrices {
			if b.Family != benchmarks.FamilyCIS || b.ID != tc.benchmark || !slices.Contains(b.Providers, string(tc.provider)) {
				continue
			}
			for _, c := range b.Controls {
				if c.ID == tc.control && slices.Contains(c.CheckIDs, tc.check) {
					mapped = true
				}
			}
		}
		require.True(t, mapped, "%s %s must map to %s", tc.benchmark, tc.control, tc.check)
	}
	require.ElementsMatch(t, inventory, covered)
}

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
			if (tc.kind == "cloudflare" || tc.kind == "oci") && !tc.kind.Valid() {
				t.Skip("requires inventory connector registration")
			}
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
