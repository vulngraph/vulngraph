//go:build integration

package jobs

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/google/uuid"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/correlate"
	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/collect/aws"
	"github.com/vulngraph/vulngraph/internal/db"
	"github.com/vulngraph/vulngraph/internal/worklimit"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

func TestAWSProtocolEstatePipeline(t *testing.T) {
	runAWSProtocolEstate(t, "inventory")
}

func TestAWSDeploymentObservation(t *testing.T) {
	runAWSProtocolEstate(t, "deployment")
}

func TestMixedSecurityEstate(t *testing.T) { runAWSProtocolEstate(t, "mixed") }

func runAWSProtocolEstate(t *testing.T, mode string) {
	if os.Getenv("PERF_ENVELOPE_ISOLATED") != "1" {
		t.Skip("requires isolated migrated benchmark stores")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	pool, err := db.NewPool(ctx, os.Getenv("PERF_POSTGRES_URL"), db.MaxConnsWorker)
	require.NoError(t, err)
	defer pool.Close()
	ch, err := db.NewCH(ctx, os.Getenv("PERF_APP_CLICKHOUSE_URL"), 8)
	require.NoError(t, err)
	defer ch.Close()
	envelopeBootstrapRuntime(t, ctx, ch)
	cipher, err := connector.NewCipher(testKey(t))
	require.NoError(t, err)
	conns := connector.NewService(connector.NewPGRepo(pool), cipher)
	inv := asset.NewService(asset.NewCHRepo(ch)).WithDeletionProofs(conns)
	cache := enrichcache.NewService(enrichcache.NewPGRepo(pool))
	findings := finding.NewService(finding.NewCHRepo(ch)).WithResolveObserver(cache)
	capacity := worklimit.NewContainer()
	capacity.Refresh()
	monitorCtx, finish := context.WithCancel(ctx)
	wait := make(chan struct{})
	go func() { defer close(wait); capacity.Monitor(monitorCtx) }()
	defer func() { finish(); <-wait }()
	graph, err := graphstore.Open(1280, 2, "")
	require.NoError(t, err)
	defer graph.Close()
	graph.WithWorkCapacity(capacity)
	mock := new(awsEstate)
	api := httptest.NewServer(mock)
	defer api.Close()
	reg := collect.NewRegistry()
	collector := aws.FixtureEC2GuardDuty{Server: api}
	if mode != "inventory" {
		collector.Transport = localEstateTransport{mock}
	}
	if mode == "mixed" {
		for _, kind := range []connector.Type{connector.TypeAWS, connector.TypeGitHub, connector.TypeKubernetes} {
			reg.Register(kind, mixedCollector{kind: kind, background: collector})
		}
	} else {
		reg.Register(connector.TypeAWS, collector)
	}
	// Start with an empty estate. The ordinary startup enqueuer discovers
	// these enabled connectors, so no test-only sync or enrich job is needed.
	for i := 1; i <= mockAccounts; i++ {
		id := uuid.NewString()
		config, err := cipher.EncryptWithAAD([]byte(fmt.Sprintf(`{"account_id":"%012d"}`, i)), []byte("connector:"+id))
		require.NoError(t, err)
		_, err = pool.Exec(ctx, "INSERT INTO connectors(id,type,name,config_enc) VALUES($1,'aws',$2,$3)", id, fmt.Sprintf("fixture-%03d", i), config)
		require.NoError(t, err)
	}
	rebuild := EngineSyncFn(func(ctx context.Context) error { return graph.SyncFromSources(ctx, 0, inv, inv, soakSignals{findings}) })
	deps := Deps{Capacity: capacity, Connectors: conns, Registry: reg, Assets: inv, Findings: findings, Checks: checks.Default(),
		Enrich: enrich.NewService(findings, enrich.NewSignalCHRepo(ch), []enrich.Source{enrich.BaseSeverity{}}), EnrichCache: cache,
		Correlate:     correlate.NewService(correlate.NewCHRepo(ch), inv, envelopeCorrelationRules()).WithStagedViews(correlate.DefaultStagedViewLimits()),
		EngineRefresh: startTestEngine(t, ctx, rebuild, graph)}
	var product *deploymentObservation
	if mode != "inventory" {
		product = newDeploymentObservation(t)
		reg.Register(connector.TypeGCP, product)
		deps.ImageVuln, deps.OSV = product.scanner, product.advisories
	}
	client, err := NewClient(pool, deps)
	require.NoError(t, err)
	require.NoError(t, client.Start(ctx))
	coalescerCtx, stop := context.WithCancel(ctx)
	stopped := make(chan struct{})
	go func() { defer close(stopped); RunCorrelateCoalescer(coalescerCtx, pool, client) }()
	defer func() {
		stop()
		<-stopped
		stopCtx, done := context.WithTimeout(context.Background(), 30*time.Second)
		defer done()
		require.NoError(t, client.StopAndCancel(stopCtx))
	}()
	start := time.Now()
	reads := 0
	handler := finding.NewHandler(findings, nil)
	for {
		var completed, attemptErrors int
		err = pool.QueryRow(ctx, "SELECT count(*) FILTER(WHERE kind='sync_connector' AND state='completed'),count(*) FILTER(WHERE cardinality(errors)>0) FROM river_job").Scan(&completed, &attemptErrors)
		require.NoError(t, err)
		require.Zero(t, attemptErrors)
		req := httptest.NewRequestWithContext(ctx, "GET", "/api/findings?source=aws_guardduty&limit=10", nil)
		rec := httptest.NewRecorder()
		handler.List(rec, req)
		require.Equal(t, 200, rec.Code)
		var page struct{ Items []struct{ Source string } }
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &page))
		for _, item := range page.Items {
			require.Equal(t, "aws_guardduty", item.Source)
		}
		reads++
		if completed == mockAccounts {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(time.Second):
		}
	}
	t.Logf("all %d syncs completed after %s; %d findings reads", mockAccounts, time.Since(start), reads)
	// Explicit full reconciliation after initial collection measures publication
	// capability separately from waiting for the normal full-correlate timer.
	job, err := client.Insert(ctx, CorrelateArgs{}, fullCorrelateOpts())
	require.NoError(t, err)
	for {
		var full, errors int
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FILTER(WHERE id=$1 AND state='completed'),count(*) FILTER(WHERE cardinality(errors)>0) FROM river_job", job.Job.ID).Scan(&full, &errors))
		require.Zero(t, errors)
		var scores uint64
		require.NoError(t, ch.Select(ctx, func(rows driver.Rows) error {
			if rows.Next() {
				return rows.Scan(&scores)
			}
			return rows.Err()
		}, `SELECT count() FROM finding_enrichment FINAL WHERE score>0 AND id IN (SELECT id FROM findings WHERE source='aws_guardduty')`))
		if full == 1 && graph.NodeCount() >= 5000 && scores == 100000 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatalf("full=%d native=%d scores=%d: %v", full, graph.NodeCount(), scores, ctx.Err())
		case <-time.After(time.Second):
		}
	}
	seen := map[string]bool{}
	require.NoError(t, ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var id, res, check string
			var active uint8
			if e := rows.Scan(&id, &res, &check, &active); e != nil {
				return e
			}
			if active != 1 || seen[res+"/"+check] {
				return fmt.Errorf("duplicate or inactive %s", id)
			}
			seen[res+"/"+check] = true
		}
		return rows.Err()
	}, `SELECT id,resource_id,check_id,toUInt8(toYear(resolved_at)<=2000) FROM findings FINAL WHERE source='aws_guardduty'`))
	require.Len(t, seen, 100000)
	for i := 50; i < 5050; i++ {
		for j := 0; j < 20; j++ {
			require.True(t, seen[fmt.Sprintf("i-%017x/Fixture:EC2/Threat%02d", i, j)])
		}
	}
	require.Equal(t, int64(5000), envelopeNativeCount(t, ctx, graph, "MATCH (a:Asset) WHERE a.id STARTS WITH 'i-' RETURN count(a) AS n"))
	require.EqualValues(t, 4300, mock.calls.Load())
	t.Logf("verified 5000 native instances and 100000 active GuardDuty cases with scores in %s", time.Since(start))
	if mode == "mixed" {
		verifyMixedSecurity(t, ctx, pool, client, cipher, findings, inv, product)
	}
	if mode == "deployment" {
		product.observe(t, ctx, pool, ch, client, cipher, findings, inv, graph)
	}

}

func TestGuardDutyLegacyFindingClosureAfterIdentityUpgrade(t *testing.T) {
	ctx := t.Context()
	url := os.Getenv("TEST_CLICKHOUSE_URL")
	if url == "" {
		url = chDSN
	}
	ch, err := db.NewCH(ctx, url, 2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	connectorID := uuid.NewString()
	check := "Recon:IAMUser/" + connectorID
	makeRow := func(id, owner string) finding.Finding {
		return finding.Finding{ID: id, Source: guardDutySource, Type: guardDutyThreatType, Region: "eu-west-1", CheckID: check, Severity: finding.SeverityLow, DetectedAt: time.Now(), Metadata: map[string]string{finding.ProvenanceConnectorKey: owner}}
	}
	legacy := makeRow(dbutil.DeterministicID(guardDutySource, "AccessKey", check), connectorID)
	current := makeRow(dbutil.DeterministicID("aws_guardduty_event", "eu-west-1", "detector", "account", connectorID), connectorID)
	other := makeRow(uuid.NewString(), "other-"+connectorID)
	untagged := makeRow(uuid.NewString(), "")
	svc := finding.NewService(finding.NewCHRepo(ch))
	rows := []finding.Finding{legacy, current, other, untagged}
	ids := []string{legacy.ID, current.ID, other.ID, untagged.ID}
	t.Cleanup(func() {
		require.NoError(t, ch.Exec(context.Background(), "ALTER TABLE findings DELETE WHERE id IN (?)", ids))
	})
	require.NoError(t, svc.RecordObserved(ctx, rows))
	emitted := map[string]bool{current.ID: true}
	verify := func(complete bool) {
		t.Helper()
		stored, err := svc.ByIDs(ctx, ids)
		require.NoError(t, err)
		require.Len(t, stored, len(rows))
		for _, f := range stored {
			require.Equal(t, complete && f.ID == legacy.ID, f.Resolved(), f.ID)
			if f.Resolved() {
				require.Equal(t, finding.ReasonProviderClosed, f.ResolutionReason)
			}
		}
	}
	reconcileGuardDutyFindings(ctx, svc, connectorID, nil, emitted)
	verify(false)
	reconcileGuardDutyFindings(ctx, svc, connectorID, []collect.ScopeEnumeration{gdScope("eu-west-1")}, emitted)
	verify(true)
}
