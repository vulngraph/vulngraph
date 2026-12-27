//go:build integration

package jobs

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/correlate"
	"github.com/vulngraph/vulngraph/internal/app/executor"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
	"github.com/vulngraph/vulngraph/internal/app/mcp"
	"github.com/vulngraph/vulngraph/pkg/promptfence"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	ec2api "github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/google/uuid"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertest"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/collect/aws"
	"github.com/vulngraph/vulngraph/internal/db"
	"github.com/vulngraph/vulngraph/internal/intel/osv"
)

func TestLocalStackPackageSync(t *testing.T) {
	dir := os.Getenv("PERF_ENVELOPE_DIR")
	if os.Getenv("PERF_LOCALSTACK_SYNC") != "1" {
		t.Skip("requires isolated LocalStack sync fixture and migrated stores")
	}
	require.Equal(t, "1", os.Getenv("PERF_ENVELOPE_ISOLATED"))
	require.NotEmpty(t, dir)
	input := func(name string) []byte {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		return b
	}
	pool, err := db.NewPool(t.Context(), os.Getenv("PERF_POSTGRES_URL"), db.MaxConnsWorker)
	require.NoError(t, err)
	defer pool.Close()
	ch, err := db.NewCH(t.Context(), os.Getenv("PERF_APP_CLICKHOUSE_URL"), 4)
	require.NoError(t, err)
	defer ch.Close()
	queue, err := river.NewClient(riverpgxv5.New(pool), &river.Config{})
	require.NoError(t, err)
	ctx := rivertest.WorkContext(t.Context(), queue)
	cipher, err := connector.NewCipher(testKey(t))
	require.NoError(t, err)
	conns := connector.NewService(connector.NewPGRepo(pool), cipher)
	inv := asset.NewService(asset.NewCHRepo(ch))
	findings := finding.NewService(finding.NewCHRepo(ch))
	reg := collect.NewRegistry()
	worker := &SyncWorker{pool: pool, connectors: conns, registry: reg, assets: inv, findings: findings, checks: checks.Default()}
	started := time.Now()
	var awsJob *river.Job[SyncConnectorArgs]
	for _, kind := range []connector.Type{connector.TypeAWS, connector.TypeGitHub} {
		var producer collect.Collector = aws.LocalStackSyncFixture{}
		if kind == connector.TypeGitHub {
			producer = &scaleCollector{data: input("github.json")}
		}
		reg.Register(kind, producer)
		id := uuid.NewString()
		config := "{}"
		if kind == connector.TypeAWS {
			config = `{"event_queue_name":"rule-events"}`
		}
		enc, err := cipher.EncryptWithAAD([]byte(config), []byte("connector:"+id))
		require.NoError(t, err)
		_, err = pool.Exec(ctx, "INSERT INTO connectors(id,type,name,config_enc) VALUES($1,$2,$3,$4)", id, kind, "fixture-"+string(kind), enc)
		require.NoError(t, err)
		job := &river.Job[SyncConnectorArgs]{Args: SyncConnectorArgs{ConnectorID: id}}
		var initial string
		for i := 0; i < 2; i++ {
			require.NoError(t, worker.Work(ctx, job))
			status, err := conns.Get(ctx, id)
			require.NoError(t, err)
			require.Equal(t, connector.SyncOK, status.SyncStatus)
			fp := splitSyncFingerprint(status.SyncFingerprint).assetFP
			require.NotEmpty(t, fp)
			if i == 0 {
				initial = fp
			} else {
				require.Equal(t, initial, fp)
			}
		}
		if kind == connector.TypeAWS {
			awsJob = job
			zone := strings.TrimSpace(string(input("zone.txt")))
			want := make(map[string]asset.Asset, 5000)
			edges := make(map[scaleEdgeKey]asset.Edge, 5000)
			for n := 0; n < 3000; n++ {
				name := fmt.Sprintf("app-%04d.sync.example.test", n)
				id := zone + "/A/" + name
				want[id] = asset.Asset{ID: id, Name: name, Type: "dns_record", Region: "global", Provider: asset.ProviderAWS, Metadata: map[string]string{"values": "192.0.2.10", "ttl": "300"}}
				e := asset.Edge{SrcID: id, SrcType: "dns_record", EdgeType: "member_of_zone", DstID: "aws-zone:" + zone, DstType: "dns_zone"}
				edges[scaleEdgeKey{id, e.EdgeType, e.DstID}] = e
			}
			verifySyncReadback(t, ctx, inv, want, edges)
			verifyComputeFixture(t, ctx, inv, input)
			t.Log("verified 3000 DNS records and their zone memberships")
			continue
		}
		snap, err := producer.Collect(ctx, nil)
		require.NoError(t, err)
		want := map[string]asset.Asset{}
		edges := map[scaleEdgeKey]asset.Edge{}
		for _, a := range snap.Assets {
			want[a.ID] = a
		}
		for _, e := range snap.Edges {
			edges[scaleEdgeKey{e.SrcID, e.EdgeType, e.DstID}] = e
		}
		verifySyncReadback(t, ctx, inv, want, edges)
		t.Logf("%s initial and unchanged sync verified %d assets and %d edges", kind, len(want), len(edges))
	}
	// Dispatch the real OSV worker with the durable scan cursor. The feed has
	// one synthetic advisory; the second dispatch must reuse the cursor.
	feed, batches := packageSyncFeed(t)
	osvWorker := &OSVWorker{pool: pool, assets: inv, findings: findings, querier: feed}
	for i := 0; i < 2; i++ {
		require.NoError(t, osvWorker.Work(ctx, &river.Job[RefreshOSVArgs]{}))
		require.EqualValues(t, 1, batches.Load())
	}
	for _, c := range []struct {
		source, check, id string
		count             int
	}{
		{"cspm", "aws-security-group-world-open-admin-port", strings.TrimSpace(string(input("public-sg.txt"))), 1},
		{"cspm", "aws-security-group-world-open-admin-port", strings.TrimSpace(string(input("private-sg.txt"))), 0},
		{"supply_chain", "CVE-2099-12345", "pkg:pypi/requests@2.19.0", 1},
		{"supply_chain", "CVE-2099-12345", "pkg:pypi/requests@2.32.0", 0},
	} {
		rows, err := findings.List(ctx, finding.Filter{Source: c.source, CheckID: c.check, ResourceID: c.id})
		require.NoError(t, err)
		require.Len(t, rows, c.count, "%s %s", c.check, c.id)
	}
	// Remediate the seeded rule in the emulator. Keep the group present and
	// observed with private ingress so the CSPM check can evaluate it again.
	sg := strings.TrimSpace(string(input("public-sg.txt")))
	ec := ec2api.NewFromConfig(sdk.Config{Region: "us-east-1", BaseEndpoint: sdk.String("http://vg-sync-localstack:4566"), Credentials: credentials.NewStaticCredentialsProvider("test", "test", "")})
	ssh := func(cidr string) []types.IpPermission {
		return []types.IpPermission{{FromPort: sdk.Int32(22), ToPort: sdk.Int32(22), IpProtocol: sdk.String("tcp"), IpRanges: []types.IpRange{{CidrIp: sdk.String(cidr)}}}}
	}
	_, err = ec.AuthorizeSecurityGroupIngress(ctx, &ec2api.AuthorizeSecurityGroupIngressInput{GroupId: &sg, IpPermissions: ssh("10.0.0.0/8")})
	require.NoError(t, err)
	_, err = ec.RevokeSecurityGroupIngress(ctx, &ec2api.RevokeSecurityGroupIngressInput{GroupId: &sg, IpPermissions: ssh("0.0.0.0/0")})
	require.NoError(t, err)
	require.NoError(t, worker.Work(ctx, awsJob))
	filter := finding.Filter{Source: "cspm", ResourceID: sg, CheckID: "aws-security-group-world-open-admin-port"}
	open, err := findings.List(ctx, filter)
	require.NoError(t, err)
	require.Empty(t, open)
	filter.IncludeResolved = true
	history, err := findings.List(ctx, filter)
	require.NoError(t, err)
	require.Len(t, history, 1)
	require.Equal(t, finding.ReasonFixed, history[0].ResolutionReason)
	// The message body is a synthetic EventBridge notification. EC2, SQS,
	// River, ClickHouse and the finding HTTP handler exercise their normal paths.
	sq := sqs.NewFromConfig(sdk.Config{Region: "us-east-1", BaseEndpoint: sdk.String("http://vg-sync-localstack:4566"), Credentials: credentials.NewStaticCredentialsProvider("test", "test", "")})
	address, err := sq.CreateQueue(ctx, &sqs.CreateQueueInput{QueueName: sdk.String("rule-events")})
	require.NoError(t, err)
	workers := river.NewWorkers()
	river.AddWorker(workers, worker)
	addRescueOnlyWorkers(workers)
	client, err := river.NewClient(riverpgxv5.New(pool), &river.Config{Workers: workers, Queues: map[string]river.QueueConfig{queueSync: {MaxWorkers: 2}}})
	require.NoError(t, err)
	require.NoError(t, client.Start(ctx))
	defer func() {
		stop, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		require.NoError(t, client.Stop(stop))
	}()
	statusBefore, err := conns.Get(ctx, awsJob.Args.ConnectorID)
	require.NoError(t, err)
	send := func(name string, want int) {
		t.Helper()
		start := time.Now()
		body := fmt.Sprintf(`{"source":"aws.ec2","detail-type":"AWS API Call via CloudTrail","account":"000000000000","region":"us-east-1","detail":{"eventSource":"ec2.amazonaws.com","eventName":%q,"requestParameters":{"groupId":%q}}}`, name, sg)
		_, err := sq.SendMessage(ctx, &sqs.SendMessageInput{QueueUrl: address.QueueUrl, MessageBody: &body})
		require.NoError(t, err)
		var before int
		count := func() int {
			var n int
			require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM river_job WHERE kind='sync_connector' AND args ? 'security_group_change' AND state='completed'").Scan(&n))
			return n
		}
		before = count()
		n, err := ReceiveAWSRuleEvent(ctx, sq, address.QueueUrl, "us-east-1", awsJob.Args.ConnectorID, client)
		require.NoError(t, err)
		require.Equal(t, 1, n)
		require.Eventually(t, func() bool { return count() > before }, 30*time.Second, 100*time.Millisecond)
		w := httptest.NewRecorder()
		finding.NewHandler(findings, nil).List(w, httptest.NewRequest(http.MethodGet, "/findings?source=cspm&resource_id="+sg+"&check_id="+filter.CheckID, nil).WithContext(ctx))
		require.Equal(t, http.StatusOK, w.Code, w.Body.String())
		var page struct {
			Items []struct {
				ResourceID string `json:"resource_id"`
			}
		}
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &page))
		require.Len(t, page.Items, want)
		for _, row := range page.Items {
			require.Equal(t, sg, row.ResourceID)
		}
		t.Logf("%s -> %d open admin-port findings in %s", name, want, time.Since(start))
	}
	_, err = ec.AuthorizeSecurityGroupIngress(ctx, &ec2api.AuthorizeSecurityGroupIngressInput{GroupId: &sg, IpPermissions: ssh("0.0.0.0/0")})
	require.NoError(t, err)
	send("AuthorizeSecurityGroupIngress", 1)
	send("AuthorizeSecurityGroupIngress", 1)
	_, err = ec.RevokeSecurityGroupIngress(ctx, &ec2api.RevokeSecurityGroupIngressInput{GroupId: &sg, IpPermissions: ssh("0.0.0.0/0")})
	require.NoError(t, err)
	send("RevokeSecurityGroupIngress", 0)
	send("AuthorizeSecurityGroupIngress", 0)
	statusAfter, err := conns.Get(ctx, awsJob.Args.ConnectorID)
	require.NoError(t, err)
	require.Equal(t, statusBefore.LastSuccessAt, statusAfter.LastSuccessAt)
	_, err = ec.AuthorizeSecurityGroupIngress(ctx, &ec2api.AuthorizeSecurityGroupIngressInput{GroupId: &sg, IpPermissions: ssh("0.0.0.0/0")})
	require.NoError(t, err)
	require.NoError(t, worker.Work(ctx, awsJob))
	filter.IncludeResolved = false
	open, err = findings.List(ctx, filter)
	require.NoError(t, err)
	require.Len(t, open, 1, "missed notification repaired by full sync")
	_, err = ec.RevokeSecurityGroupIngress(ctx, &ec2api.RevokeSecurityGroupIngressInput{GroupId: &sg, IpPermissions: ssh("0.0.0.0/0")})
	require.NoError(t, err)
	require.NoError(t, worker.Work(ctx, awsJob))
	verifyMixedGraph(t, ctx, pool, ch, inv, findings, started, func(graph *graphstore.Service) {
		// Remove the event queue configuration. The agent can refresh this
		// resource on demand independently of EventBridge delivery.
		id := awsJob.Args.ConnectorID
		cfg, err := cipher.EncryptWithAAD([]byte(`{"region":"us-east-1"}`), []byte("connector:"+id))
		require.NoError(t, err)
		_, err = pool.Exec(ctx, "UPDATE connectors SET config_enc=$2 WHERE id=$1", id, cfg)
		require.NoError(t, err)
		before, err := conns.Get(ctx, id)
		require.NoError(t, err)
		// With SQS switched off, a full sync and a targeted read still share
		// the connector lock. Neither can publish across an older read.
		func() {
			tx, err := pool.Begin(ctx)
			require.NoError(t, err)
			defer func() { require.NoError(t, tx.Rollback(ctx)) }()
			_, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", "aws-rule-sync:"+id)
			require.NoError(t, err)
			var snooze *river.JobSnoozeError
			require.ErrorAs(t, worker.Work(ctx, awsJob), &snooze)
			args := SyncConnectorArgs{ConnectorID: id, TrackRefresh: true, SecurityGroupChange: &aws.SecurityGroupChange{Account: "000000000000", Region: "us-east-1", GroupID: sg}}
			require.ErrorAs(t, worker.Work(ctx, &river.Job[SyncConnectorArgs]{Args: args}), &snooze)
		}()
		peer := strings.TrimSpace(string(input("private-sg.txt")))
		pathQuery := fmt.Sprintf("MATCH (a:Asset)-[:AllowsFrom]->(b:Asset) WHERE a.id='%s' AND b.id='%s' RETURN count(*) AS n", sg, peer)
		require.Zero(t, envelopeNativeCount(t, ctx, graph, pathQuery))
		perms := append(ssh("0.0.0.0/0"), types.IpPermission{IpProtocol: sdk.String("tcp"), FromPort: sdk.Int32(443), ToPort: sdk.Int32(443), UserIdGroupPairs: []types.UserIdGroupPair{{GroupId: &peer}}})
		_, err = ec.AuthorizeSecurityGroupIngress(ctx, &ec2api.AuthorizeSecurityGroupIngressInput{GroupId: &sg, IpPermissions: perms})
		require.NoError(t, err)
		h := mcp.NewHandler(inv, findings, nil, nil, nil, nil, nil, nil, nil, nil, nil).
			WithAudit(executor.NewCHAuditRepo(ch)).
			WithResourceRefresh(NewEnqueuer(queue), inv, conns, auth.NewKeyedLimiter(1, 2))
		call := func(name string, args map[string]string) map[string]string {
			t.Helper()
			payload, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": map[string]any{"name": name, "arguments": args}})
			require.NoError(t, err)
			r := httptest.NewRequest(http.MethodPost, "/api/mcp", strings.NewReader(string(payload))).WithContext(auth.ContextWithUser(ctx, auth.User{ID: "operator", Email: "operator@example.org", Role: auth.RoleAdmin}))
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			require.Equal(t, http.StatusOK, w.Code)
			var rpc struct {
				Result struct{ Content []struct{ Text string } }
				Error  json.RawMessage
			}
			require.NoError(t, json.Unmarshal(w.Body.Bytes(), &rpc))
			require.Empty(t, rpc.Error, w.Body.String())
			require.Len(t, rpc.Result.Content, 1)
			var result map[string]string
			raw := strings.TrimSuffix(strings.TrimPrefix(rpc.Result.Content[0].Text, promptfence.Open), promptfence.Close)
			require.NoError(t, json.Unmarshal([]byte(raw), &result))
			return result
		}
		accepted := call("request_security_group_refresh", map[string]string{"connector_id": id, "resource_id": sg})
		require.Equal(t, "accepted", accepted["state"])
		require.NotEmpty(t, accepted["refresh_id"])
		require.Eventually(t, func() bool {
			status := call("get_resource_refresh_status", map[string]string{"refresh_id": accepted["refresh_id"]})
			return status["stage"] == "worker_graph" && status["state"] == "worker_graph_ready"
		}, 2*time.Minute, 100*time.Millisecond)
		open, err := findings.List(ctx, filter)
		require.NoError(t, err)
		require.Len(t, open, 1, "targeted read reopens the SSH finding")
		after, err := conns.Get(ctx, id)
		require.NoError(t, err)
		require.Equal(t, before.LastSuccessAt, after.LastSuccessAt)
		require.EqualValues(t, 1, envelopeNativeCount(t, ctx, graph, pathQuery))
	})

}

// Drive the real correlate-to-rebuild queue handoff. Other periodic queues are outside this timing.
func verifyMixedGraph(t *testing.T, ctx context.Context, pool *pgxpool.Pool, ch *db.CH, inv *asset.Service, findings *finding.Service, started time.Time, checkRefresh func(*graphstore.Service)) {
	t.Helper()
	graph, err := graphstore.Open(512, 2, "")
	require.NoError(t, err)
	defer graph.Close()
	syncGraph := EngineSyncFn(func(ctx context.Context) error { return graph.SyncFromSources(ctx, 0, inv, inv, soakSignals{findings}) })
	limits, err := correlate.StagedViewLimitsFromEnv(os.Getenv)
	require.NoError(t, err)
	workers := river.NewWorkers()
	river.AddWorker(workers, &CorrelateWorker{correlate: correlate.NewService(correlate.NewCHRepo(ch), inv, envelopeCorrelationRules()).WithStagedViews(limits), derivedAssets: inv, findingsList: findings, refresh: syncRequester{syncGraph}})
	river.AddWorker(workers, &EngineRebuildWorker{refresh: trackedRefreshFn(syncGraph)})
	queue, err := river.NewClient(riverpgxv5.New(pool), &river.Config{Workers: workers, Queues: map[string]river.QueueConfig{queueGraph: queueConfig(queueGraph), queueCorrelate: queueConfig(queueCorrelate)}})
	require.NoError(t, err)
	require.NoError(t, queue.Start(ctx))
	defer func() {
		stop, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		require.NoError(t, queue.StopAndCancel(stop))
	}()
	dispatched := time.Now()
	_, err = queue.Insert(ctx, CorrelateArgs{}, nil)
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		var done, failed int
		err := pool.QueryRow(ctx, "SELECT count(*) FILTER (WHERE state='completed'),count(*) FILTER (WHERE cardinality(errors)>0) FROM river_job WHERE kind IN ('correlate','graph_rebuild')").Scan(&done, &failed)
		require.NoError(t, err)
		require.Zero(t, failed)
		return done == 2
	}, 2*time.Minute, 100*time.Millisecond)
	for _, rel := range []string{"ProtectedBy", "ConnectedViaSG"} {
		require.EqualValues(t, 1000, envelopeNativeCount(t, ctx, graph, "MATCH (a)-[:"+rel+"]->(b) WHERE a.type='ec2_instance' RETURN count(*) AS n"))
	}
	t.Logf("published graph: %d nodes, %s path, %.3fs from dispatch to verified Cypher reads, %.3fs from first sync (includes replay, remediation and test reads)", graph.NodeCount(), graph.LastSyncPath(), time.Since(dispatched).Seconds(), time.Since(started).Seconds())
	verifyMixedScoring(t, ctx, pool, ch, inv, findings)
	require.NoError(t, syncGraph.Sync(ctx))
	require.EqualValues(t, 1000, envelopeNativeCount(t, ctx, graph, "MATCH (a:Asset)-[:ConnectedViaSG]->(:Asset) WHERE a.type='ec2_instance' RETURN count(*) AS n"))
	t.Logf("scoring drained and final graph verified %.3fs from first sync", time.Since(started).Seconds())
	startedRefresh := time.Now()
	checkRefresh(graph)
	require.EqualValues(t, 1000, envelopeNativeCount(t, ctx, graph, "MATCH (a:Asset)-[:ProtectedBy]->(:Asset) WHERE a.type='ec2_instance' RETURN count(*) AS n"))
	t.Logf("agent request to confirmed worker graph and native query: %s", time.Since(startedRefresh))
}

// Drain the local scoring inputs after first graph publication. The offline
// workload has no external threat feed, model, or notification delivery.
func verifyMixedScoring(t *testing.T, ctx context.Context, pool *pgxpool.Pool, ch *db.CH, inv *asset.Service, findings *finding.Service) {
	t.Helper()
	started := time.Now()
	cache := enrichcache.NewService(enrichcache.NewPGRepo(pool))
	workers := river.NewWorkers()
	scorer := enrich.NewService(findings, enrich.NewSignalCHRepo(ch), []enrich.Source{enrich.BaseSeverity{}, enrich.KEV{}, enrich.ExposureType{}})
	river.AddWorker(workers, &EnrichWorker{findings: newEnrichFindingFetcher(findings), enrich: scorer, cache: cache})
	river.AddWorker(workers, newEnrichSweepWorker(findings, cache, nil, nil))
	river.AddWorker(workers, &VMVulnWorker{assets: inv, findings: findings})
	river.AddWorker(workers, &BaseImageWorker{assets: inv, findings: findings})
	river.AddWorker(workers, &KEVWorker{})
	addRescueOnlyWorkers(workers)
	// refresh_vm_vuln and refresh_base_images run on the advisories lane.
	queues := map[string]river.QueueConfig{queueEnrich: queueConfig(queueEnrich), queueFeeds: queueConfig(queueFeeds),
		queueAdvisories: queueConfig(queueAdvisories)}
	queue, err := river.NewClient(riverpgxv5.New(pool), &river.Config{Workers: workers, Queues: queues})
	require.NoError(t, err)
	require.NoError(t, queue.Start(ctx))
	defer func() {
		stop, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		require.NoError(t, queue.StopAndCancel(stop))
	}()
	deadline := time.Now().Add(10 * time.Minute)
	for {
		var pending, failed int
		err := pool.QueryRow(ctx, "SELECT count(*) FILTER (WHERE state <> 'completed'), count(*) FILTER (WHERE cardinality(errors)>0) FROM river_job WHERE queue=ANY($1)", []string{queueEnrich, queueFeeds, queueAdvisories}).Scan(&pending, &failed)
		require.NoError(t, err)
		require.Zero(t, failed)
		if pending == 0 {
			break
		}
		require.True(t, time.Now().Before(deadline), "pending scoring jobs: %d", pending)
		time.Sleep(250 * time.Millisecond)
	}
	summary, err := findings.Summary(ctx, finding.Filter{})
	require.NoError(t, err)
	require.Positive(t, summary.Total)
	scored := 0
	for _, n := range summary.ByBand {
		scored += n
	}
	require.Equal(t, summary.Total, scored)
	t.Logf("scoring drained: %d of %d open findings have score bands, %.3fs", scored, summary.Total, time.Since(started).Seconds())
}

// Verify API-assigned IDs from provisioning, independently of collector output.
func verifyComputeFixture(t *testing.T, ctx context.Context, inv *asset.Service, input func(string) []byte) {
	t.Helper()
	one := func(file string) string { return strings.TrimSpace(string(input(file))) }
	assets := map[string]asset.Asset{}
	edges := map[scaleEdgeKey]asset.Edge{}
	add := func(id, name, kind string, meta map[string]string) {
		require.NotEmpty(t, id)
		_, exists := assets[id]
		require.False(t, exists, id)
		assets[id] = asset.Asset{ID: id, Name: name, Type: kind, Metadata: meta, Provider: asset.ProviderAWS, Region: "us-east-1"}
	}
	link := func(src, srcType, relation, dst, dstType string) {
		edges[scaleEdgeKey{src, relation, dst}] = asset.Edge{SrcID: src, SrcType: srcType, EdgeType: relation, DstID: dst, DstType: dstType}
	}
	vpc := one("vpc.txt")
	add(vpc, vpc, "vpc", map[string]string{"cidr_block": "10.42.0.0/16"})
	for _, pool := range []struct{ name, flavor string }{{"public", "t3.small"}, {"private", "m5.large"}} {
		group := one(pool.name + "-sg.txt")
		subnet := one(pool.name + "-subnet.txt")
		add(subnet, subnet, "subnet", map[string]string{"vpc_id": vpc})
		link(subnet, "subnet", "in_vpc", vpc, "vpc")
		ids := strings.Fields(one(pool.name + "-instances.txt"))
		require.Len(t, ids, 500)
		for _, id := range ids {
			add(id, id, "ec2_instance", map[string]string{"instance_type": pool.flavor, "security_groups": group})
			link(id, "ec2_instance", "protected_by", group, "security_group")
			link(id, "ec2_instance", "in_subnet", subnet, "subnet")
			link(id, "ec2_instance", "in_vpc", vpc, "vpc")
		}
	}
	volumes := strings.Fields(one("volumes.txt"))
	require.Len(t, volumes, 1000)
	for _, id := range volumes {
		add(id, id, "ebs_volume", nil)
	}
	clusters := strings.Fields(one("clusters.txt"))
	require.Len(t, clusters, 2)
	for _, arn := range clusters {
		add(arn, path.Base(arn), "ecs_cluster", nil)
	}
	services := strings.Fields(one("services.txt"))
	require.Len(t, services, 8)
	for i, arn := range services {
		add(arn, path.Base(arn), "ecs_service", map[string]string{"cluster": clusters[i/4]})
		id := arn + "/container/app"
		add(id, "app", "container", map[string]string{"service": arn, "image": "fixture/api:1"})
		link(arn, "ecs_service", "runs_container", id, "container")
	}
	verifySyncReadback(t, ctx, inv, assets, edges)
	t.Logf("verified compute/storage/network fixture: %d assets and %d relationships", len(assets), len(edges))
}

func packageSyncFeed(t *testing.T) (*osv.Client, *atomic.Int64) {
	t.Helper()
	var calls atomic.Int64
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Queries []struct {
				Package struct{ Name, Ecosystem string }
				Version string
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "invalid query", 400)
			return
		}
		versions := map[string]int{}
		results := make([]map[string]any, len(body.Queries))
		for i, q := range body.Queries {
			if q.Package.Name != "requests" || q.Package.Ecosystem != "PyPI" {
				http.Error(w, "unexpected package", 400)
				return
			}
			versions[q.Version]++
			results[i] = map[string]any{"vulns": []any{}}
			if q.Version == "2.19.0" {
				results[i] = map[string]any{"vulns": []map[string]string{{"id": "GHSA-sync-fixture", "modified": "2026-01-01T00:00:00Z"}}}
			}
		}
		if len(versions) != 2 || versions["2.19.0"] != 1 || versions["2.32.0"] != 1 {
			http.Error(w, "expected both fixture versions", 400)
			return
		}
		calls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	})
	mux.HandleFunc("GET /v1/vulns/GHSA-sync-fixture", func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, `{"id":"GHSA-sync-fixture","aliases":["CVE-2099-12345"],"summary":"fixture advisory","database_specific":{"severity":"HIGH"}}`)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return osv.NewFixtureClient(srv), &calls
}
