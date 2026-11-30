//go:build integration

package jobs

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	ec2api "github.com/aws/aws-sdk-go-v2/service/ec2"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/google/uuid"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/riverqueue/river/rivertest"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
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
	worker := &SyncWorker{connectors: conns, registry: reg, assets: inv, findings: findings, checks: checks.Default()}
	var awsJob *river.Job[SyncConnectorArgs]
	for _, kind := range []connector.Type{connector.TypeAWS, connector.TypeGitHub} {
		var producer collect.Collector = aws.LocalStackSyncFixture{}
		if kind == connector.TypeGitHub {
			producer = &scaleCollector{data: input("github.json")}
		}
		reg.Register(kind, producer)
		id := uuid.NewString()
		enc, err := cipher.EncryptWithAAD([]byte("{}"), []byte("connector:"+id))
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
			for n := 0; n < 5000; n++ {
				name := fmt.Sprintf("app-%04d.sync.example.test", n)
				id := zone + "/A/" + name
				want[id] = asset.Asset{ID: id, Name: name, Type: "dns_record", Region: "global", Provider: asset.ProviderAWS, Metadata: map[string]string{"values": "192.0.2.10", "ttl": "300"}}
				e := asset.Edge{SrcID: id, SrcType: "dns_record", EdgeType: "member_of_zone", DstID: "aws-zone:" + zone, DstType: "dns_zone"}
				edges[scaleEdgeKey{id, e.EdgeType, e.DstID}] = e
			}
			verifySyncReadback(t, ctx, inv, want, edges)
			t.Log("verified all 5000 seeded DNS records and zone memberships after two live LocalStack syncs")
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
