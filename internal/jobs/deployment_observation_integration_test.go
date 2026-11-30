//go:build integration

package jobs

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/db"
	"github.com/vulngraph/vulngraph/internal/intel/osv"
	"github.com/vulngraph/vulngraph/internal/scanner/imagevuln"
)

const fixtureCVE = "CVE-2099-12345"

var deploymentIDs = []string{"fixture-public-vulnerable", "fixture-private-vulnerable", "fixture-public-clean"}

// The deployment measurement controls AWS service transport independently of
// the signed loopback TCP cohort. SDK request/response serialization is real.
type localEstateTransport struct{ handler http.Handler }

func (l localEstateTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := r.Context().Err(); err != nil {
		return nil, err
	}
	rec := httptest.NewRecorder()
	l.handler.ServeHTTP(rec, r)
	if r.Body != nil {
		_ = r.Body.Close()
	}
	return rec.Result(), nil
}

type deploymentObservation struct {
	scanner    ImageVulnScanner
	advisories *osv.Client
	pulls      atomic.Int64
	queries    atomic.Int64
	remediated atomic.Bool
}

func deploymentDigest(clean bool) string {
	if clean {
		return "sha256:" + strings.Repeat("b", 64)
	}
	return "sha256:" + strings.Repeat("a", 64)
}
func (d *deploymentObservation) Open(_ context.Context, _, digest string) (fs.FS, func(), error) {
	version := "2.19.0"
	if digest == deploymentDigest(true) {
		version = "2.32.0"
	} else if digest != deploymentDigest(false) {
		return nil, nil, fmt.Errorf("unknown fixture digest %q", digest)
	}
	d.pulls.Add(1)
	return fstest.MapFS{"requirements.txt": {Data: []byte("requests==" + version + "\n")}}, func() {}, nil
}
func newDeploymentObservation(t *testing.T) *deploymentObservation {
	t.Helper()
	d := new(deploymentObservation)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Queries []struct {
				Version string
				Package struct{ Name, Ecosystem string }
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "invalid batch", 400)
			return
		}
		results := make([]map[string]any, len(body.Queries))
		for i, q := range body.Queries {
			results[i] = map[string]any{"vulns": []any{}}
			if q.Package.Name == "requests" && q.Package.Ecosystem == "PyPI" && q.Version == "2.19.0" {
				results[i]["vulns"] = []map[string]string{{"id": "GHSA-fixture-deployment", "modified": "2026-01-01T00:00:00Z"}}
			}
		}
		d.queries.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	})
	mux.HandleFunc("GET /v1/vulns/GHSA-fixture-deployment", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"id":"GHSA-fixture-deployment","aliases":["CVE-2099-12345"],"summary":"fixture","database_specific":{"severity":"HIGH"}}`)
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	d.advisories = osv.NewFixtureClient(server)
	d.scanner = imagevuln.New(d, imagevuln.OSVAdapter{Client: d.advisories})
	return d
}
func (d *deploymentObservation) Collect(context.Context, map[string]string) (collect.Result, error) {
	var result collect.Result
	now := time.Now().UTC()
	for i, id := range deploymentIDs {
		img := collect.RunningImage{Ref: "fixture.invalid/service", Digest: deploymentDigest(i == 2)}
		if i != 1 {
			result.Assets = append(result.Assets, collect.ImageAsset(img, asset.ProviderGCP, "us-central1", "product", now))
		}
		public := i == 2 || (i == 0 && !d.remediated.Load())
		result.Assets = append(result.Assets, asset.Asset{ID: id, Name: id, Type: "cloudrun_service", AccountID: "product", Provider: asset.ProviderGCP, Region: "us-central1", LastSeen: now, DiscoveredAt: now, Metadata: map[string]string{"public": strconv.FormatBool(public)}})
		result.Edges = append(result.Edges, collect.RunsImageEdge(id, "cloudrun_service", img))
	}
	return result, nil
}

type deploymentRead struct {
	ID                       string
	Image, Package, Advisory bool
	Published                bool
	Hops                     *int
	Answer                   bool
}

func observedJSON(t *testing.T, ctx context.Context, handler http.HandlerFunc, method, path string, body any, out any) {
	t.Helper()
	data, err := json.Marshal(body)
	require.NoError(t, err)
	req := httptest.NewRequestWithContext(ctx, method, path, bytes.NewReader(data))
	rec := httptest.NewRecorder()
	handler(rec, req)
	if path == "/api/graph/query" && rec.Code == http.StatusBadRequest {
		var problem struct{ Detail string }
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &problem))
		require.Equal(t, explore.ErrNoSeed.Error(), problem.Detail)
		return
	}
	require.Equal(t, 200, rec.Code, rec.Body.String())
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), out))
}
func readDeployment(t *testing.T, ctx context.Context, handler *explore.Handler, fh *finding.Handler, i int) deploymentRead {
	t.Helper()
	id := deploymentIDs[i]
	imageID := collect.ImageAssetID(deploymentDigest(i == 2))
	pkg := "pkg:pypi/requests@2.19.0"
	if i == 2 {
		pkg = "pkg:pypi/requests@2.32.0"
	}
	read := deploymentRead{ID: id}
	// Query the workload alone so a hit on another seed cannot mask fallback.
	query := explore.GraphQuerySpec{Seed: explore.NodeMatch{IDs: []string{id}}, Traverse: []explore.Traverse{{EdgeTypes: []string{"runs_image"}, Direction: explore.DirectionOut}, {EdgeTypes: []string{"runs_package"}, Direction: explore.DirectionOut}}}
	var topology explore.Result
	observedJSON(t, ctx, handler.Query, "POST", "/api/graph/query", query, &topology)
	require.False(t, topology.Truncated)
	for _, e := range topology.Edges {
		if e.SrcID == id && e.DstID == imageID && e.EdgeType == "runs_image" {
			read.Image = true
		}
		if e.SrcID == imageID && e.DstID == pkg && e.EdgeType == "runs_package" {
			read.Package = true
		}
	}
	var native explore.Result
	observedJSON(t, ctx, handler.Cypher, "POST", "/api/graph/cypher", map[string]string{"query": fmt.Sprintf("MATCH (a:Asset {id:'%s'}) RETURN a.internet_hops AS hops", id)}, &native)
	require.False(t, native.Truncated)
	if len(native.Rows) > 0 {
		require.Len(t, native.Rows, 1)
		v, ok := native.Rows[0]["hops"].(float64)
		require.True(t, ok)
		h := int(v)
		read.Hops = &h
		read.Published = true
	}
	var page struct {
		Items []struct {
			ResourceID string `json:"resource_id"`
			CheckID    string `json:"check_id"`
		}
		NextCursor string `json:"next_cursor"`
	}
	observedJSON(t, ctx, fh.List, "GET", "/api/findings?resource_id="+url.QueryEscape(pkg)+"&check_id="+fixtureCVE, nil, &page)
	require.Empty(t, page.NextCursor)
	for _, f := range page.Items {
		require.Equal(t, pkg, f.ResourceID)
		require.Equal(t, fixtureCVE, f.CheckID)
		read.Advisory = true
	}
	read.Answer = read.Image && read.Package && read.Advisory && read.Hops != nil && *read.Hops >= 0
	return read
}

func (d *deploymentObservation) observe(t *testing.T, ctx context.Context, pool *pgxpool.Pool, ch *db.CH, client *river.Client[pgx.Tx], cipher *connector.Cipher, findings *finding.Service, inv *asset.Service, graph *graphstore.Service) {
	t.Helper()
	repo := explore.NewCHRepo(ch).WithDeletionVerifier(inv)
	handler := explore.NewHandler(explore.NewService(explore.NewFallbackRepo(explore.NewLocalLadybugRepo(graph), repo)), graph)
	fh := finding.NewHandler(findings, nil)
	id := uuid.NewString()
	config, err := cipher.EncryptWithAAD([]byte(`{}`), []byte("connector:"+id))
	require.NoError(t, err)
	rows, err := pool.Query(ctx, "SELECT id FROM connectors WHERE type='aws' ORDER BY id")
	require.NoError(t, err)
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	require.NoError(t, err)
	require.Len(t, ids, 100)
	for _, bg := range ids {
		_, err = client.Insert(ctx, SyncConnectorArgs{ConnectorID: bg}, nil)
		require.NoError(t, err)
	}
	job, err := client.Insert(ctx, CorrelateArgs{}, fullCorrelateOpts())
	require.NoError(t, err)
	start := time.Now().UTC()
	_, err = pool.Exec(ctx, "INSERT INTO connectors(id,type,name,config_enc) VALUES($1,'gcp','deployment-fixture',$2)", id, config)
	require.NoError(t, err)
	syncJob, err := client.Insert(ctx, SyncConnectorArgs{ConnectorID: id}, nil)
	require.NoError(t, err)
	file, err := os.Create(filepath.Join(os.Getenv("PERF_ENVELOPE_DIR"), "deployment-reads.jsonl"))
	require.NoError(t, err)
	defer file.Close()
	enc := json.NewEncoder(file)
	require.NoError(t, enc.Encode(map[string]any{"deploy": start, "sync_job": syncJob.Job.ID, "background_full_job": job.Job.ID, "window_seconds": 60}))
	for {
		sample := make([]deploymentRead, 3)
		for i := range sample {
			sample[i] = readDeployment(t, ctx, handler, fh, i)
		}
		require.NoError(t, enc.Encode(map[string]any{"at": time.Now().UTC(), "states": sample, "pulls": d.pulls.Load(), "batch_requests": d.queries.Load()}))
		require.False(t, sample[1].Answer)
		require.False(t, sample[2].Answer)
		if sample[0].Answer && !d.remediated.Load() {
			d.remediated.Store(true)
			_, err = client.Insert(ctx, SyncConnectorArgs{ConnectorID: id}, nil)
			require.NoError(t, err)
			require.NoError(t, enc.Encode(map[string]any{"remediate": time.Now().UTC()}))
		}
		if time.Since(start) >= 60*time.Second {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		case <-time.After(2 * time.Second):
		}
	}
	var state string
	require.NoError(t, pool.QueryRow(ctx, "SELECT state FROM river_job WHERE id=$1", syncJob.Job.ID).Scan(&state))
	require.Equal(t, "completed", state)
}
