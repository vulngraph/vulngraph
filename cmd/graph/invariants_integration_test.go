//go:build integration

package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/rs/zerolog"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
	"github.com/vulngraph/vulngraph/internal/app/respond"
	"github.com/vulngraph/vulngraph/internal/collect"
	collectgithub "github.com/vulngraph/vulngraph/internal/collect/github"
	"github.com/vulngraph/vulngraph/internal/db"
	"github.com/vulngraph/vulngraph/internal/intel/osv"
	"github.com/vulngraph/vulngraph/internal/invariants"
	"github.com/vulngraph/vulngraph/internal/invariants/conformance"
	"github.com/vulngraph/vulngraph/internal/invariants/estate"
	"github.com/vulngraph/vulngraph/internal/migrate"
	"github.com/vulngraph/vulngraph/internal/worklimit"
)

// TestInvariantSuite runs the production worker and serve in this process
// against a scripted estate and checks every read surface against the
// invariant catalogue (ADR 118, docs/invariants.md). Only the external
// boundaries are swapped (seams.go): the collectors, the AWS Organizations
// discoverer, the OSV API and the image registries. Nothing leaves loopback.
func TestInvariantSuite(t *testing.T) {
	// The integration job runs every tagged test; this one has a job of its
	// own (CI invariants), which sets INVARIANT_SUITE.
	if os.Getenv("INVARIANT_SUITE") != "1" {
		t.Skip("set INVARIANT_SUITE=1 to run the invariant suite (docs/invariants.md)")
	}
	zerolog.SetGlobalLevel(zerolog.WarnLevel)
	defer zerolog.SetGlobalLevel(zerolog.TraceLevel)
	pgAdmin, chApp, chAdmin := os.Getenv("TEST_DATABASE_URL"), os.Getenv("TEST_CLICKHOUSE_URL"), os.Getenv("TEST_CLICKHOUSE_ADMIN_URL")
	if pgAdmin == "" || chApp == "" || chAdmin == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("CI must set TEST_DATABASE_URL, TEST_CLICKHOUSE_URL and TEST_CLICKHOUSE_ADMIN_URL for the invariant suite")
		}
		t.Skip("requires Postgres and ClickHouse admins that can create databases")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 24*time.Minute)
	defer cancel()
	cat, err := invariants.Load()
	require.NoError(t, err)
	manifest, err := estate.LoadManifest()
	require.NoError(t, err)
	report := invariants.NewReport(cat)
	outDir := os.Getenv("INVARIANT_REPORT_DIR")
	if outDir == "" {
		outDir = t.TempDir()
	}
	defer writeReport(t, report, outDir)

	phase := time.Now()
	pgDSN, chDSN := isolatedDatabases(t, ctx, pgAdmin, chApp, chAdmin)
	require.NoError(t, migrate.Run(ctx, pgDSN, chDSN))
	report.Phase("migrate", time.Since(phase))

	h := startInstance(t, ctx, pgDSN, chDSN)
	h.report, h.cat, h.manifest, h.outDir, h.logf = report, cat, manifest, outDir, t.Logf
	h.surfaces, err = invariants.Discover(invariantRepoRoot)
	require.NoError(t, err)
	h.spec, err = invariants.LoadSpec(invariantRepoRoot)
	require.NoError(t, err)
	h.signIn(t, ctx)

	// Sweep 1: the org discovers its two accounts, they and GitHub sync.
	phase = time.Now()
	h.createConnectors(t, ctx)
	h.quiesce(t, ctx, "sweep 1", true)
	report.Phase("sweep_1", time.Since(phase))
	t.Logf("sweep 1 quiescent after %s (kernel advisories %d, OSV queries %d, details %d, versions the corpus did not record %d)",
		time.Since(phase).Round(time.Second), estate.KernelAdvisories, h.osv.Queries.Load(), h.osv.Details.Load(), h.osv.Unrecorded.Load())
	ch, err := db.NewCH(ctx, chDSN, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	require.NoError(t, respond.NewCHRepo(ch).Record(ctx, respond.AuditEvent{
		ID: estate.DecisionAuditID, TS: time.Now(), Actor: "agent", Action: "decision",
		TargetType: "finding", TargetID: estate.DecisionFindingID(0),
		Details: `{"outcome":"parked_for_approval","action_class":"remediate"}`,
	}))

	phase = time.Now()
	h.survey(t, ctx, "sweep1")
	h.checkParity(t, ctx)
	h.checkOracles(t, ctx, 1)
	report.Phase("checks_1", time.Since(phase))

	// The decision queue at its scan cap, then one past it.
	phase = time.Now()
	h.checkDecisionCaps(t, ctx)
	h.checkRepoCaps(t, ctx)
	h.checkBlastCap(t, ctx)
	h.checkKernelComplete(t, ctx)
	report.Phase("caps", time.Since(phase))

	// Sweep 2: an instance is gone, images arrive in the other order, GitHub
	// gains a repository.
	phase = time.Now()
	h.syncAll(t, ctx)
	h.quiesce(t, ctx, "sweep 2", false)
	report.Phase("sweep_2", time.Since(phase))
	phase = time.Now()
	h.survey(t, ctx, "sweep2")
	h.checkOracles(t, ctx, 2)
	h.checkD4(t, ctx)
	report.Phase("checks_2", time.Since(phase))

	// Sweeps 3 to 9: deletion under faults and sweep stability (D1-D5).
	phase = time.Now()
	h.checkDeletion(t, ctx, chDSN)
	report.Phase("deletion", time.Since(phase))

	report.Finish()
	for _, f := range report.Failed() {
		t.Errorf("%s: %s %s", f.ID, f.Status, f.Detail)
	}
}

// isolatedDatabases creates a Postgres and a ClickHouse database for this run
// alone, dropped afterwards, and returns DSNs on them.
func isolatedDatabases(t *testing.T, ctx context.Context, pgAdmin, chApp, chAdmin string) (string, string) {
	t.Helper()
	name := "inv_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:16]
	conn, err := pgx.Connect(ctx, pgAdmin)
	require.NoError(t, err)
	_, err = conn.Exec(ctx, "CREATE DATABASE "+name)
	require.NoError(t, err)
	t.Cleanup(func() {
		drop, done := context.WithTimeout(context.Background(), 30*time.Second)
		defer done()
		_, _ = conn.Exec(drop, "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
		_ = conn.Close(drop)
	})
	root, err := db.NewCH(ctx, chAdmin, 1)
	require.NoError(t, err)
	require.NoError(t, root.Exec(ctx, "CREATE DATABASE "+name))
	t.Cleanup(func() {
		drop, done := context.WithTimeout(context.Background(), 30*time.Second)
		defer done()
		_ = root.Exec(drop, "DROP DATABASE IF EXISTS "+name+" SYNC")
		_ = root.Close()
	})
	return withDB(t, pgAdmin, name), withDB(t, chApp, name)
}

func withDB(t *testing.T, dsn, name string) string {
	t.Helper()
	u, err := url.Parse(dsn)
	require.NoError(t, err)
	u.Path = "/" + name
	return u.String()
}

// harness is one running instance and the suite's view of it.
type harness struct {
	base        string
	pool        *pgxpool.Pool
	osv         *estate.OSV
	osvServer   *httptest.Server
	aws         *estate.AWS
	github      *estate.GitHub
	report      *invariants.Report
	cat         invariants.Catalogue
	manifest    estate.Manifest
	outDir      string
	callers     map[string]caller
	children    []string
	ghID        string
	orgID       string
	reasons     *reasoncache.Service
	recorded    map[string]any
	recordedMCP map[string]any
	spec        invariants.Spec
	surfaces    invariants.Surfaces
	advanced    []int64 // the scheduled follow-ups quiesce brought forward
	logf        func(format string, args ...any)
	// The deletion phase (invariants_deletion_integration_test.go): the
	// real GitHub collector's fixture and its faults, the router that sends
	// installation 2 to it, its connector, and the worker's /metrics.
	ghFixture  *conformance.GitHub
	ghFaulty   *conformance.Faulty
	ghRouter   *estate.GitHubRouter
	ghRealID   string
	metricsURL string
}

// startInstance swaps the external boundaries, then starts worker() and
// serve() with the environment a single-node install would have, apart
// from what keeps the run on loopback: the feeds that reach the internet
// are switched off, OSV points at the fixture, and there is no LLM.
func startInstance(t *testing.T, ctx context.Context, pgDSN, chDSN string) *harness {
	t.Helper()
	fixture, err := estate.NewOSV()
	require.NoError(t, err)
	h := &harness{osv: fixture, recorded: map[string]any{}, recordedMCP: map[string]any{}}
	sweeps := &estate.Sweeps{}
	h.aws, h.github = &estate.AWS{Sweeps: sweeps, Script: &estate.Script{}}, &estate.GitHub{Sweeps: sweeps}
	osvServer := httptest.NewServer(h.osv)
	t.Cleanup(osvServer.Close)
	h.osvServer = osvServer
	h.ghFixture = &conformance.GitHub{}
	h.ghFixture.SetRepos(realRepos(estate.RealRepos)...)
	h.ghFaulty = &conformance.Faulty{Next: h.ghFixture, Proto: conformance.GitHubProtocol{}}
	ghServer := httptest.NewTLSServer(h.ghFaulty)
	t.Cleanup(ghServer.Close)
	h.ghRouter = &estate.GitHubRouter{Scripted: h.github}

	// The production GitHub collector, wired by the worker, reads
	// installation 2 from the fixture; installation 1 stays scripted.
	overrideCollectors = func(r *collect.Registry) {
		if prod, err := r.For(connector.TypeGitHub); err == nil {
			if gh, ok := prod.(*collectgithub.Collector); ok {
				gh.UseFixture(ghServer)
				h.ghRouter.SetReal(gh)
			}
		}
		estate.Register(r, h.aws, h.ghRouter)
	}
	newOSVClient = func() *osv.Client { return osv.NewFixtureClient(osvServer) }
	newOrgDiscoverer = func() connector.OrgDiscoverer { return estate.Org{} }
	imageSourceOverride = estate.ImageSource{}
	// GitHub Actions runners lack a container cgroup memory file under /sys/fs/cgroup;
	// keep the suite unmanaged on Linux just as NewContainer is on non-Linux hosts.
	newWorkerCapacity = func() *worklimit.Controller {
		return worklimit.New(func() (worklimit.Sample, error) {
			return worklimit.Sample{At: time.Now(), MemoryKnown: true}, nil
		})
	}
	t.Cleanup(func() {
		overrideCollectors, newOSVClient, newOrgDiscoverer, imageSourceOverride, newWorkerCapacity = nil, osv.NewClient, defaultOrgDiscoverer, nil, worklimit.NewContainer
	})

	key := make([]byte, 32)
	_, _ = rand.Read(key)
	addr, rpc := "127.0.0.1:"+freePort(t), freePort(t)
	env := map[string]string{
		"DATABASE_URL":        pgDSN,
		"CLICKHOUSE_URL":      chDSN,
		"GRAPH_SECRET_KEY":    base64.StdEncoding.EncodeToString(key),
		"ADDR":                addr,
		"GRAPH_RPC_PORT":      rpc,
		"GRAPH_RPC_URL":       "http://127.0.0.1:" + rpc,
		"GRAPH_RPC_SECRET":    "invariants-" + uuid.NewString(),
		"GRAPH_SNAPSHOT_PATH": filepath.Join(t.TempDir(), "snapshot.gz"),
		"GRAPH_MEMORY_MB":     "4096",
		"COOKIE_INSECURE":     "true",
		"SYNC_INTERVAL":       "720h",
		// The per-user budgets of the costly tools would hold the survey for
		// minutes; they are operator settings, and the suite checks answers.
		"ALERT_CONTEXT_RATE_LIMIT_PER_USER": "0",
		"CYPHER_RATE_LIMIT_PER_USER":        "0",
		"LLM_RATE_LIMIT_PER_USER":           "0",
		"INTEL_KEV_DISABLED":                "true",
		"INTEL_EPSS_DISABLED":               "true",
		"INTEL_MALFEED_DISABLED":            "true",
		"INTEL_ALAS_DISABLED":               "true",
		"INTEL_ELSA_DISABLED":               "true",
		"DOMAIN_MONITOR_DISABLED":           "true",
		"TAKEOVER_PROBE_DISABLED":           "true",
		"API_KEY_MAX_LIFETIME_DAYS":         "30",
		"PG_MAX_CONNS_WORKER":               "20",
		"PG_MAX_CONNS_SERVE":                "10",
		"APPROVAL_TOKEN_SECRET":             "invariants-approval-" + uuid.NewString(),
	}
	for k, v := range envOverrides() {
		env[k] = v
	}
	getenv := func(k string) string { return env[k] }
	// The worker alone serves /metrics, for the deletion phase's
	// delivery-mismatch count.
	metricsPort := freePort(t)
	h.metricsURL = "http://127.0.0.1:" + metricsPort + "/metrics"
	workerEnv := func(k string) string {
		if k == "METRICS_PORT" {
			return metricsPort
		}
		return env[k]
	}
	runCtx, stop := context.WithCancel(ctx)
	done := make(chan error, 2)
	go func() { done <- worker(runCtx, workerEnv) }()
	go func() { done <- serve(runCtx, getenv) }()
	t.Cleanup(func() {
		stop()
		for range 2 {
			select {
			case <-done:
			case <-time.After(30 * time.Second):
				t.Log("an instance process did not stop within 30s")
			}
		}
	})
	h.base = "http://" + addr
	pool, err := db.NewPool(ctx, pgDSN, 4)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	h.pool = pool
	h.reasons = reasoncache.NewService(reasoncache.NewPGRepo(pool))
	h.waitHTTP(t, ctx, done)
	return h
}

// envOverrides lets a run shrink or widen the estate from the environment
// (INVARIANT_ENV="K=V,K=V"), for measuring, without editing the suite.
func envOverrides() map[string]string {
	out := map[string]string{}
	for _, kv := range strings.Split(os.Getenv("INVARIANT_ENV"), ",") {
		if k, v, ok := strings.Cut(kv, "="); ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}

func testPEM(t *testing.T) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)}))
}

// signIn creates the admin, signs in as the UI does, and mints an unlimited
// API key and one limited to AccountA.
func (h *harness) signIn(t *testing.T, ctx context.Context) {
	t.Helper()
	const email, password = "admin@example.com", "invariant-suite-password"
	authSvc := auth.NewService(auth.NewPGRepo(h.pool, nil))
	_, err := authSvc.CreateUser(ctx, email, password, auth.RoleAdmin)
	require.NoError(t, err)
	cookie := h.login(t, ctx, email, password)
	session := caller{name: invariants.CallerSession, cookie: cookie}
	h.callers = map[string]caller{invariants.CallerSession: session}
	var key struct {
		Key string `json:"key"`
	}
	h.postJSON(t, ctx, session, "/api/keys", map[string]any{"name": "invariants-unlimited", "scopes": "admin"}, &key)
	h.callers[invariants.CallerKey] = caller{name: invariants.CallerKey, bearer: key.Key}
	h.postJSON(t, ctx, session, "/api/keys", map[string]any{"name": "invariants-account", "scopes": "read",
		"allowed_accounts": []string{estate.AccountA}}, &key)
	h.callers[invariants.CallerAccountKey] = caller{name: invariants.CallerAccountKey, bearer: key.Key, mcpOnly: true}
}

// createConnectors adds the org and the GitHub installation through the API
// and syncs them: the org's discovery adds its member accounts, and their
// first syncs follow.
func (h *harness) createConnectors(t *testing.T, ctx context.Context) {
	t.Helper()
	s := h.callers[invariants.CallerSession]
	var org, gh struct {
		ID string `json:"id"`
	}
	h.postJSON(t, ctx, s, "/api/connectors", map[string]any{"type": "aws_org", "name": "acme-org", "config": map[string]string{
		"management_role_arn": "arn:aws:iam::111111111111:role/acme-org-reader", "external_id": "acme-external-id", "member_role_name": "acme-reader", "regions": estate.Region,
	}}, &org)
	h.postJSON(t, ctx, s, "/api/connectors", map[string]any{"type": "github", "name": "acme-github", "config": map[string]string{
		"app_id": "1", "installation_id": "1", "private_key_pem": testPEM(t),
	}}, &gh)
	h.orgID, h.ghID = org.ID, gh.ID
	h.postJSON(t, ctx, s, "/api/connectors/"+org.ID+"/sync", nil, nil)
	h.postJSON(t, ctx, s, "/api/connectors/"+gh.ID+"/sync", nil, nil)
	// The member connectors exist once discovery ran; wait for them.
	deadline := time.Now().Add(3 * time.Minute)
	for {
		var list []struct {
			ID, Type string
			Config   map[string]string
		}
		h.getJSON(t, ctx, s, "/api/connectors", &list)
		h.children = h.children[:0]
		for _, c := range list {
			if c.Type == "aws" {
				h.children = append(h.children, c.ID)
			}
		}
		if len(h.children) == 2 {
			break
		}
		require.Truef(t, time.Now().Before(deadline), "the org discovered %d member accounts, want 2", len(h.children))
		h.waitTick(ctx)
	}
	for _, id := range h.children {
		h.postJSON(t, ctx, s, "/api/connectors/"+id+"/sync", nil, nil)
	}
}

// syncAll starts sweep 2 through the API.
func (h *harness) syncAll(t *testing.T, ctx context.Context) {
	t.Helper()
	s := h.callers[invariants.CallerSession]
	for _, id := range append([]string{h.ghID}, h.children...) {
		h.postJSON(t, ctx, s, "/api/connectors/"+id+"/sync", nil, nil)
	}
}

func writeReport(t *testing.T, r *invariants.Report, dir string) {
	if r.Summary == nil {
		r.Finish()
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Errorf("INVARIANT_REPORT: %v", err)
		return
	}
	path := filepath.Join(dir, "invariant-report.json")
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Errorf("INVARIANT_REPORT: %v", err)
		return
	}
	t.Logf("INVARIANT_REPORT %s: %v in %s", path, r.Summary, r.Duration)
}
