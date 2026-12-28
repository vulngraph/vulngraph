//go:build integration

package main

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/forget"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/db"
	"github.com/vulngraph/vulngraph/internal/graphschema"
	"github.com/vulngraph/vulngraph/internal/invariants"
	"github.com/vulngraph/vulngraph/internal/invariants/conformance"
	"github.com/vulngraph/vulngraph/internal/invariants/estate"
)

// The deletion phase (ADR 118 phase 2): sweeps 3 to 9 after the phase 1
// checks, each with Result-level faults in the scripted AWS collector and
// HTTP-level faults in the real GitHub collector's fixture.
//
//   - D1: a sweep that faults in scope S retires nothing in S, and whatever
//     it retires is absent from a listing it claimed complete, or proved
//     gone (Superseded, OCI terminal, a provider's closure).
//   - D2: a later sweep in which the resource really is gone retires it, so
//     D1 cannot pass by retiring nothing at all.
//   - D3: each fault class reads on the connector as the contract says (a
//     budget in progress, a refusal partial and naming the permission, a
//     failure partial), on REST and on MCP alike.
//   - D5: two identical full sweeps change no finding, churn no asset, emit
//     no drift, drop no claim for an undelivered payload, and leave every
//     fingerprint and decision record as it was.

// snapshot is what retirement and churn are read from after a sweep.
type snapshot struct {
	at           time.Time
	deletions    map[string]string // asset id → connector
	hashes       map[string]storedHash
	findings     map[string]findingState
	edges        map[string]uint64 // source id → fresh out-edges
	fingerprints map[string]string // connector → sync fingerprint
	reasoning    map[string]string // finding id → its fingerprints and decision time
	verdicts     int
	mismatches   float64
}

// storedHash is one connector_asset_hashes row.
type storedHash struct {
	connector, asset, hash, typ, region string
	changes                             int
}

type findingState struct {
	resource, severity, reason string
	resolved                   bool
}

const (
	qFindingStates = `SELECT id, argMax(resource_id, synced_at), argMax(severity, synced_at),
		argMax(resolved_at, synced_at) > toDateTime('2000-01-01 00:00:00'), argMax(resolution_reason, synced_at)
		FROM findings GROUP BY source, id`
	qFreshOutEdges = `SELECT src_id, uniqExact(edge_type, dst_id) FROM graph_edges WHERE ` + graphschema.EdgeFreshnessCond + ` GROUP BY src_id`
)

func (h *harness) snapshot(t *testing.T, ctx context.Context, ch *db.CH) snapshot {
	t.Helper()
	s := snapshot{at: time.Now(), deletions: map[string]string{}, hashes: map[string]storedHash{}, findings: map[string]findingState{},
		edges: map[string]uint64{}, fingerprints: map[string]string{}, reasoning: map[string]string{}}
	pgRows(t, ctx, h, `SELECT asset_id, connector_id FROM asset_deletions`, func(scan func(...any) error) {
		var id, conn string
		require.NoError(t, scan(&id, &conn))
		s.deletions[id] = conn
	})
	pgRows(t, ctx, h, `SELECT connector_id::text, asset_id, hash, asset_type, region, change_count FROM connector_asset_hashes`, func(scan func(...any) error) {
		var r storedHash
		require.NoError(t, scan(&r.connector, &r.asset, &r.hash, &r.typ, &r.region, &r.changes))
		s.hashes[r.connector+" "+r.asset] = r
	})
	pgRows(t, ctx, h, `SELECT id::text, sync_fingerprint FROM connectors`, func(scan func(...any) error) {
		var id, fp string
		require.NoError(t, scan(&id, &fp))
		s.fingerprints[id] = fp
	})
	pgRows(t, ctx, h, `SELECT finding_id, fingerprint || '|' || evidence_fingerprint || '|' || context_fingerprint || '|' || decided_at::text FROM reasoning_cache`, func(scan func(...any) error) {
		var id, fp string
		require.NoError(t, scan(&id, &fp))
		s.reasoning[id] = fp
	})
	require.NoError(t, h.pool.QueryRow(ctx, `SELECT count(*) FROM decision_verdicts`).Scan(&s.verdicts))
	require.NoError(t, ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var id string
			var f findingState
			if err := rows.Scan(&id, &f.resource, &f.severity, &f.resolved, &f.reason); err != nil {
				return err
			}
			s.findings[id] = f
		}
		return rows.Err()
	}, qFindingStates))
	require.NoError(t, ch.Select(ctx, func(rows driver.Rows) error {
		for rows.Next() {
			var src string
			var n uint64
			if err := rows.Scan(&src, &n); err != nil {
				return err
			}
			s.edges[src] = n
		}
		return rows.Err()
	}, qFreshOutEdges))
	s.mismatches = h.metric(t, ctx, `graph_forget_refusals_total{refusal="delivery_mismatch"}`)
	return s
}

func pgRows(t *testing.T, ctx context.Context, h *harness, q string, each func(scan func(...any) error)) {
	t.Helper()
	rows, err := h.pool.Query(ctx, q)
	require.NoError(t, err)
	defer rows.Close()
	for rows.Next() {
		each(rows.Scan)
	}
	require.NoError(t, rows.Err())
}

// metric reads one counter from the worker's /metrics; absent is 0.
func (h *harness) metric(t *testing.T, ctx context.Context, series string) float64 {
	t.Helper()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, h.metricsURL, nil)
	require.NoError(t, err)
	resp, err := http.DefaultTransport.RoundTrip(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if rest, ok := strings.CutPrefix(sc.Text(), series+" "); ok {
			v, err := strconv.ParseFloat(strings.TrimSpace(rest), 64)
			require.NoError(t, err)
			return v
		}
	}
	require.NoError(t, sc.Err())
	return 0
}

// retired is what a sweep retired between two snapshots.
type retired struct {
	assets   map[string]storedHash // pruned hash or new deletion record
	findings map[string]findingState
	edges    map[string]uint64 // source → out-edges lost
}

func retiredBetween(before, after snapshot) retired {
	r := retired{assets: map[string]storedHash{}, findings: map[string]findingState{}, edges: map[string]uint64{}}
	for key, row := range before.hashes {
		if _, ok := after.hashes[key]; !ok {
			r.assets[row.asset] = row
		}
	}
	for id, conn := range after.deletions {
		if before.deletions[id] == "" {
			if _, ok := r.assets[id]; !ok {
				r.assets[id] = storedHash{connector: conn, asset: id}
			}
		}
	}
	for id, f := range after.findings {
		if b, ok := before.findings[id]; ok && !b.resolved && f.resolved {
			r.findings[id] = f
		}
	}
	for src, n := range before.edges {
		if after.edges[src] < n {
			r.edges[src] = n - after.edges[src]
		}
	}
	return r
}

// sweepAll syncs every connector through the API, waits for quiescence and
// reads a snapshot.
func (h *harness) sweepAll(t *testing.T, ctx context.Context, ch *db.CH, what string) snapshot {
	t.Helper()
	h.syncAll(t, ctx)
	if h.ghRealID != "" {
		h.postJSON(t, ctx, h.callers[invariants.CallerSession], "/api/connectors/"+h.ghRealID+"/sync", nil, nil)
	}
	h.quiesce(t, ctx, what, false)
	return h.snapshot(t, ctx, ch)
}

// accountOf maps the org's member connectors to their accounts, by an asset
// each one alone holds.
func (h *harness) accountConnectors(s snapshot) map[string]string {
	out := map[string]string{}
	for _, row := range s.hashes {
		switch row.asset {
		case estate.DecisionsHost:
			out[estate.AccountA] = row.connector
		case estate.PrivateRDS:
			out[estate.AccountB] = row.connector
		}
	}
	return out
}

func (h *harness) checkDeletion(t *testing.T, ctx context.Context, chDSN string) {
	t.Helper()
	ch, err := db.NewCH(ctx, chDSN, 2)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	s := h.callers[invariants.CallerSession]

	// Sweep 3: the real GitHub installation joins.
	var gh struct {
		ID string `json:"id"`
	}
	h.postJSON(t, ctx, s, "/api/connectors", map[string]any{"type": "github", "name": "acme-github-split", "config": map[string]string{
		"app_id": "2", "installation_id": estate.RealInstallation, "private_key_pem": testPEM(t),
	}}, &gh)
	h.ghRealID = gh.ID
	s3 := h.sweepAll(t, ctx, ch, "sweep 3")
	accounts := h.accountConnectors(s3)
	require.Len(t, accounts, 2, "both member accounts hold assets")
	h.checkSplitHappened(t, ctx)

	// Sweeps 4 and 5 read the same estate: D5.
	s4 := h.sweepAll(t, ctx, ch, "sweep 4")
	s5 := h.sweepAll(t, ctx, ch, "sweep 5")
	h.checkD5(s4, s5)

	// Sweep 6: A's instance listing is refused while a group it lists in
	// full is deleted; B's database listing is throttled; one of the real
	// installation's SBOM reads fails.
	h.aws.Script.Fail(estate.AccountA, estate.Fault{Class: estate.FaultForbidden, Family: "ec2:instances"})
	h.aws.Script.Remove(estate.RetiredSG)
	h.aws.Script.Fail(estate.AccountB, estate.Fault{Class: estate.FaultThrottle, Family: "rds:databases"})
	h.ghFaulty.Set(conformance.Fault{Class: conformance.ServerError, Op: conformance.OpGitHubSBOM, Scope: estate.RealRepoName(1)})
	s6 := h.sweepAll(t, ctx, ch, "sweep 6")
	h.ghFaulty.Set()
	h.checkD1(ctx, "sweep6", s5, s6, accounts, []string{estate.RealRepoName(1)})
	h.checkRetired("D2:retired_sg_in_faulted_sweep", s5, s6, estate.RetiredSG)
	h.checkD3(ctx, "forbidden", accounts[estate.AccountA], connector3{health: "partial", names: "ec2:DescribeInstances"})
	h.checkD3(ctx, "throttle", accounts[estate.AccountB], connector3{health: "in_progress", cause: "budget"})
	h.checkD3(ctx, "server_error", h.ghRealID, connector3{health: "partial"})

	// Sweep 7: A's instance listing is cut a page in; B's sweep runs out
	// of time; a batch of the real installation lists one repository fewer
	// than the plan did.
	h.aws.Script.Fail(estate.AccountA, estate.Fault{Class: estate.FaultCutPage, Family: "ec2:instances"})
	h.aws.Script.Fail(estate.AccountB, estate.Fault{Class: estate.FaultDeadline, Family: "ec2:instances"})
	dropped := estate.RealRepoName(52)
	h.ghFixture.Unlist(dropped, 1)
	s7 := h.sweepAll(t, ctx, ch, "sweep 7")
	h.ghFixture.Relist()
	h.checkD1(ctx, "sweep7", s6, s7, accounts, []string{dropped})
	h.checkD3(ctx, "cut_page", accounts[estate.AccountA], connector3{health: "partial"})
	h.checkD3(ctx, "deadline", accounts[estate.AccountB], connector3{health: "in_progress", cause: "budget"})
	h.checkD3(ctx, "batch_dropped_repo", h.ghRealID, connector3{health: "partial", unread: dropped})

	// Sweep 8: A's payload is lost after its claims were made; B delivers,
	// and an instance of B's is really gone; the real installation is
	// throttled.
	h.aws.Script.Fail(estate.AccountA, estate.Fault{Class: estate.FaultPayloadLost})
	h.aws.Script.Remove(estate.GoneInstanceB)
	h.ghFaulty.Set(conformance.Fault{Class: conformance.Throttle, Op: conformance.OpGitHubSBOM, Scope: estate.RealRepoName(3)})
	s8 := h.sweepAll(t, ctx, ch, "sweep 8")
	h.ghFaulty.Set()
	h.checkD1(ctx, "sweep8", s7, s8, accounts, []string{estate.RealRepoName(3)})
	h.checkRetired("D2:account_b_retires_beside_a_lost_payload", s7, s8, estate.GoneInstanceB)
	h.report.Check("D1:payload_lost_claims_dropped", func() string {
		if s8.mismatches <= s7.mismatches {
			return fmt.Sprintf("account A's claims outran its lost payload and no delivery mismatch was counted (%v then %v)", s7.mismatches, s8.mismatches)
		}
		return ""
	}())
	h.checkD3(ctx, "throttle", h.ghRealID, connector3{health: "in_progress", cause: "budget"})

	// Sweep 9: the faulted instance and the dropped repository are really
	// gone, and every listing reads whole: both retire (D2).
	h.aws.Script.Remove(estate.FaultedInstance)
	var kept []conformance.GitHubRepo
	for _, r := range realRepos(estate.RealRepos) {
		if r.Name != dropped {
			kept = append(kept, r)
		}
	}
	h.ghFixture.SetRepos(kept...)
	s9 := h.sweepAll(t, ctx, ch, "sweep 9")
	h.checkD1(ctx, "sweep9", s8, s9, accounts, nil)
	h.checkRetired("D2:faulted_instance_gone", s8, s9, estate.FaultedInstance)
	h.checkRetired("D2:dropped_repo_gone", s8, s9, dropped)
	h.report.Check("D2:gone_instance_findings_resolved", h.findingsGone(s9, estate.FaultedInstance))
}

func realRepos(n int) []conformance.GitHubRepo {
	out := make([]conformance.GitHubRepo, n)
	for i := range out {
		out[i] = conformance.GitHubRepo{Name: estate.RealRepoName(i), Packages: i % 3}
	}
	return out
}

// checkSplitHappened: the real installation's sync ran as scope jobs, or
// the per-scope cases below test nothing.
func (h *harness) checkSplitHappened(t *testing.T, ctx context.Context) {
	t.Helper()
	var units int
	require.NoError(t, h.pool.QueryRow(ctx, `SELECT count(*) FROM river_job s WHERE s.kind = 'sync_scope' AND (s.args->>'run_id')::bigint IN
		(SELECT id FROM river_job WHERE kind = 'sync_connector' AND args->>'connector_id' = $1)`, h.ghRealID).Scan(&units))
	h.report.Check("D1:github_sync_split", func() string {
		if units < 3 {
			return fmt.Sprintf("the real installation's sync ran %d scope jobs, want the installation unit and two batches", units)
		}
		return ""
	}())
}

// checkD1 checks what one faulted sweep retired. faulted are the scopes
// the real installation's fault hit; the scripted accounts' are what their
// fault left out.
func (h *harness) checkD1(ctx context.Context, sweep string, before, after snapshot, accounts map[string]string, faulted []string) {
	r := retiredBetween(before, after)
	inScope := map[string]bool{}
	for _, a := range []string{estate.AccountA, estate.AccountB} {
		for _, id := range h.aws.Script.Omitted(a) {
			inScope[id] = true
		}
	}
	for _, s := range faulted {
		inScope[s] = true
	}
	// A dropped or faulted repository's own rows (its packages' edges) are
	// in its scope too.
	results := map[string]collect.Result{accounts[estate.AccountA]: h.aws.Script.Last(estate.AccountA),
		accounts[estate.AccountB]: h.aws.Script.Last(estate.AccountB), h.ghRealID: h.ghRouter.Last()}
	var outside, unproven, lostGuardDuty []string
	for id, row := range r.assets {
		if inScope[id] {
			outside = append(outside, "asset "+id)
			continue
		}
		res, known := results[row.connector]
		if !known || !provenGone(res, row) {
			unproven = append(unproven, fmt.Sprintf("%s %s (connector %s)", row.typ, id, row.connector))
		}
	}
	for id, f := range r.findings {
		switch {
		case sweep == "sweep8" && f.resource == estate.DecisionsHost && strings.HasPrefix(id, "acme-decision-") && f.reason == "provider_closed":
			lostGuardDuty = append(lostGuardDuty, fmt.Sprintf("finding %s on %s resolved %s", id, f.resource, f.reason))
		case inScope[f.resource]:
			outside = append(outside, fmt.Sprintf("finding %s on %s resolved %s", id, f.resource, f.reason))
		case f.reason == "resource_gone" && r.assets[f.resource].asset == "":
			unproven = append(unproven, fmt.Sprintf("finding %s resolved resource_gone on %s, which this sweep did not retire", id, f.resource))
		}
	}
	for src, lost := range r.edges {
		if inScope[src] {
			outside = append(outside, fmt.Sprintf("%d edges out of %s", lost, src))
		}
	}
	slices.Sort(outside)
	slices.Sort(unproven)
	slices.Sort(lostGuardDuty)
	if sweep == "sweep8" {
		h.report.Check("D1:sweep8 undelivered GuardDuty findings", firstOf(lostGuardDuty))
	}
	h.report.Check("D1:"+sweep+" retires nothing in the faulted scope", strings.Join(outside[:min(len(outside), 10)], "; "))
	h.report.Check("D1:"+sweep+" retires only what a complete listing left out", strings.Join(unproven[:min(len(unproven), 10)], "; "))
}

func TestD1ExpectedFailureDoesNotHideOtherRetirement(t *testing.T) {
	cat, err := invariants.Load()
	require.NoError(t, err)
	h := &harness{aws: &estate.AWS{Script: &estate.Script{}}, ghRouter: &estate.GitHubRouter{}, report: invariants.NewReport(cat)}
	id := estate.DecisionFindingID(0)
	before := snapshot{findings: map[string]findingState{id: {resource: estate.DecisionsHost}},
		hashes: map[string]storedHash{"c asset": {connector: "c", asset: "asset"}}}
	after := snapshot{findings: map[string]findingState{id: {resource: estate.DecisionsHost, resolved: true, reason: "provider_closed"}}}
	h.checkD1(t.Context(), "sweep8", before, after, nil, []string{"asset"})
	h.report.Finish()
	got := map[string]string{}
	for _, result := range h.report.Results {
		got[result.ID] = result.Status
	}
	require.Equal(t, invariants.StatusExpectedFail, got["D1:sweep8 undelivered GuardDuty findings"])
	require.Equal(t, invariants.StatusFail, got["D1:sweep8 retires nothing in the faulted scope"])
}

// provenGone reports whether a sweep's Result accounts for retiring a
// stored row: a listing it claimed complete for the row's account, region
// and type that left the row out, or a proof (Superseded, OCI terminal).
func provenGone(res collect.Result, row storedHash) bool {
	for _, a := range res.Assets {
		if a.ID == row.asset {
			return false
		}
	}
	for _, p := range append(slices.Clone(res.Superseded), res.OCITerminal...) {
		if p.ID == row.asset {
			return true
		}
	}
	for _, se := range res.CompletedEnumerations {
		sc, ok := forget.ParseScope(se.Scope)
		if !ok || !slices.Contains(se.Types, row.typ) || !slices.Contains(sc.Family.Types, row.typ) {
			continue
		}
		if sc.Family.RegionScoped && sc.Region != row.region {
			continue
		}
		delivered := 0
		for _, a := range res.Assets {
			if a.Type == row.typ && (se.Account == "" || a.AccountID == se.Account) && (!sc.Family.RegionScoped || a.Region == sc.Region) {
				delivered++
			}
		}
		if delivered >= se.Count {
			return true
		}
	}
	return false
}

func (h *harness) checkRetired(id string, before, after snapshot, asset string) {
	r := retiredBetween(before, after)
	if _, ok := r.assets[asset]; ok {
		h.report.Pass(id)
		return
	}
	if _, ok := after.deletions[asset]; ok {
		h.report.Pass(id)
		return
	}
	h.report.Fail(id, asset+" is really gone and a complete listing left it out, but it was not retired")
}

// findingsGone: every finding on a retired resource is resolved.
func (h *harness) findingsGone(s snapshot, resource string) string {
	var open []string
	for id, f := range s.findings {
		if f.resource == resource && !f.resolved {
			open = append(open, id)
		}
	}
	if len(open) > 0 {
		return fmt.Sprintf("%s is retired and %d of its findings are still open", resource, len(open))
	}
	return ""
}

// connector3 is what D3 expects a connector to read after a faulted sweep.
type connector3 struct {
	health, cause, names, unread string
}

// checkD3 reads the connector on REST and on MCP: each must read as the
// fault class says, and the two must agree.
func (h *harness) checkD3(ctx context.Context, class, id string, want connector3) {
	s := h.callers[invariants.CallerSession]
	rest, err := h.read(ctx, s, invariants.Call{Call: "GET /api/connectors"})
	if err != nil {
		h.report.Fail("D3:"+class, err.Error())
		return
	}
	viaMCP, err := h.mcp(ctx, s, "list_connectors", nil)
	if err != nil {
		h.report.Fail("D3:"+class, "list_connectors: "+err.Error())
		return
	}
	a, b := connectorIn(rest, id), connectorIn(viaMCP, id)
	if a == nil {
		h.report.Fail("D3:"+class, "GET /api/connectors does not list "+id)
		return
	}
	var details []string
	health, _ := a["health"].(string)
	if health != want.health {
		details = append(details, fmt.Sprintf("health %q, want %q (sync_error %q)", health, want.health, a["sync_error"]))
	}
	if want.cause != "" && a["partial_cause"] != want.cause {
		details = append(details, fmt.Sprintf("partial_cause %v, want %s", a["partial_cause"], want.cause))
	}
	note, _ := a["sync_error"].(string)
	if want.names != "" && !strings.Contains(note, want.names) {
		details = append(details, fmt.Sprintf("the note %q does not name %s", note, want.names))
	}
	if want.unread != "" {
		missing := ""
		if !strings.Contains(note, want.unread) {
			missing = fmt.Sprintf("the note %q does not name the unread %s", note, want.unread)
		}
		h.report.Check("D3:"+class+" "+connectorKind(id, h)+" unread note", missing)
	}
	h.report.Check("D3:"+class+" "+connectorKind(id, h), strings.Join(details, "; "))
	var parity []string
	if b == nil {
		parity = append(parity, "list_connectors does not list "+id)
	} else {
		for _, k := range []string{"health", "partial_cause", "sync_error", "sync_status"} {
			if fmt.Sprint(a[k]) != fmt.Sprint(b[k]) {
				parity = append(parity, fmt.Sprintf("%s: REST %v, MCP %v", k, a[k], b[k]))
			}
		}
	}
	h.report.Check("D3:parity "+class+" "+connectorKind(id, h), strings.Join(parity, "; "))
}

func connectorKind(id string, h *harness) string {
	if id == h.ghRealID {
		return "github"
	}
	return "aws"
}

// connectorIn finds the connector with id in a list or an envelope.
func connectorIn(doc any, id string) map[string]any {
	switch x := doc.(type) {
	case map[string]any:
		if x["id"] == id {
			return x
		}
		for _, v := range x {
			if m := connectorIn(v, id); m != nil {
				return m
			}
		}
	case []any:
		for _, v := range x {
			if m := connectorIn(v, id); m != nil {
				return m
			}
		}
	}
	return nil
}

// checkD5 compares two identical full sweeps.
func (h *harness) checkD5(a, b snapshot) {
	var changed []string
	for id, f := range b.findings {
		if prev, ok := a.findings[id]; !ok {
			changed = append(changed, "new finding "+id+" on "+f.resource)
		} else if prev != f {
			changed = append(changed, fmt.Sprintf("finding %s on %s: %+v then %+v", id, f.resource, prev, f))
		}
	}
	h.report.Check("D5:finding_state", firstOf(changed))

	var churn []string
	for key, row := range b.hashes {
		prev, ok := a.hashes[key]
		switch {
		case !ok:
			churn = append(churn, "new row "+key)
		case prev.hash != row.hash || prev.changes != row.changes:
			churn = append(churn, fmt.Sprintf("%s %s changed (%d to %d changes)", row.typ, row.asset, prev.changes, row.changes))
		}
	}
	for key := range a.hashes {
		if _, ok := b.hashes[key]; !ok {
			churn = append(churn, "row dropped "+key)
		}
	}
	for id := range b.deletions {
		if _, ok := a.deletions[id]; !ok {
			churn = append(churn, "deleted "+id)
		}
	}
	h.report.Check("D5:asset_churn", firstOf(churn))

	var fps []string
	for id, fp := range b.fingerprints {
		if a.fingerprints[id] != fp {
			fps = append(fps, "connector "+id+" sync fingerprint changed")
		}
	}
	for id, fp := range b.reasoning {
		if prev, ok := a.reasoning[id]; !ok {
			fps = append(fps, "new decision record for "+id)
		} else if prev != fp {
			fps = append(fps, fmt.Sprintf("decision %s: %s then %s", id, prev, fp))
		}
	}
	if b.verdicts != a.verdicts {
		fps = append(fps, fmt.Sprintf("%d decision verdicts then %d", a.verdicts, b.verdicts))
	}
	h.report.Check("D5:fingerprints_and_decisions", firstOf(fps))
	h.report.Check("D5:delivery_mismatch", func() string {
		if b.mismatches != a.mismatches {
			return fmt.Sprintf("an identical sweep dropped %v claims whose payload did not arrive", b.mismatches-a.mismatches)
		}
		return ""
	}())
	h.report.Check("D5:drift", h.driftSince(a.at))
}

func firstOf(list []string) string {
	slices.Sort(list)
	if len(list) > 10 {
		return strings.Join(list[:10], "; ") + fmt.Sprintf("; and %d more", len(list)-10)
	}
	return strings.Join(list, "; ")
}

// driftSince lists the drift events detected after t.
func (h *harness) driftSince(t time.Time) string {
	ctx, cancel := context.WithTimeout(context.Background(), callTimeout)
	defer cancel()
	doc, err := h.read(ctx, h.callers[invariants.CallerSession], invariants.Call{Call: "GET /api/drift/events?since=2h&limit=500"})
	if err != nil {
		return err.Error()
	}
	var after []string
	for _, m := range invariants.Resolve(doc, "events[*]") {
		ev, _ := m.Value.(map[string]any)
		raw, _ := ev["detected_at"].(string)
		if when, err := time.Parse(time.RFC3339, raw); err == nil && when.After(t) {
			after = append(after, fmt.Sprintf("%v %v", ev["kind"], ev["asset_id"]))
		}
	}
	return firstOf(after)
}
