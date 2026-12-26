package asset

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// A malformed query parameter is a 400, never an unfiltered page: the caller
// trusts that the page it got is the page it asked for. Matches GET /api/findings.
func TestListRejectsInvalidParams(t *testing.T) {
	h := NewHandler(nil, nil) // svc is nil: validation must reject before it is touched.
	for _, q := range []string{
		"exposed=maybe",
		"sort=bogus",
		"limit=abc",
		"limit=-1",
		"min_score=abc",
		"min_score=-5",
		"sort=risk&limit=abc",
		"sort=risk&limit=-1",
		"kind=database",
		"running=maybe",
		"tag==prod",
		"seen_within=forever",
		"seen_within=400d",
		"environment=qa",
		"exposure=public",
		"risk_band=severe",
		"risk_band=critical",
		"kev=perhaps",
		// A false selects nothing, so it would return every asset as if
		// "only those without" had been applied.
		"kev=false",
		"must_fix=false",
		"exposed=false",
		"exposed=",
		"min_risk=101",
		"q=10.0.0.0/4",
	} {
		w := httptest.NewRecorder()
		h.List(w, httptest.NewRequest(http.MethodGet, "/api/assets?"+q, nil))
		require.Equal(t, http.StatusBadRequest, w.Code, "?%s must be rejected", q)
		require.Contains(t, w.Header().Get("Content-Type"), "application/problem+json", "?%s", q)
	}
}

func TestParseListFilter(t *testing.T) {
	for q, want := range map[string]Filter{
		"":                          {},
		"limit=0":                   {Limit: 0},
		"limit=25":                  {Limit: 25},
		"min_score=0":               {MinScore: 0},
		"min_score=70":              {MinScore: 70},
		"exposed=true":              {Exposed: true},
		"exposure=any":              {Exposed: true},
		"exposure=confirmed":        {Exposure: PublicAccessConfirmed},
		"type=iam_role&q=x&limit=5": {Type: "iam_role", Term: SearchTerm{Raw: "x", Kind: SearchText, Value: "x"}, Limit: 5},
		"kind=software&sort=name":   {Kind: KindSoftware, Sort: SortName},
		"account_id=1&account_id=2&region=eu-west-1": {Accounts: []string{"1", "2"}, Regions: []string{"eu-west-1"}},
		"tag=team=payments&tag=env":                  {Tags: []TagFilter{{Key: "team", Value: "payments", HasValue: true}, {Key: "env"}}},
		"tag=k=":                                     {Tags: []TagFilter{{Key: "k", Value: "", HasValue: true}}},
		"seen_within=7d":                             {SeenWithin: 7 * 24 * time.Hour},
		"seen_within=36h":                            {SeenWithin: 36 * time.Hour},
		"running=yes":                                {Running: RunningFilter{State: RunningYes}},
		"owner=%20payments%20":                       {Owner: OwnerFilter{Team: "payments"}},
	} {
		v, err := url.ParseQuery(q)
		require.NoError(t, err)
		got, err := ParseListFilter(v)
		require.NoError(t, err, "?%s must be accepted", q)
		require.Equal(t, want, got, "?%s", q)
	}
}

// An asset that reaches nothing has no edges. The contract requires `edges` to
// be a list, so it is `[]`, never `null`.
func TestBlastRadius_NoEdgesIsEmptyListNotNull(t *testing.T) {
	repo := newFakeRepo()
	repo.addAsset("alone")
	req := httptest.NewRequest(http.MethodGet, "/api/assets/alone/blast-radius", nil)
	req.SetPathValue("id", "alone")
	rec := httptest.NewRecorder()
	NewHandler(NewService(repo), nil).BlastRadius(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var body map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.JSONEq(t, `[]`, string(body["edges"]))
	require.NotEqual(t, "null", string(body["assets"]))
}

type fakeWorkloadReach struct {
	ok   bool
	pods int
	err  error
	br   BlastRadius

	gotDepth int
	gotDir   Direction
}

func (f *fakeWorkloadReach) WorkloadReach(_ context.Context, _ Asset, depth int, dir Direction) (BlastRadius, int, bool, error) {
	f.gotDir = dir
	f.gotDepth = depth
	return f.br, f.pods, f.ok, f.err
}

func blastRequest(h *Handler, id, query string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "/api/assets/"+id+"/blast-radius"+query, nil)
	req.SetPathValue("id", id)
	rec := httptest.NewRecorder()
	h.BlastRadius(rec, req)
	return rec
}

func TestBlastRadius_WorkloadReachThroughPods(t *testing.T) {
	repo := newFakeRepo()
	// A real workload type: the attack walk refuses a controller row as a sink,
	// so a type-less fixture would never meet that gate.
	repo.assets["deploy"] = Asset{ID: "deploy", Name: "deploy", Type: "k8s_deployment"}
	pods := &fakeWorkloadReach{ok: true, pods: 2, br: BlastRadius{
		SeedID: "deploy", MaxDepth: 4, Truncated: true, Via: []string{"pod-1"},
		Assets: []Asset{{ID: "deploy"}, {ID: "pod-1"}, {ID: "role-1"}},
		Edges:  []Edge{{SrcID: "deploy", DstID: "pod-1", EdgeType: "has_pod"}, {SrcID: "pod-1", DstID: "role-1", EdgeType: "can_access"}},
	}}
	h := NewHandler(NewService(repo), nil).WithWorkloadReach(pods)

	t.Run("a workload's can-reach is the pods' reach", func(t *testing.T) {
		rec := blastRequest(h, "deploy", "?direction=out&depth=2")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		var body struct {
			SeedID    string `json:"seed_id"`
			MaxDepth  int    `json:"max_depth"`
			Truncated bool   `json:"truncated"`
			ViaPods   *int   `json:"via_pods"`
			Assets    []struct {
				ID string `json:"id"`
			} `json:"assets"`
			Edges []edgeResponse `json:"edges"`
		}
		require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
		require.Equal(t, "deploy", body.SeedID)
		require.Equal(t, 4, body.MaxDepth)
		require.True(t, body.Truncated)
		require.NotNil(t, body.ViaPods)
		require.Equal(t, 2, *body.ViaPods)
		require.Len(t, body.Assets, 3)
		require.Len(t, body.Edges, 2)
		require.Equal(t, 2, pods.gotDepth)
	})

	t.Run("the blast radius walk of a workload is its pods' attack walk", func(t *testing.T) {
		rec := blastRequest(h, "deploy", "?direction=attack")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.Equal(t, DirAttack, pods.gotDir)
		require.Contains(t, rec.Body.String(), `"via_pods":2`)
		require.Contains(t, rec.Body.String(), `"reachable":1`, "what the pods reach: never the seed, nor the pods walked through")
	})

	t.Run("a workload controller's attack walk never stops at the sink gate", func(t *testing.T) {
		plain := blastRequest(NewHandler(NewService(repo), nil), "deploy", "?direction=attack")
		require.Equal(t, http.StatusUnprocessableEntity, plain.Code, "unwired, the controller row is a sink")
		rec := blastRequest(h, "deploy", "?direction=attack")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	})

	t.Run("an image's attack walk says why it is unmeasured", func(t *testing.T) {
		repo.assets["img"] = Asset{ID: "img", Name: "img", Type: "container_image"}
		rec := blastRequest(NewHandler(NewService(repo), nil).WithWorkloadReach(&fakeWorkloadReach{}), "img", "?direction=attack")
		require.Equal(t, http.StatusUnprocessableEntity, rec.Code)
		require.Contains(t, rec.Body.String(), "its reach is that of the workloads running it")
	})

	t.Run("the default direction and depth are the page's", func(t *testing.T) {
		rec := blastRequest(h, "deploy", "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.Equal(t, graphschema.BlastDepthK8sWorkload, pods.gotDepth)
	})

	t.Run("a workload with no pods is unmeasured with the reason", func(t *testing.T) {
		none := &fakeWorkloadReach{ok: true, err: &BlastUnwalkableError{Type: "k8s_deployment", Why: "none of its pods is in the inventory"}}
		rec := blastRequest(NewHandler(NewService(repo), nil).WithWorkloadReach(none), "deploy", "?direction=attack")
		require.Equal(t, http.StatusUnprocessableEntity, rec.Code, rec.Body.String())
		require.Contains(t, rec.Body.String(), "none of its pods is in the inventory")
	})

	t.Run("a failure is unmeasured, not an empty success, and says which part failed", func(t *testing.T) {
		for _, tc := range []struct {
			err  error
			want string
		}{
			{fmt.Errorf("x: %w: %w", ErrWorkloadPods, errors.New("db down")), "its pods could not be read"},
			{fmt.Errorf("x: %w: %w", ErrWorkloadWalk, errors.New("db down")), "walking its pods failed"},
		} {
			bad := &fakeWorkloadReach{ok: true, err: tc.err}
			rec := blastRequest(NewHandler(NewService(repo), nil).WithWorkloadReach(bad), "deploy", "?direction=out")
			require.Equal(t, http.StatusServiceUnavailable, rec.Code, rec.Body.String())
			require.Contains(t, rec.Body.String(), tc.want)
			require.NotContains(t, rec.Body.String(), `"assets"`)
		}
	})

	t.Run("what can reach a workload stays the plain inbound walk", func(t *testing.T) {
		for _, dir := range []string{"in", "both"} {
			rec := blastRequest(h, "deploy", "?direction="+dir)
			require.Equal(t, http.StatusOK, rec.Code)
			require.NotContains(t, rec.Body.String(), "via_pods", dir)
			require.NotContains(t, rec.Body.String(), "pod-1", dir)
		}
	})

	t.Run("an asset that is not a workload is unchanged", func(t *testing.T) {
		other := &fakeWorkloadReach{ok: false}
		plain := blastRequest(NewHandler(NewService(repo), nil), "deploy", "")
		wired := blastRequest(NewHandler(NewService(repo), nil).WithWorkloadReach(other), "deploy", "")
		require.Equal(t, plain.Code, wired.Code)
		require.Equal(t, plain.Body.String(), wired.Body.String())
		require.NotContains(t, wired.Body.String(), "via_pods")
	})

	t.Run("an unknown asset is 404 before any pod is read", func(t *testing.T) {
		rec := blastRequest(h, "missing", "")
		require.Equal(t, http.StatusNotFound, rec.Code)
	})
}

func exposureTierOf(t *testing.T, repo Repo, id string) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/api/assets/"+id, nil)
	req.SetPathValue("id", id)
	rec := httptest.NewRecorder()
	NewHandler(NewService(repo), nil).Get(rec, req)
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	var body struct {
		ExposureTier string `json:"exposure_tier"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	return body.ExposureTier
}

// The single-asset read serves the service's verdict; the branches are pinned
// in TestExposureTier.
func TestGet_ExposureTier(t *testing.T) {
	repo := newFakeRepo()
	repo.assets["a"] = Asset{ID: "a", Name: "a", Type: "load_balancer"}
	repo.edges["a"] = []Edge{{SrcID: "a", EdgeType: "exposed_to_internet", DstID: "internet",
		Properties: map[string]string{EdgePropPublicAccess: PublicAccessPossible}}}
	require.Equal(t, PublicAccessPossible, exposureTierOf(t, repo, "a"))
}

// A list row's exposure claim comes from the same edges the asset read grades,
// never from an address: an S3 bucket's domain showed an INTERNET badge on the
// list while its detail panel said not internet-exposed.
func TestList_ExposureClaimFollowsTheAssetReadRule(t *testing.T) {
	repo := newFakeRepo()
	repo.assets["bucket"] = Asset{ID: "bucket", Name: "bucket", Type: "s3_bucket", Domain: "bucket.s3.amazonaws.com"}
	repo.assets["lb"] = Asset{ID: "lb", Name: "lb", Type: "load_balancer"}
	repo.assets["graded-none"] = Asset{ID: "graded-none", Name: "graded-none", Type: "s3_bucket"}
	repo.edges["lb"] = []Edge{{SrcID: "lb", EdgeType: "exposed_to_internet", DstID: "internet",
		Properties: map[string]string{EdgePropPublicAccess: PublicAccessConfirmed}}}
	repo.edges["graded-none"] = []Edge{{SrcID: "graded-none", EdgeType: "exposed_to_internet", DstID: "internet",
		Properties: map[string]string{EdgePropPublicAccess: PublicAccessNone}}}

	lf := &listFake{fakeRepo: repo}
	code, page, body := getList(t, listHandler(lf, nil, nil), "")
	require.Equal(t, http.StatusOK, code, body)
	got := map[string]string{}
	for _, it := range page.Items {
		got[it.ID] = it.ExposureTier
	}
	require.Equal(t, map[string]string{"bucket": "", "lb": PublicAccessConfirmed, "graded-none": ""}, got)
}

// The internet-facing filter reads an edge as none only where the Go read
// does: decodeMap decodes a flat object of string values, or nothing, and an
// edge it cannot decode is possible. Without the all-strings clause an edge
// graded none beside a non-string property is dropped from the filter while
// the list row and the asset read call it possibly exposed.
func TestExposureClaimingIDs_NoneOnlyWhereTheGoReadDecodes(t *testing.T) {
	require.Contains(t, exposureClaimingIDs, "arrayAll(kv -> JSONType(kv.2) = 'String', JSONExtractKeysAndValuesRaw(props))")
	require.Nil(t, decodeMap(`{"public_access":"none","ports":[22]}`), "a non-string property fails the whole decode")
	require.Equal(t, PublicAccessPossible, ExposureEdgeTier(decodeMap(`{"public_access":"none","ports":[22]}`)))
}

// A failed edge read is unknown, never none.
func TestGet_ExposureTierUnreadableIsUnknown(t *testing.T) {
	repo := newFakeRepo()
	repo.addAsset("a")
	require.Equal(t, ExposureTierUnknown, exposureTierOf(t, edgeErrRepo{fakeRepo: repo, edgesErr: errors.New("clickhouse down")}, "a"))
}
