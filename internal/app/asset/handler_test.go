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

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// TestListRejectsFiltersWithSortRisk pins the fix for a silently-dropped filter.
//
// sort=risk short-circuits into listByRisk, which ranks the whole estate from the
// finding store — it never builds a Filter, so every inventory parameter sent
// with it was ignored. min_score was the dangerous one: `?sort=risk&min_score=90`
// answered 200 with the unfiltered top-100, which reads as "these are the assets
// scoring 90+". On a security tool a filter that silently does nothing is worse
// than an error, because the caller trusts the narrower claim.
func TestListRejectsFiltersWithSortRisk(t *testing.T) {
	// svc/risk are nil: the rejection must happen before either is touched.
	h := NewHandler(nil, nil)

	for _, q := range []string{
		"sort=risk&min_score=90",
		"sort=risk&provider=aws",
		"sort=risk&type=k8s_pod",
		"sort=risk&q=prod",
		"sort=risk&exposed=true",
		"sort=risk&cursor=abc",
	} {
		w := httptest.NewRecorder()
		h.List(w, httptest.NewRequest(http.MethodGet, "/api/assets?"+q, nil))
		require.Equal(t, http.StatusBadRequest, w.Code, "?%s must be rejected, not silently unfiltered", q)

		var body map[string]any
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &body))
		require.Contains(t, w.Body.String(), "sort=risk",
			"?%s: the error must say which combination is unsupported", q)
	}
}

// A bare sort=risk, and the falsey forms of the boolean/numeric filters, are not
// filters at all — they must still reach the risk view. This is what the UI
// sends (frontend/src/routes/Assets.tsx builds either the risk filter or the
// inventory filters, never both), so the rejection above must not break it.
func TestListAcceptsBareSortRisk(t *testing.T) {
	h := NewHandler(nil, nil) // risk == nil: listByRisk answers an empty page
	for _, q := range []string{"sort=risk", "sort=risk&exposed=false", "sort=risk&min_score=0"} {
		w := httptest.NewRecorder()
		h.List(w, httptest.NewRequest(http.MethodGet, "/api/assets?"+q, nil))
		require.Equal(t, http.StatusOK, w.Code, "?%s is the risk view with no filters and must be served", q)
	}
}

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
	} {
		w := httptest.NewRecorder()
		h.List(w, httptest.NewRequest(http.MethodGet, "/api/assets?"+q, nil))
		require.Equal(t, http.StatusBadRequest, w.Code, "?%s must be rejected", q)
		require.Contains(t, w.Header().Get("Content-Type"), "application/problem+json", "?%s", q)
	}
}

func TestListAcceptsValidParams(t *testing.T) {
	h := NewHandler(nil, nil)
	for _, q := range []string{"sort=risk&exposed=false&limit=5", "sort=risk&min_score=0"} {
		w := httptest.NewRecorder()
		h.List(w, httptest.NewRequest(http.MethodGet, "/api/assets?"+q, nil))
		require.Equal(t, http.StatusOK, w.Code, "?%s", q)
	}
}

func TestParseListFilter(t *testing.T) {
	for q, want := range map[string]Filter{
		"":                          {},
		"limit=0":                   {Limit: 0},
		"limit=25":                  {Limit: 25},
		"min_score=0":               {MinScore: 0},
		"min_score=70":              {MinScore: 70},
		"exposed=false":             {Exposed: false},
		"exposed=true":              {Exposed: true},
		"type=iam_role&q=x&limit=5": {Type: "iam_role", Search: "x", Limit: 5},
	} {
		v, err := url.ParseQuery(q)
		require.NoError(t, err)
		got, err := ParseListFilter(v)
		require.NoError(t, err, "?%s must be accepted", q)
		require.Equal(t, want, got, "?%s", q)
	}
}

func TestUnsupportedRiskParams(t *testing.T) {
	// Stable order, so the error message is deterministic.
	got := unsupportedRiskParams(url.Values{
		"sort":      []string{"risk"},
		"min_score": []string{"90"},
		"provider":  []string{"aws"},
	})
	require.Equal(t, []string{"provider", "min_score"}, got)

	require.Empty(t, unsupportedRiskParams(url.Values{"sort": []string{"risk"}}))
	require.Empty(t, unsupportedRiskParams(url.Values{
		"sort": []string{"risk"}, "exposed": []string{"false"}, "min_score": []string{"0"}, "q": []string{""},
	}))

	// Every filter the inventory path reads must be listed, or the next one added
	// there will be silently dropped here again.
	for _, p := range []string{"provider", "type", "region", "account_id", "q", "exposed", "min_score", "cursor"} {
		require.Contains(t, riskIgnoredParams, p)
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
}

func (f *fakeWorkloadReach) WorkloadReach(_ context.Context, _ Asset, depth int) (BlastRadius, int, bool, error) {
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
	repo.addAsset("deploy")
	pods := &fakeWorkloadReach{ok: true, pods: 2, br: BlastRadius{
		SeedID: "deploy", MaxDepth: 4, Truncated: true,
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

	t.Run("the default direction and depth are the page's", func(t *testing.T) {
		rec := blastRequest(h, "deploy", "")
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		require.Equal(t, graphschema.BlastDepthK8sWorkload, pods.gotDepth)
	})

	t.Run("a workload with no pods says it walked none", func(t *testing.T) {
		none := &fakeWorkloadReach{ok: true, br: BlastRadius{SeedID: "deploy", Assets: []Asset{{ID: "deploy"}}}}
		rec := blastRequest(NewHandler(NewService(repo), nil).WithWorkloadReach(none), "deploy", "")
		require.Equal(t, http.StatusOK, rec.Code)
		require.Contains(t, rec.Body.String(), `"via_pods":0`)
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

	w := httptest.NewRecorder()
	NewHandler(NewService(repo), nil).List(w, httptest.NewRequest(http.MethodGet, "/api/assets", nil))
	require.Equal(t, http.StatusOK, w.Code, w.Body.String())
	var page assetPage
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &page))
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
