//go:build integration

package httpsrv

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/gorillamux"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/apikey"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/runtimeevent"
	"github.com/vulngraph/vulngraph/internal/app/skill"
	"github.com/vulngraph/vulngraph/internal/db"
)

// TestOpenAPIContract is the mechanism that keeps the hand-maintained spec honest:
// it drives the real wired server and asserts every response conforms
// to api/openapi.yaml. A handler whose status code or body shape diverges from the
// spec fails here. It catches missing/required fields, wrong types, and bad enum
// values; extra undocumented fields are tolerated (JSON is forward-compatible),
// so adding a field to a *Response still needs the matching openapi/domains/*.yaml edit.
func TestOpenAPIContract(t *testing.T) {
	srv, login := buildServer(t)
	admin := login("admin")
	viewer := login("viewer")

	loader := openapi3.NewLoader()
	loader.IsExternalRefsAllowed = true
	doc, err := loader.LoadFromFile(specPath)
	require.NoError(t, err)
	require.NoError(t, doc.Validate(loader.Context))
	doc.Servers = nil // route on the path alone; the "/" server adds no base path
	router, err := gorillamux.NewRouter(doc)
	require.NoError(t, err)

	// A real asset, so the alert-context cases validate a populated response
	// (asset, sections, matches), not only the empty shape.
	alertIP := seedAlertContextAsset(t)
	// A finding carrying routing context, and a channel scoped by it, so the
	// owner/environment/suppression fields validate populated, not only empty.
	routedFinding, routedAsset := seedRoutedFinding(t)
	locationsPkg, locationsImage := seedLocationsPackage(t)
	// A live internet-facing load balancer, so CIS-AWS-5.3 fails on it and the
	// drill-down and an intended exception validate populated.
	lb := seedFailingLoadBalancer(t)
	excQuery := "control_id=CIS-AWS-5.3&check_id=aws-alb-internet-facing&resource_id=" + lb
	excBody := `{"control_id":"CIS-AWS-5.3","check_id":"aws-alb-internet-facing","resource_id":"` + lb + `","reason":"ingress by design","expires_at":"` +
		time.Now().Add(30*24*time.Hour).UTC().Format(time.RFC3339) + `"}`
	channelName := "contract-routing-" + time.Now().Format("150405.000000")
	channelBody := `{"type":"webhook","name":"` + channelName + `","webhook_url":"https://example.com/h","enabled":true,` +
		`"event_types":["finding"],"severities":[],"owner_teams":["@acme/Payments"],"environments":["prod"],"route_unowned":true}`

	createBody := `{"type":"aws","name":"contract-aws","config":{"role_arn":"arn:x","region":"eu-west-1"}}`
	t.Cleanup(func() {
		pool, _ := db.NewPool(context.Background(), pgDSN, db.MaxConnsWorker)
		defer pool.Close()
		_, _ = pool.Exec(context.Background(), "DELETE FROM connectors WHERE name = 'contract-aws'")
		_, _ = pool.Exec(context.Background(), "DELETE FROM finding_suppressions WHERE finding_id = 'contract-suppressed'")
		_, _ = pool.Exec(context.Background(), "DELETE FROM finding_suppressions WHERE finding_id = $1", routedFinding)
		_, _ = pool.Exec(context.Background(), "DELETE FROM alert_channels WHERE name = $1", channelName)
		_, _ = pool.Exec(context.Background(), "DELETE FROM runtime_event_expectations WHERE asset_id = $1", routedAsset)
		_, _ = pool.Exec(context.Background(), "DELETE FROM notes WHERE subject_id IN ('contract-note-subject', $1)", routedFinding)
		_, _ = pool.Exec(context.Background(), "DELETE FROM skills WHERE name = 'contract-skill'")
		_, _ = pool.Exec(context.Background(), "DELETE FROM compliance_exceptions WHERE resource_id = $1", lb)
	})
	suppressBody := `{"reason":"contract","expires_at":"` + time.Now().Add(30*24*time.Hour).UTC().Format(time.RFC3339) + `"}`
	noteBody := `{"subject_kind":"asset","subject_id":"contract-note-subject","body":"public on purpose","expires_at":"` + time.Now().Add(30*24*time.Hour).UTC().Format(time.RFC3339) + `"}`
	expectedPath := "/api/assets/" + routedAsset + "/runtime-events/expected"
	expectedBody := `{"source":"falco","rule":"Contract rule","reason":"release job","expires_at":"` + time.Now().Add(30*24*time.Hour).UTC().Format(time.RFC3339) + `"}`
	reviewBody := `{"expires_at":"` + time.Now().Add(60*24*time.Hour).UTC().Format(time.RFC3339) + `"}`

	cases := []struct {
		name   string
		method string
		path   string
		cookie *http.Cookie
		body   string
		status int // asserted when non-zero; 0 means "any documented status is fine"
	}{
		{"current user", http.MethodGet, "/api/auth/me", admin, "", http.StatusOK},
		{"list assets", http.MethodGet, "/api/assets", admin, "", http.StatusOK},
		{"list findings", http.MethodGet, "/api/findings", admin, "", http.StatusOK},
		{"findings summary", http.MethodGet, "/api/findings/summary", admin, "", http.StatusOK},
		{"list findings by owner and environment", http.MethodGet, "/api/findings?owner=payments&environment=prod", admin, "", http.StatusOK},
		{"list unowned findings", http.MethodGet, "/api/findings?owner=unowned", admin, "", http.StatusOK},
		{"list findings bad environment", http.MethodGet, "/api/findings?environment=production", admin, "", http.StatusBadRequest},
		{"finding detail unsuppressed", http.MethodGet, "/api/findings/" + routedFinding, admin, "", http.StatusOK},
		{"suppress routed finding", http.MethodPost, "/api/findings/" + routedFinding + "/suppress", admin, suppressBody, http.StatusCreated},
		{"note on routed finding", http.MethodPost, "/api/notes", admin,
			`{"subject_kind":"finding","subject_id":"` + routedFinding + `","body":"accepted by the owning team","expires_at":"` + time.Now().Add(30*24*time.Hour).UTC().Format(time.RFC3339) + `"}`, http.StatusCreated},
		{"finding detail suppressed", http.MethodGet, "/api/findings/" + routedFinding, admin, "", http.StatusOK},
		{"asset locations of a package", http.MethodGet, "/api/assets/" + locationsPkg + "/locations", viewer, "", http.StatusOK},
		{"asset locations unknown asset", http.MethodGet, "/api/assets/nope/locations", viewer, "", http.StatusNotFound},
		{"asset locations of a non-package", http.MethodGet, "/api/assets/" + routedAsset + "/locations", viewer, "", http.StatusBadRequest},
		{"asset locations bad limit", http.MethodGet, "/api/assets/" + locationsPkg + "/locations?limit=0", viewer, "", http.StatusBadRequest},
		{"asset locations unauthenticated", http.MethodGet, "/api/assets/" + locationsPkg + "/locations", nil, "", http.StatusUnauthorized},
		{"package findings of an image", http.MethodGet, "/api/assets/" + locationsImage + "/package-findings", viewer, "", http.StatusOK},
		{"package findings top", http.MethodGet, "/api/assets/" + locationsImage + "/package-findings?top=1", viewer, "", http.StatusOK},
		{"package findings unknown asset", http.MethodGet, "/api/assets/nope/package-findings", viewer, "", http.StatusNotFound},
		{"package findings of a package", http.MethodGet, "/api/assets/" + locationsPkg + "/package-findings", viewer, "", http.StatusBadRequest},
		{"package findings bad top", http.MethodGet, "/api/assets/" + locationsImage + "/package-findings?top=0", viewer, "", http.StatusBadRequest},
		{"package findings unauthenticated", http.MethodGet, "/api/assets/" + locationsImage + "/package-findings", nil, "", http.StatusUnauthorized},
		{"asset detail with owner", http.MethodGet, "/api/assets/" + routedAsset, admin, "", http.StatusOK},
		{"create scoped channel", http.MethodPost, "/api/alerts/channels", admin, channelBody, http.StatusCreated},
		{"create channel bad environment", http.MethodPost, "/api/alerts/channels", admin,
			`{"type":"webhook","name":"x","webhook_url":"https://example.com/h","environments":["production"]}`, http.StatusBadRequest},
		{"list channels", http.MethodGet, "/api/alerts/channels", admin, "", http.StatusOK},
		{"suppress finding", http.MethodPost, "/api/findings/contract-suppressed/suppress", admin, suppressBody, http.StatusCreated},
		{"suppress without expiry", http.MethodPost, "/api/findings/contract-suppressed/suppress", admin, `{"reason":"contract"}`, http.StatusBadRequest},
		{"review suppression", http.MethodPost, "/api/findings/contract-suppressed/suppress/review", admin, reviewBody, http.StatusOK},
		{"list suppressions", http.MethodGet, "/api/suppressions", admin, "", http.StatusOK},
		{"add note", http.MethodPost, "/api/notes", admin, noteBody, http.StatusCreated},
		{"add note viewer", http.MethodPost, "/api/notes", viewer, noteBody, http.StatusForbidden},
		{"add note without expiry", http.MethodPost, "/api/notes", admin, `{"subject_kind":"asset","subject_id":"contract-note-subject","body":"x"}`, http.StatusBadRequest},
		{"list notes", http.MethodGet, "/api/notes?subject_kind=asset&subject_id=contract-note-subject", viewer, "", http.StatusOK},
		{"list notes bad kind", http.MethodGet, "/api/notes?subject_kind=user&subject_id=x", viewer, "", http.StatusBadRequest},
		{"confirm unknown note", http.MethodPost, "/api/notes/00000000-0000-0000-0000-000000000000/confirm", admin, "", http.StatusNotFound},
		{"delete unknown note", http.MethodDelete, "/api/notes/00000000-0000-0000-0000-000000000000", admin, "", http.StatusNotFound},
		{"mark runtime rule expected", http.MethodPut, expectedPath, admin, expectedBody, http.StatusOK},
		{"mark runtime rule expected viewer", http.MethodPut, expectedPath, viewer, expectedBody, http.StatusForbidden},
		{"mark runtime rule expected without expiry", http.MethodPut, expectedPath, admin, `{"source":"falco","rule":"Contract rule","reason":"x"}`, http.StatusBadRequest},
		{"mark runtime rule expected bad source", http.MethodPut, expectedPath, admin, `{"source":"x","rule":"r","reason":"x","expires_at":"2099-01-01T00:00:00Z"}`, http.StatusBadRequest},
		{"mark runtime rule expected unknown asset", http.MethodPut, "/api/assets/nope/runtime-events/expected", admin, expectedBody, http.StatusNotFound},
		{"asset runtime events with a mark", http.MethodGet, "/api/assets/" + routedAsset + "/runtime-events", viewer, "", http.StatusOK},
		{"confirm runtime rule expected", http.MethodPost, expectedPath + "/confirm", admin, `{"source":"falco","rule":"Contract rule","revision":"REVIEWED"}`, http.StatusOK},
		{"confirm superseded runtime rule revision", http.MethodPost, expectedPath + "/confirm", admin, `{"source":"falco","rule":"Contract rule","revision":"00000000-0000-4000-8000-000000000001"}`, http.StatusConflict},
		{"confirm runtime rule with a malformed revision", http.MethodPost, expectedPath + "/confirm", admin, `{"source":"falco","rule":"Contract rule","revision":"nope"}`, http.StatusBadRequest},
		{"confirm without reviewed runtime rule revision", http.MethodPost, expectedPath + "/confirm", admin, `{"source":"falco","rule":"Contract rule"}`, http.StatusBadRequest},
		{"confirm unknown runtime rule expected", http.MethodPost, expectedPath + "/confirm", admin, `{"source":"falco","rule":"No such rule","revision":"00000000-0000-4000-8000-000000000001"}`, http.StatusNotFound},
		{"confirm runtime rule expected viewer", http.MethodPost, expectedPath + "/confirm", viewer, `{"source":"falco","rule":"Contract rule"}`, http.StatusForbidden},
		{"clear runtime rule expected viewer", http.MethodDelete, expectedPath + "?source=falco&rule=Contract+rule", viewer, "", http.StatusForbidden},
		{"clear runtime rule expected stale revision", http.MethodDelete, expectedPath + "?source=falco&rule=Contract+rule&revision=00000000-0000-4000-8000-000000000001", admin, "", http.StatusConflict},
		{"clear runtime rule expected without a revision", http.MethodDelete, expectedPath + "?source=falco&rule=Contract+rule", admin, "", http.StatusBadRequest},
		{"clear runtime rule expected", http.MethodDelete, expectedPath + "?source=falco&rule=Contract+rule&revision=REVIEWED", admin, "", http.StatusNoContent},
		{"clear runtime rule expected again", http.MethodDelete, expectedPath + "?source=falco&rule=Contract+rule&revision=REVIEWED", admin, "", http.StatusNotFound},
		{"list decisions", http.MethodGet, "/api/decisions", admin, "", http.StatusOK},
		{"compliance", http.MethodGet, "/api/compliance", admin, "", http.StatusOK},
		{"compliance frameworks", http.MethodGet, "/api/compliance/frameworks", viewer, "", http.StatusOK},
		{"compliance framework", http.MethodGet, "/api/compliance/frameworks/nist-800-53-r5", viewer, "", http.StatusOK},
		{"compliance framework unknown", http.MethodGet, "/api/compliance/frameworks/nope", viewer, "", http.StatusNotFound},
		{"compliance export", http.MethodGet, "/api/compliance/frameworks/nist-800-53-r5/export", admin, "", http.StatusOK},
		{"compliance control resources", http.MethodGet, "/api/compliance/controls/CIS-AWS-5.3/resources?check_id=aws-alb-internet-facing&limit=10", viewer, "", http.StatusOK},
		{"compliance control resources unknown control", http.MethodGet, "/api/compliance/controls/NOPE/resources?check_id=x", viewer, "", http.StatusNotFound},
		{"compliance control resources check of another control", http.MethodGet, "/api/compliance/controls/CIS-AWS-5.3/resources?check_id=aws-ec2-public-ip", viewer, "", http.StatusBadRequest},
		{"compliance control resources bad limit", http.MethodGet, "/api/compliance/controls/CIS-AWS-5.3/resources?check_id=aws-alb-internet-facing&limit=0", viewer, "", http.StatusBadRequest},
		{"mark intended viewer", http.MethodPost, "/api/compliance/exceptions", viewer, excBody, http.StatusForbidden},
		{"mark intended", http.MethodPost, "/api/compliance/exceptions", admin, excBody, http.StatusCreated},
		{"mark intended again keeps the creator", http.MethodPost, "/api/compliance/exceptions", admin, excBody, http.StatusCreated},
		{"mark intended a resource the check does not fail on", http.MethodPost, "/api/compliance/exceptions", admin,
			strings.Replace(excBody, lb, "contract-not-failing", 1), http.StatusConflict},
		{"mark intended without a check", http.MethodPost, "/api/compliance/exceptions", admin,
			strings.Replace(excBody, `"check_id":"aws-alb-internet-facing",`, "", 1), http.StatusBadRequest},
		{"compliance with an exception", http.MethodGet, "/api/compliance", admin, "", http.StatusOK},
		{"compliance control resources with an exception", http.MethodGet, "/api/compliance/controls/CIS-AWS-5.3/resources?check_id=aws-alb-internet-facing", admin, "", http.StatusOK},
		{"revoke intended viewer", http.MethodDelete, "/api/compliance/exceptions?" + excQuery, viewer, "", http.StatusForbidden},
		{"revoke intended without a check", http.MethodDelete, "/api/compliance/exceptions?control_id=CIS-AWS-5.3&resource_id=" + lb, admin, "", http.StatusBadRequest},
		{"revoke intended", http.MethodDelete, "/api/compliance/exceptions?" + excQuery, admin, "", http.StatusNoContent},
		{"revoke intended again", http.MethodDelete, "/api/compliance/exceptions?" + excQuery, admin, "", http.StatusNotFound},
		{"compliance export viewer", http.MethodGet, "/api/compliance/frameworks/nist-800-53-r5/export", viewer, "", http.StatusForbidden},
		{"list connectors", http.MethodGet, "/api/connectors", admin, "", http.StatusOK},
		{"llm usage", http.MethodGet, "/api/llm/usage", admin, "", http.StatusOK},
		{"llm usage bad month", http.MethodGet, "/api/llm/usage?month=13", admin, "", http.StatusBadRequest},
		{"kev additions", http.MethodGet, "/api/kev/additions?limit=5", viewer, "", http.StatusOK},
		{"kev additions bad limit", http.MethodGet, "/api/kev/additions?limit=0", viewer, "", http.StatusBadRequest},
		{"drift analyses", http.MethodGet, "/api/drift/analyses?limit=5", viewer, "", http.StatusOK},
		{"drift analyses bad since", http.MethodGet, "/api/drift/analyses?since=7d", viewer, "", http.StatusBadRequest},
		{"drift analysis unknown", http.MethodGet, "/api/drift/analyses/nope", viewer, "", http.StatusNotFound},
		{"drift analyses unauthenticated", http.MethodGet, "/api/drift/analyses", nil, "", http.StatusUnauthorized},
		{"drift events", http.MethodGet, "/api/drift/events?since=24h", viewer, "", http.StatusOK},
		{"drift events of a kind", http.MethodGet, "/api/drift/events?kind=new_exposure", viewer, "", http.StatusOK},
		{"drift events bad kind", http.MethodGet, "/api/drift/events?kind=exposed", viewer, "", http.StatusBadRequest},
		{"finding clusters filtered", http.MethodGet, "/api/findings/clusters?category=network&provider=aws&q=port", viewer, "", http.StatusOK},
		{"finding clusters bad category", http.MethodGet, "/api/findings/clusters?category=nope", viewer, "", http.StatusBadRequest},
		{"finding clusters top few", http.MethodGet, "/api/findings/clusters?limit=5", viewer, "", http.StatusOK},
		{"finding clusters bad limit", http.MethodGet, "/api/findings/clusters?limit=0", viewer, "", http.StatusBadRequest},
		{"queue summary", http.MethodGet, "/api/queue/summary", viewer, "", http.StatusOK},
		{"list findings by class", http.MethodGet, "/api/findings?must_fix_class=elevated&q=xx", viewer, "", http.StatusOK},
		{"list assets by min risk", http.MethodGet, "/api/assets?min_risk=50", viewer, "", http.StatusOK},
		{"list assets riskiest resources", http.MethodGet, "/api/assets?sort=risk&kind=resource&provider=aws", viewer, "", http.StatusOK},
		{"list assets by finding count", http.MethodGet, "/api/assets?sort=findings&kev=true", viewer, "", http.StatusOK},
		{"list software by name", http.MethodGet, "/api/assets?kind=software&sort=name&running=yes", viewer, "", http.StatusOK},
		{"list assets in a cidr", http.MethodGet, "/api/assets?q=10.0.0.0/8&tag=env=prod&seen_within=7d&exposure=possible", viewer, "", http.StatusOK},
		{"list assets by environment", http.MethodGet, "/api/assets?environment=prod&owner=payments", viewer, "", http.StatusOK},
		{"list assets too broad a cidr", http.MethodGet, "/api/assets?q=10.0.0.0/4", viewer, "", http.StatusBadRequest},
		{"asset facets", http.MethodGet, "/api/assets/facets", viewer, "", http.StatusOK},
		{"asset tag values", http.MethodGet, "/api/assets/tag-values?key=env", viewer, "", http.StatusOK},
		{"asset tag values without a key", http.MethodGet, "/api/assets/tag-values", viewer, "", http.StatusBadRequest},
		{"disk scans", http.MethodGet, "/api/disk-scans?limit=5", viewer, "", http.StatusOK},
		{"disk scans bad limit", http.MethodGet, "/api/disk-scans?limit=0", viewer, "", http.StatusBadRequest},
		{"disk scans unauthenticated", http.MethodGet, "/api/disk-scans", nil, "", http.StatusUnauthorized},
		{"asset disk scan unknown", http.MethodGet, "/api/assets/nope/disk-scan", viewer, "", http.StatusNotFound},
		{"asset runtime events", http.MethodGet, "/api/assets/" + routedAsset + "/runtime-events", viewer, "", http.StatusOK},
		{"asset runtime events unknown", http.MethodGet, "/api/assets/nope/runtime-events", viewer, "", http.StatusNotFound},
		{"asset runtime events unauthenticated", http.MethodGet, "/api/assets/" + routedAsset + "/runtime-events", nil, "", http.StatusUnauthorized},
		{"unmatched runtime events", http.MethodGet, "/api/runtime-events/unmatched?cluster=contract", admin, "", http.StatusOK},
		{"unmatched runtime events no cluster", http.MethodGet, "/api/runtime-events/unmatched", admin, "", http.StatusBadRequest},
		{"unmatched runtime events viewer", http.MethodGet, "/api/runtime-events/unmatched?cluster=contract", viewer, "", http.StatusForbidden},
		{"connector disk scan unknown", http.MethodGet, "/api/connectors/00000000-0000-0000-0000-000000000000/disk-scan", admin, "", http.StatusNotFound},
		{"connector disk scan viewer", http.MethodGet, "/api/connectors/00000000-0000-0000-0000-000000000000/disk-scan", viewer, "", http.StatusForbidden},
		{"create connector", http.MethodPost, "/api/connectors", admin, createBody, http.StatusCreated},
		{"graph query", http.MethodPost, "/api/graph/query", admin, `{"seed":{"types":["aws_ec2"]}}`, 0},
		{"alert context resolved", http.MethodPost, "/api/context/alert", viewer, `{"identifiers":["` + alertIP + `","10.254.254.254"]}`, http.StatusOK},
		{"alert context empty", http.MethodPost, "/api/context/alert", viewer, `{"identifiers":[]}`, http.StatusBadRequest},
		{"alert context unauthenticated", http.MethodPost, "/api/context/alert", nil, `{"identifiers":["x"]}`, http.StatusUnauthorized},
		{"unauthenticated", http.MethodGet, "/api/findings", nil, "", http.StatusUnauthorized},
		{"forbidden", http.MethodPost, "/api/connectors", viewer, createBody, http.StatusForbidden},
		{"bad request", http.MethodPost, "/api/graph/translate", admin, `not json`, http.StatusBadRequest},
	}
	var marked struct {
		Revision string `json:"revision"`
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := do(srv, tc.method, strings.ReplaceAll(tc.path, "REVIEWED", marked.Revision), tc.cookie, strings.ReplaceAll(tc.body, "REVIEWED", marked.Revision))
			if tc.name == "mark runtime rule expected" {
				require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &marked))
				require.NotEmpty(t, marked.Revision)
			}
			if tc.status != 0 {
				require.Equalf(t, tc.status, rec.Code, "body: %s", rec.Body.String())
			}
			conformsToSpec(t, router, tc.method, tc.path, rec)
		})
	}

	t.Run("runtime events delivery", func(t *testing.T) {
		cluster := "contract-rt-" + time.Now().Format("150405.000000")
		seedCluster(t, cluster)
		deliver := "/api/runtime-events/" + cluster
		host := `{"rule":"Contract rule","output":"o","priority":"Notice","time":"` + time.Now().UTC().Format(time.RFC3339) + `"}`
		rtKey := mintKey(t, apikey.ScopeRuntimeEvents)

		for _, tc := range []struct {
			name, path string
			rec        *httptest.ResponseRecorder
			status     int
		}{
			{"accepted", deliver, doKey(srv, http.MethodPost, deliver, rtKey, host), http.StatusAccepted},
			{"not an event", deliver, doKey(srv, http.MethodPost, deliver, rtKey, `{"hello":1}`), http.StatusBadRequest},
			{"a session is refused", deliver, do(srv, http.MethodPost, deliver, admin, host), http.StatusForbidden},
			{"another scope is refused", deliver, doKey(srv, http.MethodPost, deliver, mintKey(t, apikey.ScopeInventory), host), http.StatusForbidden},
			{"unknown cluster", "/api/runtime-events/nowhere", doKey(srv, http.MethodPost, "/api/runtime-events/nowhere", rtKey, host), http.StatusNotFound},
			{"declared oversize", deliver, doKey(srv, http.MethodPost, deliver, rtKey, strings.Repeat("x", 1<<20+1)), http.StatusRequestEntityTooLarge},
		} {
			require.Equalf(t, tc.status, tc.rec.Code, "%s: %s", tc.name, tc.rec.Body.String())
			conformsToSpec(t, router, http.MethodPost, tc.path, tc.rec)
		}

		limited := mintKey(t, apikey.ScopeRuntimeEvents)
		var rec *httptest.ResponseRecorder
		for range 40 {
			if rec = doKey(srv, http.MethodPost, "/api/runtime-events/nowhere", limited, host); rec.Code == http.StatusTooManyRequests {
				break
			}
		}
		require.Equal(t, http.StatusTooManyRequests, rec.Code, "the request budget runs out: %s", rec.Body.String())
		require.NotEmpty(t, rec.Header().Get("Retry-After"))
		conformsToSpec(t, router, http.MethodPost, deliver, rec)
	})

	// An agent's key proposes a mark and cannot confirm or clear one.
	t.Run("runtime expected marks on an API key", func(t *testing.T) {
		agent := mintKey(t, apikey.ScopeAdmin)
		revisionOf := func(rec *httptest.ResponseRecorder) string {
			var m struct {
				Revision string `json:"revision"`
			}
			require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &m))
			require.NotEmpty(t, m.Revision)
			return m.Revision
		}
		confirmBody := func(revision string) string {
			return `{"source":"falco","rule":"Contract rule","revision":"` + revision + `"}`
		}

		// An agent may only propose a rule that has events on the asset.
		unseen := doKey(srv, http.MethodPut, expectedPath, agent, expectedBody)
		require.Equalf(t, http.StatusBadRequest, unseen.Code, "body: %s", unseen.Body.String())
		conformsToSpec(t, router, http.MethodPut, expectedPath, unseen)
		seedRuntimeEvent(t, routedAsset, "Contract rule")

		put := doKey(srv, http.MethodPut, expectedPath, agent, expectedBody)
		require.Equalf(t, http.StatusOK, put.Code, "body: %s", put.Body.String())
		require.Contains(t, put.Body.String(), `"status":"proposed"`)
		conformsToSpec(t, router, http.MethodPut, expectedPath, put)
		read := revisionOf(put)
		for _, rec := range []*httptest.ResponseRecorder{
			doKey(srv, http.MethodPost, expectedPath+"/confirm", agent, confirmBody(read)),
			doKey(srv, http.MethodDelete, expectedPath+"?source=falco&rule=Contract+rule&revision="+read, agent, ""),
		} {
			require.Equal(t, http.StatusForbidden, rec.Code, rec.Body.String())
		}

		// The agent replaces the proposal after the person read it: confirming
		// what was read confirms nothing, and the stored proposal is untouched.
		replaced := doKey(srv, http.MethodPut, expectedPath, agent, strings.Replace(expectedBody, "release job", "operators open shells here", 1))
		require.Equalf(t, http.StatusOK, replaced.Code, "body: %s", replaced.Body.String())
		latest := revisionOf(replaced)
		require.NotEqual(t, read, latest)
		stale := do(srv, http.MethodPost, expectedPath+"/confirm", admin, confirmBody(read))
		require.Equal(t, http.StatusConflict, stale.Code, stale.Body.String())
		conformsToSpec(t, router, http.MethodPost, expectedPath+"/confirm", stale)
		staleClear := do(srv, http.MethodDelete, expectedPath+"?source=falco&rule=Contract+rule&revision="+read, admin, "")
		require.Equal(t, http.StatusConflict, staleClear.Code, staleClear.Body.String())
		events := do(srv, http.MethodGet, "/api/assets/"+routedAsset+"/runtime-events", viewer, "")
		require.Contains(t, events.Body.String(), `"status":"proposed"`)
		require.Contains(t, events.Body.String(), `"revision":"`+latest+`"`)
		require.NotContains(t, events.Body.String(), `"status":"confirmed"`)

		confirmed := do(srv, http.MethodPost, expectedPath+"/confirm", admin, confirmBody(latest))
		require.Equal(t, http.StatusOK, confirmed.Code, confirmed.Body.String())
		conformsToSpec(t, router, http.MethodPost, expectedPath+"/confirm", confirmed)
		rec := do(srv, http.MethodDelete, expectedPath+"?source=falco&rule=Contract+rule&revision="+revisionOf(confirmed), admin, "")
		require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())
	})

	// A skill through its whole lifecycle, so every response shape (preview,
	// install, update, flags, list, get) is validated against the spec.
	t.Run("skill lifecycle", func(t *testing.T) {
		content := func(version, body string) string {
			return "---\nname: contract-skill\ndescription: Contract test skill.\nversion: " + version +
				"\napplies_to:\n  asset_types: [s3_bucket]\nrequires_tools: [get_asset_context]\n---\n" + body + "\n"
		}
		payload := func(text, ifDigest, expected string, enabled bool) string {
			b, err := json.Marshal(map[string]any{"content": text, "if_digest": ifDigest, "expected_digest": expected, "enabled": enabled})
			require.NoError(t, err)
			return string(b)
		}
		digestOf := func(text string) string { return skill.Digest(text) }
		v1, v2 := content("1.0.0", "first"), content("1.1.0", "second")

		rec := do(srv, http.MethodPost, "/api/skills/preview", admin, payload(v1, "", "", false))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		conformsToSpec(t, router, http.MethodPost, "/api/skills/preview", rec)

		rec = do(srv, http.MethodPost, "/api/skills", admin, payload(v1, digestOf(v1), "", true))
		require.Equal(t, http.StatusCreated, rec.Code, rec.Body.String())
		conformsToSpec(t, router, http.MethodPost, "/api/skills", rec)
		require.Equal(t, http.StatusForbidden, do(srv, http.MethodPost, "/api/skills", viewer, payload(v1, digestOf(v1), "", true)).Code)

		rec = do(srv, http.MethodPost, "/api/skills", admin, payload(v2, digestOf(v1), digestOf(v1), true))
		require.Equal(t, http.StatusConflict, rec.Code, "an update confirmed with the wrong digest")
		conformsToSpec(t, router, http.MethodPost, "/api/skills", rec)
		rec = do(srv, http.MethodPost, "/api/skills", admin, payload(v2, digestOf(v2), digestOf(v1), true))
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		conformsToSpec(t, router, http.MethodPost, "/api/skills", rec)

		rec = do(srv, http.MethodGet, "/api/skills", viewer, "")
		require.Equal(t, http.StatusOK, rec.Code)
		conformsToSpec(t, router, http.MethodGet, "/api/skills", rec)
		rec = do(srv, http.MethodGet, "/api/skills/contract-skill", viewer, "")
		require.Equal(t, http.StatusOK, rec.Code)
		conformsToSpec(t, router, http.MethodGet, "/api/skills/contract-skill", rec)
		rec = do(srv, http.MethodGet, "/api/skills/find-fix-location", viewer, "")
		require.Equal(t, http.StatusOK, rec.Code, "a built-in skill")
		conformsToSpec(t, router, http.MethodGet, "/api/skills/find-fix-location", rec)

		rec = do(srv, http.MethodPatch, "/api/skills/contract-skill", admin, `{"enabled":true,"required":true,"if_digest":"`+digestOf(v2)+`"}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		conformsToSpec(t, router, http.MethodPatch, "/api/skills/contract-skill", rec)
		rec = do(srv, http.MethodPatch, "/api/skills/contract-skill", admin, `{"enabled":true}`)
		require.Equal(t, http.StatusConflict, rec.Code, "turning on without the reviewed digest")
		conformsToSpec(t, router, http.MethodPatch, "/api/skills/contract-skill", rec)
		rec = do(srv, http.MethodPatch, "/api/skills/contract-skill", admin, `{"enabled":false}`)
		require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
		conformsToSpec(t, router, http.MethodPatch, "/api/skills/contract-skill", rec)
		rec = do(srv, http.MethodPatch, "/api/skills/find-fix-location", admin, `{"enabled":false}`)
		require.Equal(t, http.StatusConflict, rec.Code)

		rec = do(srv, http.MethodDelete, "/api/skills/contract-skill", admin, "")
		require.Equal(t, http.StatusNoContent, rec.Code, rec.Body.String())
		conformsToSpec(t, router, http.MethodDelete, "/api/skills/contract-skill", rec)
		require.Equal(t, http.StatusNotFound, do(srv, http.MethodGet, "/api/skills/contract-skill", viewer, "").Code)
	})

	// The note created above, so confirm and delete validate their populated
	// responses, not only the 404s.
	t.Run("note confirm and delete", func(t *testing.T) {
		list := do(srv, http.MethodGet, "/api/notes?subject_kind=asset&subject_id=contract-note-subject", admin, "")
		var notes []struct {
			ID string `json:"id"`
		}
		require.NoError(t, json.Unmarshal(list.Body.Bytes(), &notes))
		require.NotEmpty(t, notes, "the add note case runs first")
		confirm := "/api/notes/" + notes[0].ID + "/confirm"
		rec := do(srv, http.MethodPost, confirm, admin, "")
		require.Equalf(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
		conformsToSpec(t, router, http.MethodPost, confirm, rec)
		del := "/api/notes/" + notes[0].ID
		rec = do(srv, http.MethodDelete, del, admin, "")
		require.Equalf(t, http.StatusNoContent, rec.Code, "body: %s", rec.Body.String())
		conformsToSpec(t, router, http.MethodDelete, del, rec)
	})

	// The connector created above, so the populated opt-in response (modes,
	// confirmation sentence, warning) is validated, not only the 404.
	t.Run("connector disk scan populated", func(t *testing.T) {
		list := do(srv, http.MethodGet, "/api/connectors", admin, "")
		var conns []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}
		require.NoError(t, json.Unmarshal(list.Body.Bytes(), &conns))
		var id string
		for _, c := range conns {
			if c.Name == "contract-aws" {
				id = c.ID
			}
		}
		require.NotEmpty(t, id, "the create connector case runs first")
		path := "/api/connectors/" + id + "/disk-scan"
		rec := do(srv, http.MethodGet, path, admin, "")
		require.Equalf(t, http.StatusOK, rec.Code, "body: %s", rec.Body.String())
		conformsToSpec(t, router, http.MethodGet, path, rec)
	})
}

// conformsToSpec validates one recorded response against the spec: the route must
// exist, the status must be documented, and the body must match that response's
// schema.
func conformsToSpec(t *testing.T, router routers.Router, method, path string, rec *httptest.ResponseRecorder) {
	t.Helper()
	req := httptest.NewRequest(method, path, nil)
	route, pathParams, err := router.FindRoute(req)
	require.NoErrorf(t, err, "no spec route for %s %s — add it to openapi/", method, path)

	in := &openapi3filter.ResponseValidationInput{
		RequestValidationInput: &openapi3filter.RequestValidationInput{
			Request:    req,
			PathParams: pathParams,
			Route:      route,
		},
		Status: rec.Code,
		Header: rec.Header(),
		// IncludeResponseStatus fails the validation when the status code itself
		// isn't declared for the operation — catching undocumented responses.
		Options: &openapi3filter.Options{IncludeResponseStatus: true},
	}
	in.SetBodyBytes(rec.Body.Bytes())

	err = openapi3filter.ValidateResponse(context.Background(), in)
	require.NoErrorf(t, err, "%s %s: status %d response does not conform to the spec\nbody: %s",
		method, path, rec.Code, rec.Body.String())
}

// seedRuntimeEvent stores one sensor event against the asset, so an agent may
// propose a mark for its rule, and removes it when the test ends.
func seedRuntimeEvent(t *testing.T, assetID, rule string) {
	t.Helper()
	ctx := context.Background()
	ch, err := db.NewCH(ctx, chDSN, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	now := time.Now().UTC().Add(-time.Minute)
	require.NoError(t, runtimeevent.NewCHRepo(ch).Insert(ctx, []runtimeevent.Row{{
		AssetID: assetID, Event: runtimeevent.Event{Source: runtimeevent.SourceFalco, Cluster: "contract", ObservedAt: now, Rule: rule, Message: "o"},
		IngestedAt: now,
	}}))
	t.Cleanup(func() { _ = ch.Exec(ctx, "ALTER TABLE runtime_events DELETE WHERE asset_id = ?", assetID) })
}

// seedCluster ingests a live Kubernetes cluster asset named cluster, so a
// delivery to it is accepted, and removes it and the events stored for it when
// the test ends.
func seedCluster(t *testing.T, cluster string) {
	t.Helper()
	ctx := context.Background()
	ch, err := db.NewCH(ctx, chDSN, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	now := time.Now().Truncate(time.Second)
	require.NoError(t, asset.NewService(asset.NewCHRepo(ch)).Ingest(ctx, []asset.Asset{{
		ID: cluster + "/cluster", Name: cluster, Type: "k8s_cluster", Provider: asset.ProviderKubernetes, Region: cluster,
		DiscoveredAt: now, LastSeen: now,
	}}, nil))
	t.Cleanup(func() {
		_ = ch.Exec(ctx, "ALTER TABLE assets DELETE WHERE id = ?", cluster+"/cluster")
		_ = ch.Exec(ctx, "ALTER TABLE runtime_events DELETE WHERE cluster = ?", cluster)
	})
}

// seedAlertContextAsset ingests one ec2 instance reachable by a unique public IP
// and returns that IP. The asset is removed when the test ends.
func seedAlertContextAsset(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	ch, err := db.NewCH(ctx, chDSN, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })

	id := "it-contract-alertctx-" + time.Now().Format("150405.000000")
	ip := "198.51.100." + time.Now().Format("5")
	now := time.Now().Truncate(time.Second)
	require.NoError(t, asset.NewService(asset.NewCHRepo(ch)).Ingest(ctx, []asset.Asset{{
		ID: id, Name: id, Type: "ec2_instance", Provider: asset.ProviderAWS, PublicIP: ip,
		Tags: map[string]string{"environment": "prod"}, DiscoveredAt: now, LastSeen: now,
	}}, nil))
	t.Cleanup(func() { _ = ch.Exec(ctx, "ALTER TABLE assets DELETE WHERE id = ?", id) })
	return ip
}

// seedRoutedFinding records one finding on a tagged asset, with its enrich-stamped
// routing context, and returns the finding and asset ids. Both are removed when
// the test ends.
func seedRoutedFinding(t *testing.T) (findingID, assetID string) {
	t.Helper()
	ctx := context.Background()
	ch, err := db.NewCH(ctx, chDSN, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })

	suffix := time.Now().Format("150405.000000")
	assetID, findingID = "it-contract-routed-"+suffix, "it-contract-routed-f-"+suffix
	now := time.Now().Truncate(time.Second)
	require.NoError(t, asset.NewService(asset.NewCHRepo(ch)).Ingest(ctx, []asset.Asset{{
		ID: assetID, Name: assetID, Type: "ec2_instance", Provider: asset.ProviderAWS,
		Tags: map[string]string{"environment": "prod", "team": "Payments"}, DiscoveredAt: now, LastSeen: now,
	}}, nil))
	repo := finding.NewCHRepo(ch)
	f := finding.Finding{ID: findingID, Source: "cspm", Type: "exposure", Severity: finding.SeverityHigh,
		Title: "routed", ResourceType: "ec2_instance", ResourceID: assetID, CheckID: "contract-routed", DetectedAt: now,
		Score: 70, ScoreBand: "high", EnrichedAt: now, MustFixClass: "routine",
		OwnerTeam: "payments", OwnerSource: "tag", OwnerConfidence: "high", Environment: "prod"}
	require.NoError(t, repo.Upsert(ctx, []finding.Finding{f}))
	require.NoError(t, repo.UpsertEnrichment(ctx, []finding.Enrichment{finding.EnrichmentOf(f)}))
	t.Cleanup(func() {
		_ = ch.Exec(ctx, "ALTER TABLE assets DELETE WHERE id = ?", assetID)
		_ = ch.Exec(ctx, "ALTER TABLE findings DELETE WHERE id = ?", findingID)
	})
	return findingID, assetID
}

// seedFailingLoadBalancer seeds a live internet-facing load balancer and its
// open aws-alb-internet-facing finding.
func seedFailingLoadBalancer(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	ch, err := db.NewCH(ctx, chDSN, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	suffix := time.Now().Format("150405.000000")
	lb, fid := "it-contract-lb-"+suffix, "it-contract-lb-f-"+suffix
	now := time.Now().Truncate(time.Second)
	require.NoError(t, asset.NewService(asset.NewCHRepo(ch)).Ingest(ctx, []asset.Asset{{
		ID: lb, Name: lb, Type: "load_balancer", Provider: asset.ProviderAWS, AccountID: "123456789012", Region: "eu-west-1",
		Metadata: map[string]string{"scheme": "internet-facing"}, DiscoveredAt: now, LastSeen: now,
	}}, nil))
	repo := finding.NewCHRepo(ch)
	f := finding.Finding{ID: fid, Source: "cspm", Type: "exposure", Severity: finding.SeverityMedium,
		Title: "Load balancer is internet-facing", ResourceType: "load_balancer", ResourceID: lb, CheckID: "aws-alb-internet-facing",
		Remediation: "Make it internal.", DetectedAt: now, Score: 52, ScoreBand: "pipeline", EnrichedAt: now, MustFixClass: "routine",
		OwnerSource: "none", Environment: "unknown"}
	require.NoError(t, repo.Upsert(ctx, []finding.Finding{f}))
	require.NoError(t, repo.UpsertEnrichment(ctx, []finding.Enrichment{finding.EnrichmentOf(f)}))
	t.Cleanup(func() {
		_ = ch.Exec(ctx, "ALTER TABLE assets DELETE WHERE id = ?", lb)
		_ = ch.Exec(ctx, "ALTER TABLE findings DELETE WHERE id = ?", fid)
	})
	return lb
}

// seedLocationsPackage seeds a package shipped by one image that a pod runs and
// a repository claims, so the locations response validates populated.
func seedLocationsPackage(t *testing.T) (pkgPath, imagePath string) {
	t.Helper()
	ctx := context.Background()
	ch, err := db.NewCH(ctx, chDSN, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })

	p := "it-contract-loc-" + time.Now().Format("150405.000000")
	pkg, img, pod, repoID := "pkg:pypi/"+p+"@1.0", p+"-image", p+"-pod", p+"-repo"
	now := time.Now().Truncate(time.Second)
	repo := asset.NewCHRepo(ch)
	require.NoError(t, repo.UpsertAssets(ctx, []asset.Asset{
		{ID: pkg, Name: p, Type: "package", DiscoveredAt: now, LastSeen: now},
		{ID: img, Name: "registry.example/app:1.0", Type: "container_image", Provider: asset.ProviderAWS, AccountID: "111122223333",
			Metadata: map[string]string{"image_id": "sha256:abc", "in_registry": "true"}, DiscoveredAt: now, LastSeen: now},
		{ID: pod, Name: "app-0", Type: "k8s_pod", Provider: asset.ProviderKubernetes, Region: "cluster", DiscoveredAt: now, LastSeen: now},
		{ID: repoID, Name: "example/app", Type: "github_repo", DiscoveredAt: now, LastSeen: now},
	}))
	require.NoError(t, repo.UpsertEdges(ctx, []asset.Edge{
		{SrcID: img, SrcType: "container_image", DstID: pkg, DstType: "package", EdgeType: "runs_package"},
		{SrcID: pod, SrcType: "k8s_pod", DstID: img, DstType: "container_image", EdgeType: "runs_image"},
		{SrcID: img, SrcType: "container_image", DstID: repoID, DstType: "github_repo", EdgeType: "defined_in",
			Properties: map[string]string{"provenance": "image_ref", "confidence": "medium"}},
	}))
	findings := finding.NewCHRepo(ch)
	pkgFinding := finding.Finding{ID: p + "-f", Source: "supply_chain", Type: "vulnerability", Severity: finding.SeverityCritical,
		Title: "CVE-2026-0001 in lib", ResourceType: "package", ResourceID: pkg, CheckID: "CVE-2026-0001", DetectedAt: now,
		Score: 92, ScoreBand: "page", EnrichedAt: now, KnownExploited: true,
		Metadata: map[string]string{"package": "lib", "version": "1.0", "fixed_version": "1.1"}}
	require.NoError(t, findings.Upsert(ctx, []finding.Finding{pkgFinding}))
	require.NoError(t, findings.UpsertEnrichment(ctx, []finding.Enrichment{finding.EnrichmentOf(pkgFinding)}))
	t.Cleanup(func() {
		_ = ch.Exec(ctx, "ALTER TABLE assets DELETE WHERE startsWith(id, ?) OR id = ?", p, pkg)
		_ = ch.Exec(ctx, "ALTER TABLE findings DELETE WHERE id = ?", pkgFinding.ID)
		_ = ch.Exec(ctx, "ALTER TABLE finding_enrichment DELETE WHERE id = ?", pkgFinding.ID)
		_ = ch.Exec(ctx, "ALTER TABLE graph_edges DELETE WHERE startsWith(src_id, ?)", p)
	})
	return url.PathEscape(pkg), url.PathEscape(img)
}
