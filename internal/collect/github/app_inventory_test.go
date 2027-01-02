package github

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func TestAppRelationship(t *testing.T) {
	org := appAccount{Login: "acme", Type: "Organization"}
	for _, tc := range []struct {
		name    string
		own     int64
		app     appIdentity
		account appAccount
		want    string
	}{
		{"own app", 7, appIdentity{ID: 7, Owner: appAccount{Login: "vendor", Type: "Organization"}}, org, "own"},
		{"own app wins over its owner", 7, appIdentity{ID: 7, Owner: appAccount{Login: "acme", Type: "Organization"}}, org, "own"},
		{"own app with unread owner", 7, appIdentity{ID: 7}, org, "own"},
		{"organisation installed its own app", 7, appIdentity{ID: 8, Owner: appAccount{Login: "acme", Type: "Organization"}}, org, "first_party"},
		{"login case differs", 7, appIdentity{ID: 8, Owner: appAccount{Login: "ACME", Type: "organization"}}, org, "first_party"},
		{"user installed their own app", 7, appIdentity{ID: 8, Owner: appAccount{Login: "dev", Type: "User"}}, appAccount{Login: "Dev", Type: "User"}, "first_party"},
		{"enterprise object without login", 7, appIdentity{ID: 8, Owner: appAccount{Slug: "acme-inc"}}, org, "enterprise_owned"},
		{"enterprise type", 7, appIdentity{ID: 8, Owner: appAccount{Slug: "acme", Type: "Enterprise"}}, org, "enterprise_owned"},
		{"another organisation", 7, appIdentity{ID: 8, Owner: appAccount{Login: "vendor", Type: "Organization"}}, org, "third_party"},
		{"another owner without a type", 7, appIdentity{ID: 8, Owner: appAccount{Login: "vendor"}}, org, "third_party"},
		{"owner not read", 7, appIdentity{ID: 8, Slug: "vendor-app"}, org, "unknown"},
		{"same login but owner type not read", 7, appIdentity{ID: 8, Owner: appAccount{Login: "acme"}}, org, "unknown"},
		{"own app not established", 0, appIdentity{ID: 8, Owner: appAccount{Login: "vendor", Type: "Organization"}}, org, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, appRelationship(tc.own, tc.app, tc.account))
		})
	}
}

func TestPermissionsCurrent(t *testing.T) {
	for _, tc := range []struct {
		name              string
		declared, granted map[string]string
		want              string
	}{
		{"equal", map[string]string{"contents": "read", "metadata": "read"}, map[string]string{"metadata": "read", "contents": "read"}, "true"},
		{"both empty", map[string]string{}, map[string]string{}, "true"},
		{"app requests a higher level", map[string]string{"contents": "write"}, map[string]string{"contents": "read"}, "false"},
		{"app requests a new permission", map[string]string{"contents": "read", "issues": "write"}, map[string]string{"contents": "read"}, "false"},
		{"app dropped a permission", map[string]string{}, map[string]string{"contents": "read"}, "false"},
		{"app permissions not read", nil, map[string]string{"contents": "read"}, "unknown"},
		{"grant not read", map[string]string{"contents": "read"}, nil, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, permissionsCurrent(tc.declared, tc.granted))
		})
	}
}

func TestOwnerTypeFromAPIShapes(t *testing.T) {
	for _, tc := range []struct{ name, owner, want string }{
		{"organisation", `{"login":"acme","type":"Organization"}`, "organization"},
		{"user", `{"login":"dev","type":"User"}`, "user"},
		{"enterprise object", `{"id":1,"slug":"acme-inc","name":"Acme Inc"}`, "enterprise"},
		{"login without type", `{"login":"acme"}`, "unknown"},
		{"absent", `null`, "unknown"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var a appIdentity
			require.NoError(t, json.Unmarshal([]byte(`{"id":1,"owner":`+tc.owner+`}`), &a))
			require.Equal(t, tc.want, ownerType(a.Owner))
		})
	}
}

func TestGrantKeyFollowsWhatTheGrantAllows(t *testing.T) {
	base := func() appInstallation {
		i := observedInstallation(1, 2, "org", "org/a")
		i.TargetType = "Organization"
		i.Events = []string{"push", "issues"}
		i.CreatedAt = "2026-01-01T00:00:00Z"
		i.UpdatedAt = "2026-02-01T00:00:00Z"
		return i
	}
	suspendedAt := "2026-03-01T00:00:00Z"
	for _, tc := range []struct {
		name   string
		change func(*appInstallation)
		same   bool
	}{
		{"updated_at only", func(i *appInstallation) { i.UpdatedAt = "2026-09-09T00:00:00Z" }, true},
		{"created_at only", func(i *appInstallation) { i.CreatedAt = "2025-01-01T00:00:00Z" }, true},
		{"event order", func(i *appInstallation) { i.Events = []string{"issues", "push"} }, true},
		{"observation coverage", func(i *appInstallation) { i.Coverage, i.Membership = "unknown", "unknown" }, true},
		{"events", func(i *appInstallation) { i.Events = []string{"push"} }, false},
		{"events no longer read", func(i *appInstallation) { i.Events = nil }, false},
		{"permissions", func(i *appInstallation) { i.Permissions = map[string]string{"contents": "read"} }, false},
		{"repository selection", func(i *appInstallation) { i.Selection = "all" }, false},
		{"suspension", func(i *appInstallation) { i.SuspendedAt = &suspendedAt }, false},
		{"target type", func(i *appInstallation) { i.TargetType = "User" }, false},
		{"single file paths", func(i *appInstallation) { i.SingleFilePaths = []string{".github/x.yml"} }, false},
		{"membership", func(i *appInstallation) { i.Members = []string{"org/a", "org/b"} }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			changed := base()
			tc.change(&changed)
			if tc.same {
				require.Equal(t, installationGrantKey(base()), installationGrantKey(changed))
			} else {
				require.NotEqual(t, installationGrantKey(base()), installationGrantKey(changed))
			}
		})
	}
	sorted := base()
	_ = installationGrantKey(sorted)
	require.Equal(t, []string{"push", "issues"}, sorted.Events, "the digest must not reorder the stored events")
}

// appInventoryServer serves the connector's own App 100 (installation 1) and
// whatever else the organisation listing and App lookups are given.
func appInventoryServer(t *testing.T, ownApp string, orgInstallations string, apps map[string]string) *httptest.Server {
	t.Helper()
	const ownInstallation = `{"id":1,"app_id":100,"app_slug":"vulngraph","account":{"login":"acme","type":"Organization"},"target_type":"Organization","repository_selection":"all","permissions":{"contents":"read","metadata":"read"},"events":[],"created_at":"2026-01-01T00:00:00Z","updated_at":"2026-01-02T00:00:00Z","suspended_at":null,"suspended_by":null}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, ok := apps[r.URL.Path]
		switch r.URL.Path {
		case "/app":
			body, ok = ownApp, ownApp != ""
		case "/app/installations":
			body, ok = `[`+ownInstallation+`]`, true
		case "/orgs/acme/installations":
			body, ok = `{"installations":[`+ownInstallation+orgInstallations+`]}`, true
		}
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func metadataByName(assets []asset.Asset, typ string) map[string]map[string]string {
	out := map[string]map[string]string{}
	for _, a := range assets {
		if a.Type == typ {
			out[a.Name] = a.Metadata
		}
	}
	return out
}

const ownAppBody = `{"id":100,"slug":"vulngraph","client_id":"Iv1.own","owner":{"login":"vulngraph-vendor","type":"Organization"},"permissions":{"contents":"read","metadata":"read"},"events":[],"created_at":"2025-01-01T00:00:00Z","updated_at":"2025-06-01T00:00:00Z","external_url":"https://vulngraph.example"}`

func TestAppInventoryRecordsOwnershipAndTargets(t *testing.T) {
	srv := appInventoryServer(t, ownAppBody, `,
		{"id":2,"app_id":200,"app_slug":"acme-bot","account":{"login":"acme","type":"Organization"},"target_type":"Organization","repository_selection":"selected","permissions":{"contents":"write","metadata":"read"},"events":["push"],"created_at":"2026-02-01T00:00:00Z","updated_at":"2026-02-02T00:00:00Z","suspended_at":"2026-03-01T00:00:00Z","suspended_by":{"login":"octo-admin","type":"User"},"single_file_paths":[".github/a.yml"]},
		{"id":3,"app_id":300,"app_slug":"vendor-ci","account":{"login":"acme","type":"Organization"},"target_type":"Organization","repository_selection":"all","permissions":{"contents":"write"},"events":["push","pull_request"],"created_at":"2026-02-03T00:00:00Z","updated_at":"2026-02-04T00:00:00Z","suspended_at":null,"single_file_name":"ci.yml"},
		{"id":4,"app_id":400,"app_slug":"ent-policy","account":{"login":"acme","type":"Organization"},"target_type":"Organization","repository_selection":"all","permissions":{"metadata":"read"},"events":[],"suspended_at":null},
		{"id":5,"app_id":500,"app_slug":"hidden","account":{"login":"acme","type":"Organization"},"target_type":"Organization","repository_selection":"all","permissions":{"metadata":"read"},"events":[],"suspended_at":null}`,
		map[string]string{
			"/apps/acme-bot":   `{"id":200,"slug":"acme-bot","owner":{"login":"ACME","type":"Organization"},"permissions":{"metadata":"read","contents":"write"},"events":["push"]}`,
			"/apps/vendor-ci":  `{"id":300,"slug":"vendor-ci","owner":{"login":"vendor","type":"Organization"},"permissions":{"contents":"write","actions":"write"},"events":["push","pull_request"],"created_at":"2024-01-01T00:00:00Z","updated_at":"2026-02-04T00:00:00Z","external_url":"https://vendor.example"}`,
			"/apps/ent-policy": `{"id":400,"slug":"ent-policy","owner":{"id":9,"slug":"acme-inc","name":"Acme Inc"},"permissions":{"metadata":"read"},"events":[]}`,
		})
	c := New()
	c.client = srv.Client()
	inv := c.collectAppInventory(t.Context(), srv.URL, "jwt", "token", "1", nil, false, nil, map[string]string{permOrgAdministration: "read"})
	require.Equal(t, "complete", inv.Snapshot.Coverage)

	apps := metadataByName(inv.Assets, "github_app")
	require.Len(t, apps, 5)
	vendor := apps["vendor-ci"]
	require.Equal(t, "vendor", vendor["owner"])
	require.Equal(t, "organization", vendor["owner_type"])
	require.JSONEq(t, `{"contents":"write","actions":"write"}`, vendor["permissions"])
	require.JSONEq(t, `["push","pull_request"]`, vendor["events"])
	require.Equal(t, "2024-01-01T00:00:00Z", vendor["created_at"])
	require.Equal(t, "2026-02-04T00:00:00Z", vendor["updated_at"])
	require.Equal(t, "https://vendor.example", vendor["external_url"])
	require.Equal(t, "unknown", vendor["app_visibility"])
	require.NotContains(t, vendor, "owner_enterprise")

	enterprise := apps["ent-policy"]
	require.Equal(t, "enterprise", enterprise["owner_type"])
	require.Equal(t, "acme-inc", enterprise["owner_enterprise"])
	require.Empty(t, enterprise["owner"], "an enterprise has no login and none is invented")
	require.Equal(t, "[]", enterprise["events"], "an App read to subscribe to nothing is not unknown")
	require.Equal(t, "unknown", enterprise["created_at"])
	require.Equal(t, "unknown", enterprise["external_url"])

	hidden := apps["hidden"]
	for _, key := range []string{"owner_type", "permissions", "events", "created_at", "updated_at", "external_url"} {
		require.Equal(t, "unknown", hidden[key], key)
	}

	for _, typ := range []string{"github_app_installation", "github_app_grant"} {
		suffix := "@acme"
		if typ == "github_app_grant" {
			suffix = " grant"
		}
		rows := metadataByName(inv.Assets, typ)
		require.Len(t, rows, 5)
		want := map[string][2]string{
			"vulngraph": {"own", "true"}, "acme-bot": {"first_party", "true"}, "vendor-ci": {"third_party", "false"},
			"ent-policy": {"enterprise_owned", "true"}, "hidden": {"unknown", "unknown"},
		}
		for slug, w := range want {
			require.Equal(t, w[0], rows[slug+suffix]["app_relationship"], slug)
			require.Equal(t, w[1], rows[slug+suffix]["permissions_current"], slug)
		}
		bot := rows["acme-bot"+suffix]
		require.Equal(t, "organization", bot["target_type"])
		require.Equal(t, "organization", bot["account_type"])
		require.Equal(t, `["push"]`, bot["events"])
		require.Equal(t, "2026-02-01T00:00:00Z", bot["created_at"])
		require.Equal(t, "2026-02-02T00:00:00Z", bot["updated_at"])
		require.Equal(t, "true", bot["suspended"])
		require.Equal(t, "2026-03-01T00:00:00Z", bot["suspended_at"])
		require.Equal(t, "octo-admin", bot["suspended_by"])
		require.Equal(t, `[".github/a.yml"]`, bot["single_file_paths"])
		require.Equal(t, "selected", bot["repository_selection"])
		require.JSONEq(t, `{"contents":"write","metadata":"read"}`, bot["permissions"])

		ci := rows["vendor-ci"+suffix]
		require.Equal(t, "false", ci["suspended"])
		require.NotContains(t, ci, "suspended_at")
		require.NotContains(t, ci, "suspended_by")
		require.Equal(t, `["ci.yml"]`, ci["single_file_paths"])

		policy := rows["ent-policy"+suffix]
		require.Equal(t, "[]", policy["events"])
		require.Equal(t, "unknown", policy["created_at"])
		require.Equal(t, "unknown", policy["updated_at"])
		require.NotContains(t, policy, "single_file_paths")
	}

	// The retained snapshot must carry the new fields into a failed sync.
	var replayed appSnapshot
	require.NoError(t, json.Unmarshal([]byte(jsonString(inv.Snapshot)), &replayed))
	require.Equal(t, inv.Snapshot, replayed)
}

func TestOwnAppKnownFromItsInstallationWhenAppReadFails(t *testing.T) {
	srv := appInventoryServer(t, "", "", nil)
	c := New()
	c.client = srv.Client()
	inv := c.collectAppInventory(t.Context(), srv.URL, "jwt", "token", "1", nil, false, nil, map[string]string{permOrgAdministration: "read"})
	require.Equal(t, "unknown", inv.Snapshot.Coverage)
	row := metadataByName(inv.Assets, "github_app_installation")["vulngraph@acme"]
	require.Equal(t, "own", row["app_relationship"])
	require.Equal(t, "unknown", row["permissions_current"], "the App's declared permissions were not read")
}

func TestInstallationListingCompleteWithoutOptionalFields(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"total_count":1,"installations":[{"id":1,"app_id":2,"app_slug":"old","account":{"login":"org"},"repository_selection":"all","permissions":{"contents":"read"},"suspended_at":"2026-01-01T00:00:00Z"}]}`))
	}))
	defer srv.Close()
	c := New()
	c.client = srv.Client()
	rows, complete := c.listAppInstallations(t.Context(), srv.URL, "token", "/orgs/org/installations", true)
	require.True(t, complete, "target_type, account type, events, timestamps, suspended_by and single_file_paths are optional")
	require.Len(t, rows, 1)

	inv := appInventory{Snapshot: appSnapshot{Installations: rows}, OwnAppID: 9}
	inv.project(srv.URL)
	meta := metadataByName(inv.Assets, "github_app_installation")["old@org"]
	for _, key := range []string{"target_type", "account_type", "events", "created_at", "updated_at", "suspended_by", "app_relationship", "permissions_current"} {
		require.Equal(t, "unknown", meta[key], key)
	}
	require.Equal(t, "2026-01-01T00:00:00Z", meta["suspended_at"])
	require.NotContains(t, meta, "single_file_paths")
}
