package asset

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

type stubOwnerConfig struct {
	cfg OwnerConfig
	err error
}

func (s stubOwnerConfig) OwnerConfig(context.Context) (OwnerConfig, error) { return s.cfg, s.err }

func securityAliases() OwnerAliases {
	return NewOwnerAliases([]OwnerAliasGroup{
		{Canonical: "product-security", Aliases: []string{"prodsec", "Security"}},
		{Canonical: "jane.doe", Aliases: []string{"jdoe-pilot"}},
	})
}

// One owner rule: every comparison, store and count keys on NormalizeOwner,
// and OwnerContact keeps an email whole for the places a person is reached.
func TestNormalizeOwner_OneRule(t *testing.T) {
	for _, tc := range []struct{ in, key, contact string }{
		{"prodsec", "prodsec", "prodsec"},
		{" ProdSec ", "prodsec", "prodsec"},
		{"@acme/product-security", "product-security", "product-security"},
		{"Jane.Doe@example.com", "jane.doe", "jane.doe@example.com"},
		{"jane.doe@corp.example", "jane.doe", "jane.doe@corp.example"},
		{"@jane", "jane", "jane"},
		{"repo:acme/app", "repo:acme/app", "repo:acme/app"},
		{"team@nodot", "team@nodot", "team@nodot"},
		{"a@b.c/d", "a@b.c/d", "a@b.c/d"},
		{"", "", ""},
	} {
		require.Equal(t, tc.key, NormalizeOwner(tc.in), tc.in)
		require.Equal(t, tc.contact, OwnerContact(tc.in), tc.in)
		require.Equal(t, tc.key, NormalizeOwner(NormalizeOwner(tc.in)), "idempotent: %s", tc.in)
	}
}

// The ClickHouse fold is the Go one: the same email pattern, bound as an arg.
func TestOwnerKeySQL_BindsTheEmailPattern(t *testing.T) {
	expr, args := OwnerKeySQL("owner_team")
	require.Equal(t, "if(match(owner_team, ?), splitByChar('@', owner_team)[1], owner_team)", expr)
	require.Equal(t, []any{ownerEmailRE}, args)
	require.True(t, emailOwner.MatchString("jane.doe@example.com"))
	require.False(t, emailOwner.MatchString("team@nodot"))
}

func TestFoldOwnerFacets_ListsEachOwnerOnce(t *testing.T) {
	got := foldOwnerFacets([]FacetCount{
		{Value: "jane.doe@example.com", Count: 3}, {Value: "jane.doe", Count: 2},
		{Value: "prodsec", Count: 4}, {Value: "security", Count: 1}, {Value: "payments", Count: 5},
	}, securityAliases())
	require.Equal(t, []FacetCount{
		{Value: "jane.doe", Count: 5}, {Value: "payments", Count: 5}, {Value: "product-security", Count: 5},
	}, got)
	require.Equal(t, []FacetCount{{Value: "ops", Count: 2}},
		foldOwnerFacets([]FacetCount{{Value: "ops@example.com", Count: 1}, {Value: "ops", Count: 1}}, OwnerAliases{}),
		"no alias groups: the two forms of one owner are still one")
}

func TestOwnerAliases_CanonicalAndMatchKeys(t *testing.T) {
	a := securityAliases()
	for _, tc := range []struct {
		team, canonical string
		match           []string
	}{
		{"prodsec", "product-security", []string{"prodsec", "product-security", "security"}},
		{"security", "product-security", []string{"prodsec", "product-security", "security"}},
		{"@acme/Product-Security", "product-security", []string{"prodsec", "product-security", "security"}},
		{"jane.doe@example.com", "jane.doe", []string{"jane.doe", "jdoe-pilot"}},
		{"payments", "payments", []string{"payments"}},
		{"ops@example.com", "ops@example.com", []string{"ops"}},
		{"", "", nil},
	} {
		require.Equal(t, tc.canonical, a.Canonical(tc.team), tc.team)
		require.Equal(t, tc.match, a.MatchKeys(tc.team), tc.team)
	}
	require.True(t, OwnerMatches("Security@example.com", a.MatchKeys("prodsec")))
	require.False(t, OwnerMatches("payments", a.MatchKeys("prodsec")))
	require.False(t, OwnerMatches("", []string{""}), "a blank owner matches nothing")
	require.Equal(t, "prodsec", OwnerAliases{}.Canonical("prodsec"), "no groups rename nothing")
}

func TestValidateOwnerConfig(t *testing.T) {
	long := strings.Repeat("x", maxOwnerLabelLen+1)
	for _, tc := range []struct {
		name   string
		keys   []string
		groups []OwnerAliasGroup
		ok     bool
	}{
		{"empty", nil, nil, true},
		{"valid", []string{"owned_by", "cost-reporter-team"}, []OwnerAliasGroup{{Canonical: "product-security", Aliases: []string{"prodsec"}}}, true},
		{"blank key", []string{""}, nil, false},
		{"padded key", []string{" owner"}, nil, false},
		{"duplicate key", []string{"owned_by", "owned_by"}, nil, false},
		{"long key", []string{long}, nil, false},
		{"group without aliases", nil, []OwnerAliasGroup{{Canonical: "a"}}, false},
		{"blank canonical", nil, []OwnerAliasGroup{{Canonical: " ", Aliases: []string{"b"}}}, false},
		{"blank alias", nil, []OwnerAliasGroup{{Canonical: "a", Aliases: []string{""}}}, false},
		{"alias equal to canonical", nil, []OwnerAliasGroup{{Canonical: "a", Aliases: []string{"A"}}}, false},
		{"label in two groups", nil, []OwnerAliasGroup{{Canonical: "a", Aliases: []string{"x"}}, {Canonical: "b", Aliases: []string{"x@example.com"}}}, false},
		{"canonical is another group's alias", nil, []OwnerAliasGroup{{Canonical: "a", Aliases: []string{"b"}}, {Canonical: "b", Aliases: []string{"c"}}}, false},
	} {
		err := ValidateOwnerConfig(tc.keys, tc.groups)
		if tc.ok {
			require.NoError(t, err, tc.name)
		} else {
			require.ErrorIs(t, err, ErrInvalidOwnerConfig, tc.name)
		}
	}
	tooMany := make([]string, MaxOwnerTagKeys+1)
	for i := range tooMany {
		tooMany[i] = strings.Repeat("k", i+1)
	}
	require.ErrorIs(t, ValidateOwnerConfig(tooMany, nil), ErrInvalidOwnerConfig)
}

func TestOwnerConfig_KeysAppendStoredAfterBase(t *testing.T) {
	c := OwnerConfig{TagKeys: []string{"owned_by", "team"}}
	require.Equal(t, append(append([]string{}, DefaultOwnerTagKeys...), "owned_by"), c.Keys(nil))
	require.Equal(t, []string{"squad", "owned_by", "team"}, c.Keys([]string{"squad"}))
}

func TestOwnerLikeTagKey(t *testing.T) {
	for _, tc := range []struct {
		key  string
		want bool
	}{
		{"owned_by", true}, {"cost-reporter-team", true}, {"Squad", true}, {"ownedBy", true},
		{"ownedby", true}, {"maintainer", true}, {"example.com/owner", true},
		{"teamcity", false}, {"env", false}, {"steamroller", false}, {"Name", false},
	} {
		require.Equal(t, tc.want, OwnerLikeTagKey(tc.key), tc.key)
	}
}

func TestResolveOwner_FoldsIntoCanonicalAndConsultsStoredKeys(t *testing.T) {
	svc := NewService(newFakeRepo()).WithOwnerConfig(stubOwnerConfig{cfg: OwnerConfig{
		TagKeys: []string{"owned_by"}, Aliases: securityAliases(),
	}})
	o, err := svc.ResolveOwner(context.Background(), Asset{ID: "i-1", Tags: map[string]string{"owned_by": "ProdSec"}}, nil)
	require.NoError(t, err)
	require.Equal(t, "product-security", o.Team)
	require.Equal(t, OwnerSourceTag, o.Source)
	require.Equal(t, "tag:owned_by", o.Evidence)
}

// An unreadable configuration is an error, never an owner resolved without
// the operator's aliases.
func TestResolveOwner_ConfigReadFailureIsAnError(t *testing.T) {
	svc := NewService(newFakeRepo()).WithOwnerConfig(stubOwnerConfig{err: errors.New("postgres down")})
	_, err := svc.ResolveOwner(context.Background(), Asset{ID: "i-1", Tags: map[string]string{"team": "a"}}, nil)
	require.Error(t, err)
	_, err = svc.ResolveOwners(context.Background(), []Asset{{ID: "i-1"}}, nil)
	require.Error(t, err)
}

// The owner filter matches the resolved owner: an owner tag under any alias, a
// repository's CODEOWNERS and the repository declaring an untagged resource.
func TestList_OwnerFilterMatchesResolvedOwner(t *testing.T) {
	lf := newListFake()
	lf.assets["acme/app"] = Asset{ID: "acme/app", Name: "acme/app", Type: "github_repo",
		Metadata: map[string]string{MetaCodeowners: "* @acme/product-security\n"}}
	lf.assets["i-tagged"] = Asset{ID: "i-tagged", Name: "tagged", Type: "ec2_instance", Tags: map[string]string{"team": "prodsec"}}
	lf.assets["i-declared"] = Asset{ID: "i-declared", Name: "declared", Type: "ec2_instance"}
	lf.assets["i-payments"] = Asset{ID: "i-payments", Name: "payments", Type: "ec2_instance", Tags: map[string]string{"team": "payments"}}
	lf.assets["i-nobody"] = Asset{ID: "i-nobody", Name: "nobody", Type: "ec2_instance"}
	lf.edges["i-declared"] = []Edge{{SrcID: "i-declared", DstID: "acme/app", EdgeType: EdgeTypeDefinedIn,
		Properties: map[string]string{"confidence": OwnerConfidenceHigh, "path": "infra/main.tf"}}}
	svc := NewService(lf).WithOwnerConfig(stubOwnerConfig{cfg: OwnerConfig{Aliases: securityAliases()}})
	h := NewHandler(svc, nil).WithLister(NewLister(svc, lf, nil, nil, nil))

	code, page, body := getList(t, h, "owner=security")
	require.Equal(t, http.StatusOK, code, body)
	var ids []string
	for _, it := range page.Items {
		ids = append(ids, it.ID)
		require.Equal(t, "product-security", it.Owner.Team, it.ID)
	}
	require.ElementsMatch(t, []string{"acme/app", "i-tagged", "i-declared"}, ids)
}

func TestList_OwnerFilterConfigFailureIsAnError(t *testing.T) {
	lf := newListFake()
	lf.assets["i-1"] = Asset{ID: "i-1", Type: "ec2_instance", Tags: map[string]string{"team": "a"}}
	svc := NewService(lf).WithOwnerConfig(stubOwnerConfig{err: errors.New("postgres down")})
	h := NewHandler(svc, nil).WithLister(NewLister(svc, lf, nil, nil, nil))
	code, _, _ := getList(t, h, "owner=a")
	require.NotEqual(t, http.StatusOK, code, "an unread alias map must not answer as though the team owns nothing")
}

func TestFoldOwnerFacets(t *testing.T) {
	got := foldOwnerFacets([]FacetCount{
		{Value: "prodsec", Count: 5}, {Value: "payments", Count: 6}, {Value: "security", Count: 2}, {Value: "data", Count: 6},
	}, securityAliases())
	require.Equal(t, []FacetCount{{Value: "product-security", Count: 7}, {Value: "data", Count: 6}, {Value: "payments", Count: 6}}, got)
}

func TestOwnerKeySuggestions_LeaveOutConsultedKeys(t *testing.T) {
	lf := newListFake()
	lf.ownerLikeKeys = []FacetCount{{Value: "owned_by", Count: 54}, {Value: "team", Count: 40}, {Value: "cost-reporter-team", Count: 23}, {Value: "squad", Count: 3}}
	svc := NewService(lf).WithOwnerConfig(stubOwnerConfig{cfg: OwnerConfig{TagKeys: []string{"squad"}}})
	got, truncated, err := NewLister(svc, lf, nil, nil, nil).OwnerKeySuggestions(context.Background())
	require.NoError(t, err)
	require.False(t, truncated)
	require.Equal(t, []FacetCount{{Value: "owned_by", Count: 54}, {Value: "cost-reporter-team", Count: 23}}, got)
}

func TestOwnerCandidateCond_BindsEveryKey(t *testing.T) {
	cond, args := ownerCandidateCond([]string{"owner", "team"}, []string{"prodsec", "security"})
	require.Equal(t, strings.Count(cond, "?"), len(args))
	require.Contains(t, cond, "match((if(startsWith(", "the email step reads the contact form, not the raw tag")
	require.Contains(t, cond, "AS "+ownerContactAlias+"), ?)")
	require.Contains(t, args, any(ownerEmailRE), "the email pattern is bound, never interpolated")
	require.Equal(t, 1, strings.Count(cond, "AS "+ownerNormAlias), "the tag owner is computed once")
	require.Contains(t, cond, "edge_type = 'defined_in'")
	require.Contains(t, cond, "type = 'github_repo'")
}

// A handle that carries an email reduces like NormalizeOwner in Go: the
// team path and "@" go first, then the email cut, so "@acme/jane@example.com"
// is "jane". The SQL applies the email step to the contact form for the same
// reason (ownerTagExpr; the ClickHouse side is checked in
// list_search_integration_test.go).
func TestNormalizeOwner_HandleWithAnEmail(t *testing.T) {
	require.Equal(t, "jane", NormalizeOwner("@acme/Jane@Example.com"))
	require.Equal(t, "jane", NormalizeOwner("@jane@example.com"))
	require.Equal(t, "data", NormalizeOwner("@acme/Data"))
}
