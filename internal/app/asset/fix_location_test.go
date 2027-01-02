package asset

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestResolveFixLocation(t *testing.T) {
	infra := Asset{ID: "acme/infra", Type: "github_repo", Metadata: map[string]string{
		MetaCodeowners: "* @acme/platform\n/tf/ @acme/net\n",
	}}
	other := Asset{ID: "acme/other", Type: "github_repo"}
	repos := map[string]Asset{infra.ID: infra, other.ID: other}
	withRule := func(e Edge, rule string) Edge { e.Properties["rule"] = rule; return e }

	many := OwnershipEvidence{Repos: repos}
	for i := 0; i < 7; i++ {
		many.DefinedIn = append(many.DefinedIn, definedIn(fmt.Sprintf("acme/r%d", i), "low", ""))
	}

	tests := []struct {
		name  string
		a     Asset
		ev    OwnershipEvidence
		check func(t *testing.T, fl FixLocation)
	}{
		{
			name: "tag only",
			a:    Asset{ID: "r", Tags: map[string]string{"Team": "Payments"}},
			check: func(t *testing.T, fl FixLocation) {
				assert.True(t, fl.Known)
				assert.Equal(t, &FixTagOwner{Key: "Team", Value: "Payments", Team: "payments"}, fl.TagOwner)
				assert.Empty(t, fl.Repos)
				assert.False(t, fl.Conflict)
				assert.Equal(t, OwnerSourceTag, fl.Winner.Source)
			},
		},
		{
			name: "IaC with path and CODEOWNERS",
			a:    Asset{ID: "r"},
			ev:   OwnershipEvidence{DefinedIn: []Edge{withRule(definedIn("acme/infra", "high", "tf/vpc.tf"), "tf_ownership")}, Repos: repos},
			check: func(t *testing.T, fl FixLocation) {
				require.Len(t, fl.Repos, 1)
				assert.Equal(t, FixRepo{
					Repo: "acme/infra", Path: "tf/vpc.tf", Confidence: "high", Source: "tf_ownership",
					InInventory: true, Codeowners: CodeownersMatched, Team: "net", Pattern: "/tf/",
				}, fl.Repos[0])
				assert.False(t, fl.Conflict)
				assert.Equal(t, "net", fl.Winner.Team)
				assert.Equal(t, OwnerSourceCodeowners, fl.Winner.Source)
			},
		},
		{
			name: "repo missing from inventory keeps the claim without a team",
			a:    Asset{ID: "r"},
			ev:   OwnershipEvidence{DefinedIn: []Edge{definedIn("acme/gone", "medium", "")}},
			check: func(t *testing.T, fl FixLocation) {
				require.Len(t, fl.Repos, 1)
				assert.False(t, fl.Repos[0].InInventory)
				assert.Empty(t, fl.Repos[0].Team)
				assert.Equal(t, OwnerSourceIaC, fl.Winner.Source)
			},
		},
		{
			name: "tag disagreeing with CODEOWNERS is a conflict, and the tag still wins routing",
			a:    Asset{ID: "r", Tags: map[string]string{"team": "payments"}},
			ev:   OwnershipEvidence{DefinedIn: []Edge{definedIn("acme/infra", "high", "tf/vpc.tf")}, Repos: repos},
			check: func(t *testing.T, fl FixLocation) {
				assert.True(t, fl.Conflict)
				assert.False(t, fl.LocationConflict)
				assert.Contains(t, fl.ConflictReason, `"payments"`)
				assert.Contains(t, fl.ConflictReason, `"net"`)
				assert.Equal(t, OwnerSourceTag, fl.Winner.Source)
			},
		},
		{
			name: "tag agreeing with CODEOWNERS after normalisation is no conflict",
			a:    Asset{ID: "r", Tags: map[string]string{"team": "NET"}},
			ev:   OwnershipEvidence{DefinedIn: []Edge{definedIn("acme/infra", "high", "tf/vpc.tf")}, Repos: repos},
			check: func(t *testing.T, fl FixLocation) {
				assert.False(t, fl.Conflict)
				assert.Empty(t, fl.ConflictReason)
			},
		},
		{
			name: "several equal repos conflict and the winner is none",
			a:    Asset{ID: "r"},
			ev:   OwnershipEvidence{DefinedIn: []Edge{definedIn("acme/other", "low", ""), definedIn("acme/infra", "low", "")}, Repos: repos},
			check: func(t *testing.T, fl FixLocation) {
				assert.True(t, fl.Conflict)
				assert.True(t, fl.LocationConflict)
				assert.Contains(t, fl.LocationConflictReason, "2 repos")
				assert.Contains(t, fl.ConflictReason, "2 repos hold equal-strength")
				require.Len(t, fl.Repos, 2)
				assert.Equal(t, "acme/infra", fl.Repos[0].Repo, "ties order by repo id")
				assert.Equal(t, OwnerSourceNone, fl.Winner.Source)
			},
		},
		{
			name: "ownership and location conflicts remain distinct",
			a:    Asset{ID: "r", Tags: map[string]string{"team": "payments"}},
			ev:   OwnershipEvidence{DefinedIn: []Edge{definedIn("acme/other", "high", ""), definedIn("acme/infra", "high", "tf/vpc.tf")}, Repos: repos},
			check: func(t *testing.T, fl FixLocation) {
				assert.True(t, fl.LocationConflict)
				assert.Contains(t, fl.LocationConflictReason, "2 repos")
				assert.Contains(t, fl.OwnershipConflictReason, `"payments"`)
				assert.Contains(t, fl.OwnershipConflictReason, `"net"`)
			},
		},
		{
			name: "a stronger claim is not in conflict with a weaker one",
			a:    Asset{ID: "r"},
			ev:   OwnershipEvidence{DefinedIn: []Edge{definedIn("acme/other", "low", ""), definedIn("acme/infra", "high", "tf/a.tf")}, Repos: repos},
			check: func(t *testing.T, fl FixLocation) {
				assert.False(t, fl.Conflict)
				require.Len(t, fl.Repos, 2)
				assert.Equal(t, "acme/infra", fl.Repos[0].Repo)
			},
		},
		{
			name: "more than five candidates are truncated",
			a:    Asset{ID: "r"},
			ev:   many,
			check: func(t *testing.T, fl FixLocation) {
				assert.Len(t, fl.Repos, MaxFixRepoCandidates)
				assert.True(t, fl.Truncated)
				assert.True(t, fl.Conflict)
			},
		},
		{
			name: "no evidence is a known none, not a conflict",
			a:    Asset{ID: "r"},
			check: func(t *testing.T, fl FixLocation) {
				assert.True(t, fl.Known)
				assert.Empty(t, fl.Repos)
				assert.False(t, fl.Truncated)
				assert.Equal(t, OwnerSourceNone, fl.Winner.Source)
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tt.check(t, ResolveFixLocation(tt.a, tt.ev, nil))
		})
	}
}

func TestResolveFixLocationTerraformContext(t *testing.T) {
	e := definedIn("example/infra", "medium", "deploy.tf")
	e.Properties["address"] = "aws_security_group.db"
	e.Properties["module_path"] = "module.db"
	e.Properties["module_source"] = strings.Repeat("x", 500)
	fl := ResolveFixLocation(Asset{ID: "sg"}, OwnershipEvidence{DefinedIn: []Edge{e}}, nil)
	require.Len(t, fl.Repos, 1)
	assert.Equal(t, "aws_security_group.db", fl.Repos[0].Address)
	assert.Equal(t, "module.db", fl.Repos[0].ModulePath)
	assert.LessOrEqual(t, utf8.RuneCountInString(fl.Repos[0].ModuleSource), maxFixFieldRunes+1)
}

func TestServiceFixLocation(t *testing.T) {
	ctx := context.Background()
	fr := newFakeRepo()
	fr.assets["acme/infra"] = Asset{ID: "acme/infra", Type: "github_repo",
		Metadata: map[string]string{MetaCodeowners: "/tf/ @acme/net\n"}}
	fr.edges["vpc-1"] = []Edge{definedIn("acme/infra", "high", "tf/vpc.tf")}

	t.Run("fetches the defined_in repos' CODEOWNERS", func(t *testing.T) {
		fl, err := NewService(fr).FixLocation(ctx, Asset{ID: "vpc-1"}, nil)
		require.NoError(t, err)
		assert.True(t, fl.Known)
		require.Len(t, fl.Repos, 1)
		assert.Equal(t, "net", fl.Repos[0].Team)
	})
	t.Run("a tag does not skip the evidence read", func(t *testing.T) {
		fl, err := NewService(fr).FixLocation(ctx, Asset{ID: "vpc-1", Tags: map[string]string{"team": "x"}}, nil)
		require.NoError(t, err)
		assert.True(t, fl.Conflict)
	})
	t.Run("edge read failure is unknown, never empty candidates", func(t *testing.T) {
		svc := NewService(edgeErrRepo{fakeRepo: fr, edgesErr: errors.New("ch down")})
		fl, err := svc.FixLocation(ctx, Asset{ID: "vpc-1", Tags: map[string]string{"team": "x"}}, nil)
		require.Error(t, err)
		assert.False(t, fl.Known)
		assert.NotEmpty(t, fl.Reason)
		assert.NotContains(t, fl.Reason, "ch down")
		assert.Nil(t, fl.Winner)
		assert.Nil(t, fl.TagOwner)
	})
	t.Run("repo read failure is unknown", func(t *testing.T) {
		svc := NewService(edgeErrRepo{fakeRepo: fr, getErr: errors.New("ch down")})
		fl, err := svc.FixLocation(ctx, Asset{ID: "vpc-1"}, nil)
		require.Error(t, err)
		assert.False(t, fl.Known)
		assert.NotEmpty(t, fl.Reason)
	})
	t.Run("missing repo keeps the claim", func(t *testing.T) {
		svc := NewService(edgeErrRepo{fakeRepo: fr, getErr: ErrNotFound})
		fl, err := svc.FixLocation(ctx, Asset{ID: "vpc-1"}, nil)
		require.NoError(t, err)
		assert.True(t, fl.Known)
		assert.False(t, fl.Repos[0].InInventory)
	})
	t.Run("blank id is not found", func(t *testing.T) {
		fl, err := NewService(fr).FixLocation(ctx, Asset{}, nil)
		require.ErrorIs(t, err, ErrNotFound)
		assert.False(t, fl.Known)
	})
}

// An empty CODEOWNERS team says why it is empty: a file that was dropped or
// never read is unknown, not "no owner".
func TestResolveFixLocation_CodeownersState(t *testing.T) {
	tests := []struct {
		name string
		meta map[string]string
		want string
	}{
		{name: "rules match the path", meta: map[string]string{MetaCodeowners: "/tf/ @acme/net\n", MetaCodeownersFile: "present"}, want: CodeownersMatched},
		{name: "rules read, none covers the path", meta: map[string]string{MetaCodeowners: "/k8s/ @acme/k8s\n", MetaCodeownersFile: "present"}, want: CodeownersNoMatch},
		{name: "no file in the repo", meta: map[string]string{MetaCodeownersFile: "absent"}, want: CodeownersAbsent},
		{name: "file present but dropped (oversized or truncated)", meta: map[string]string{MetaCodeownersFile: "present"}, want: CodeownersUnknown},
		{name: "repo never read", meta: nil, want: CodeownersUnknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := Asset{ID: "acme/infra", Type: "github_repo", Metadata: tt.meta}
			fl := ResolveFixLocation(Asset{ID: "r"}, OwnershipEvidence{
				DefinedIn: []Edge{definedIn("acme/infra", "high", "tf/vpc.tf")},
				Repos:     map[string]Asset{repo.ID: repo},
			}, nil)
			require.Len(t, fl.Repos, 1)
			assert.Equal(t, tt.want, fl.Repos[0].Codeowners)
		})
	}
	fl := ResolveFixLocation(Asset{ID: "r"}, OwnershipEvidence{DefinedIn: []Edge{definedIn("acme/gone", "high", "x.tf")}}, nil)
	assert.Equal(t, CodeownersUnknown, fl.Repos[0].Codeowners, "a repo not in inventory is unknown")
}

// A weaker claim naming another team than the tag is context, not a conflict.
func TestResolveFixLocation_WeakerClaimIsNoConflict(t *testing.T) {
	strong := Asset{ID: "acme/live", Type: "github_repo", Metadata: map[string]string{MetaCodeownersFile: "absent"}}
	weak := Asset{ID: "acme/modules", Type: "github_repo", Metadata: map[string]string{MetaCodeowners: "* @acme/b\n"}}
	fl := ResolveFixLocation(Asset{ID: "r", Tags: map[string]string{"team": "a"}}, OwnershipEvidence{
		DefinedIn: []Edge{definedIn("acme/live", "high", "main.tf"), definedIn("acme/modules", "low", "vpc/main.tf")},
		Repos:     map[string]Asset{strong.ID: strong, weak.ID: weak},
	}, nil)
	assert.False(t, fl.Conflict, fl.ConflictReason)

	fl = ResolveFixLocation(Asset{ID: "r", Tags: map[string]string{"team": "a"}}, OwnershipEvidence{
		DefinedIn: []Edge{definedIn("acme/modules", "high", "vpc/main.tf")},
		Repos:     map[string]Asset{weak.ID: weak},
	}, nil)
	assert.True(t, fl.Conflict, "the strongest claim disagreeing with the tag is a conflict")
}

// A detection rule quoting a role's ARN is no place to fix the role: the
// mention's repo is no candidate, and its CODEOWNERS team never contradicts
// the tag.
func TestResolveFixLocation_MentionIsNoCandidateNorConflict(t *testing.T) {
	rules := Asset{ID: "acme/rules", Type: "github_repo", Metadata: map[string]string{MetaCodeowners: "* @acme/detection\n"}}
	fl := ResolveFixLocation(Asset{ID: "arn:aws:iam::111111111111:role/example", Tags: map[string]string{"team": "payments"}}, OwnershipEvidence{
		DefinedIn: []Edge{mention("acme/rules", "rules/example.yaml")},
		Repos:     map[string]Asset{rules.ID: rules},
	}, nil)
	assert.Empty(t, fl.Repos)
	assert.False(t, fl.Conflict, fl.ConflictReason)
	assert.Equal(t, OwnerSourceTag, fl.Winner.Source)
}

// Strings from repo content and tags are bounded.
func TestResolveFixLocation_ClipsLongFields(t *testing.T) {
	long := strings.Repeat("p", 5000)
	repo := Asset{ID: "acme/infra", Type: "github_repo", Metadata: map[string]string{MetaCodeowners: "* @acme/" + long + "\n"}}
	fl := ResolveFixLocation(Asset{ID: "r", Tags: map[string]string{"team": long}}, OwnershipEvidence{
		DefinedIn: []Edge{definedIn("acme/infra", "high", long+".tf")},
		Repos:     map[string]Asset{repo.ID: repo},
	}, nil)
	for _, v := range []string{fl.TagOwner.Value, fl.TagOwner.Team, fl.Repos[0].Path, fl.Repos[0].Team} {
		assert.LessOrEqual(t, utf8.RuneCountInString(v), maxFixFieldRunes+1)
	}
}

func TestCodeownersFor_CarriedForwardRulesAreUnknown(t *testing.T) {
	repo := Asset{ID: "acme/infra", Metadata: map[string]string{MetaCodeowners: "docs/ @acme/docs", MetaCodeownersFile: "present"}}
	state, _, _ := CodeownersFor(repo, "modules/net/main.tf")
	require.Equal(t, CodeownersNoMatch, state)

	repo.Metadata[MetaCodeownersFile] = CodeownersFileCarried
	for _, path := range []string{"modules/net/main.tf", "docs/a.md"} {
		state, team, pattern := CodeownersFor(repo, path)
		require.Equal(t, CodeownersUnknown, state, "last sweep's rules are not this sweep's: %s", path)
		require.Empty(t, team)
		require.Empty(t, pattern)
	}
}

// A CODEOWNERS owner written as an email stays contactable in the fix
// location (the codeowners team and the winner's contact), while the winner's
// team is the canonical key, and a tag naming the same person by handle is no
// conflict.
func TestResolveFixLocation_EmailOwnerStaysContactable(t *testing.T) {
	repo := Asset{ID: "org/infra", Type: "github_repo", Metadata: map[string]string{MetaCodeowners: "* Jane.Doe@example.com\n"}}
	ev := OwnershipEvidence{DefinedIn: []Edge{{DstID: repo.ID, EdgeType: EdgeTypeDefinedIn, Properties: map[string]string{"confidence": "high", "path": "main.tf"}}},
		Repos: map[string]Asset{repo.ID: repo}}
	fl := ResolveFixLocation(Asset{ID: "r", Tags: map[string]string{"owner": "jane.doe"}}, ev, nil)
	require.Len(t, fl.Repos, 1)
	assert.Equal(t, "jane.doe@example.com", fl.Repos[0].Team)
	assert.False(t, fl.Conflict, "the tag and CODEOWNERS name the same owner: %s", fl.ConflictReason)

	fl = ResolveFixLocation(Asset{ID: "r"}, ev, nil)
	assert.Equal(t, "jane.doe", fl.Winner.Team)
	assert.Equal(t, "jane.doe@example.com", fl.Winner.Contact)
}
