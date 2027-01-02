package github

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/riverqueue/river"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/codefix"
	"github.com/vulngraph/vulngraph/internal/app/correlate"
	"github.com/vulngraph/vulngraph/internal/app/note"
	"github.com/vulngraph/vulngraph/internal/jobs"
)

type tfE2EAssets struct {
	items map[string]asset.Asset
	fix   asset.FixLocation
}

func (a *tfE2EAssets) GetInventory(_ context.Context, id string) (asset.Asset, error) {
	v, ok := a.items[id]
	if !ok {
		return asset.Asset{}, asset.ErrNotFound
	}
	return v, nil
}
func (a *tfE2EAssets) FixLocation(context.Context, asset.Asset, []string) (asset.FixLocation, error) {
	return a.fix, nil
}
func (a *tfE2EAssets) BlastCorrelated(context.Context, string) error { return nil }

type tfE2EClaims struct {
	claim note.Note
	check *note.AnchorCheck
}

func (s *tfE2EClaims) ClaimsToRecheck(_ context.Context, _ time.Time, _ int) ([]note.Note, error) {
	if s.check != nil {
		return nil, nil
	}
	return []note.Note{s.claim}, nil
}
func (s *tfE2EClaims) Checks(context.Context, []string) (map[string]note.AnchorCheck, error) {
	return nil, nil
}
func (s *tfE2EClaims) SaveCheck(_ context.Context, c note.AnchorCheck) error {
	s.check = &c
	return nil
}
func (s *tfE2EClaims) RecordOutcome(context.Context, note.Note, time.Time) error { return nil }
func (s *tfE2EClaims) KnowledgeFor(_ context.Context, _, _ string, _ []note.RepoCandidate) (*note.Knowledge, error) {
	if s.check == nil {
		return nil, nil
	}
	return &note.Knowledge{Known: true, Claims: []note.KnowledgeItem{{Relation: s.claim.Relation, Value: s.claim.Value, Use: note.Use(s.claim, s.check, time.Now(), note.CheckFreshWithin)}}}, nil
}

type tfE2EHost struct{}

func (tfE2EHost) SoleConnector(context.Context, string) error { return nil }

func TestTerraformFixPipeline(t *testing.T) {
	const repository = "example/infra"
	for _, typ := range []struct{ tf, live, id string }{{"aws_s3_bucket", "s3_bucket", "bucket-test"}, {"aws_security_group", "security_group", "sg-test"}} {
		t.Run(typ.live, func(t *testing.T) {
			for _, ambiguous := range []bool{false, true} {
				t.Run(fmt.Sprintf("ambiguous=%v", ambiguous), func(t *testing.T) {
					now := time.Now()
					files := map[string]string{"backend.tf": "terraform {\n backend \"s3\" {\n bucket = \"state-bucket\"\n key = \"state\"\n }\n}", "infra/main.tf": fmt.Sprintf("resource %q \"app\" {}", typ.tf)}
					if ambiguous {
						files["infra/other.tf"] = files["infra/main.tf"]
					}
					state := fmt.Sprintf(`{"resources":[{"mode":"managed","type":%q,"name":"app","instances":[{"attributes":{"id":%q,"arn":"arn:aws:example:region:000:resource/test"}}]}]}`, typ.tf, typ.id)
					reader := &fakeTFStateReader{data: map[string][]byte{"state-bucket/state": []byte(state)}}
					rows, _, _ := tfStateFromInputs(context.Background(), []repo{{FullName: repository, DefaultBranch: "main"}}, func(repo) tfStateInputs { return parseTFStateInputs(files) }, reader, nil, fakeConn("test", true, nil), "test")
					require.Len(t, rows, 1)
					live := asset.Asset{ID: typ.id, Type: typ.live, LastSeen: now, Tags: map[string]string{"team": "other"}}
					repoAsset := asset.Asset{ID: repository, Type: "github_repo", LastSeen: now, Metadata: map[string]string{asset.MetaCodeowners: "* @example/platform\n", "default_branch": "main"}}
					edges := correlate.TFOwnership{}.Correlate(correlate.NewGraph(append(rows, live)))
					require.Len(t, edges, 1)
					fl := asset.ResolveFixLocation(live, asset.OwnershipEvidence{DefinedIn: edges, Repos: map[string]asset.Asset{repository: repoAsset}}, nil)
					a := &tfE2EAssets{items: map[string]asset.Asset{typ.id: live, repository: repoAsset}, fix: fl}
					claims := &tfE2EClaims{}
					svc := codefix.NewService(nil, a, nil, claims, nil, nil, nil).WithRepoHosts(tfE2EHost{})
					p, err := svc.Plan(context.Background(), codefix.Subject{AssetID: typ.id})
					require.NoError(t, err)
					if !ambiguous {
						require.False(t, p.Abstain, p.Reason)
						require.Equal(t, "infra/main.tf", p.Target.Path)
						require.NotEmpty(t, p.OwnershipConflict)
						return
					}
					require.True(t, p.Abstain)
					require.Equal(t, []string{"fix_location_path"}, p.MissingContext)
					require.Equal(t, typ.tf+".app", p.Sources[0].Address)
					require.Equal(t, repository, p.Sources[0].Repo)
					value, _ := json.Marshal(map[string]string{"repo": repository, "path": "infra/main.tf"})
					claims.claim = note.Note{ID: "claim", SubjectKind: note.SubjectAsset, SubjectID: typ.id, Relation: note.RelationDeploysFrom, Status: note.StatusConfirmed, Value: value, ExpiresAt: now.Add(time.Hour), VerifyBy: now.Add(time.Hour)}
					worker := jobs.NewNoteClaimRecheckWorker(claims, a, nil, nil, nil, 1)
					require.NoError(t, worker.Work(context.Background(), &river.Job[jobs.NoteClaimRecheckArgs]{}))
					require.Equal(t, note.CheckUnobserved, claims.check.State)
					require.Equal(t, note.UseAnswer, note.Use(claims.claim, claims.check, time.Now(), note.CheckFreshWithin))
					p, err = svc.Plan(context.Background(), codefix.Subject{AssetID: typ.id})
					require.NoError(t, err)
					require.False(t, p.Abstain, p.Reason)
					require.Equal(t, codefix.Target{Repo: repository, Path: "infra/main.tf", Source: codefix.SourceDeclared}, p.Target)
				})
			}
		})
	}
}
