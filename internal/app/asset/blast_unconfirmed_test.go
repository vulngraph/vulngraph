package asset

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// unconfirmedService is an ECS service whose latest sweep re-read img-new
// only: its runs_image edge to img-old is an earlier deployment's, or the
// unresolved container's. svc-full re-read its whole image set.
func unconfirmedService() *fakeRepo {
	repo := newFakeRepo()
	repo.assets["svc"] = Asset{ID: "svc", Type: "ecs_service", Provider: ProviderAWS,
		Metadata: map[string]string{graphschema.RunningImageIDsKey: "img-new"}}
	repo.assets["svc-full"] = Asset{ID: "svc-full", Type: "ecs_service", Provider: ProviderAWS}
	for _, id := range []string{"img-new", "img-old"} {
		repo.assets[id] = Asset{ID: id, Type: "container_image", Provider: ProviderAWS}
	}
	edge := func(src, dst string) Edge {
		return Edge{SrcID: src, SrcType: "ecs_service", DstID: dst, DstType: "container_image", EdgeType: "runs_image"}
	}
	repo.edges["svc"] = []Edge{edge("svc", "img-new"), edge("svc", "img-old")}
	repo.edges["svc-full"] = []Edge{edge("svc-full", "img-new")}
	return repo
}

func reachedIDs(br BlastRadius) []string {
	var ids []string
	for _, a := range br.Reachable() {
		ids = append(ids, a.ID)
	}
	return ids
}

// The ClickHouse fallback walk does not count an ECS service's unconfirmed
// runs_image edge as reach, as the graph engine does not, and says its count
// is a floor for that reason: the two walks give one answer.
func TestBlastRadius_UnconfirmedImagesAreNotCounted(t *testing.T) {
	svc := NewService(unconfirmedService())

	br, err := svc.BlastRadius(t.Context(), "svc", 0)
	require.NoError(t, err)
	assert.Equal(t, []string{"img-new"}, reachedIDs(br), "an image only an earlier deployment linked is not reach")
	assert.Equal(t, graphschema.BlastUnconfirmedNote, br.LowerBound)

	br, err = svc.BlastRadius(t.Context(), "svc-full", 0)
	require.NoError(t, err)
	assert.Equal(t, []string{"img-new"}, reachedIDs(br))
	assert.Empty(t, br.LowerBound, "a complete image set is a measurement")

	counts, err := svc.BlastRadiusAccounts(t.Context(), "svc", 0)
	require.NoError(t, err)
	assert.Equal(t, 1, counts.Total, "the account counts walk the same edges")
	assert.Equal(t, graphschema.BlastUnconfirmedNote, counts.LowerBound)
}

// A walk holding both an AWS identity and a workload whose images were not
// all re-read names both reasons: the identity note used to shadow the
// unconfirmed one, so the floor read as an identity gap alone.
func TestBlastRadius_IdentityNoteDoesNotHideUnconfirmedImages(t *testing.T) {
	repo := unconfirmedService()
	repo.assets["task-role"] = Asset{ID: "task-role", Type: "iam_role", Provider: ProviderAWS}
	repo.edges["svc"] = append(repo.edges["svc"],
		Edge{SrcID: "svc", SrcType: "ecs_service", DstID: "task-role", DstType: "iam_role", EdgeType: "executes_as"})
	br, err := NewService(repo).BlastRadius(t.Context(), "svc", 0)
	require.NoError(t, err)
	assert.Contains(t, br.LowerBound, graphschema.BlastLowerBoundNote)
	assert.Contains(t, br.LowerBound, graphschema.BlastUnconfirmedNote)
	assert.NotContains(t, reachedIDs(br), "img-old")
}

// Every reader that recomputes a walk's floor from its assets (the engine
// walk's radius, a workload's pods) names each reason it holds: the identity
// note never hides a workload's unconfirmed images.
func TestBlastLowerBoundOf_NamesEveryReason(t *testing.T) {
	svc := Asset{ID: "svc", Type: "ecs_service", Metadata: map[string]string{graphschema.RunningImageIDsKey: "img-new"}}
	role := Asset{ID: "role", Type: "iam_role"}
	wf := Asset{ID: "wf", Type: "github_workflow", Metadata: map[string]string{graphschema.WorkflowSelfHostedJobsKey: `["build"]`}}
	assert.Equal(t, graphschema.BlastUnconfirmedNote, BlastLowerBoundOf([]Asset{svc}))
	assert.Equal(t, graphschema.BlastLowerBoundJoin(graphschema.BlastLowerBoundNote, graphschema.BlastUnconfirmedNote),
		BlastLowerBoundOf([]Asset{svc, role, role}), "the unconfirmed note comes last, whatever the walk order")
	// Sorted, as the engine sorts them: the order the walk met them in never
	// changes the reason.
	both := BlastLowerBoundOf([]Asset{wf, role})
	assert.Equal(t, both, BlastLowerBoundOf([]Asset{role, wf}))
	assert.Equal(t, graphschema.BlastLowerBoundJoin(graphschema.BlastWorkflowRunnerNote, graphschema.BlastLowerBoundNote), both)
	assert.Empty(t, BlastLowerBoundOf([]Asset{{ID: "i", Type: "ec2_instance"}}))
}

// A failed read of a source's image set is unmeasured, never a walk that
// counts an earlier deployment's image as reach.
func TestBlastRadius_UnreadImageSetFailsTheWalk(t *testing.T) {
	repo := unconfirmedService()
	repo.byIDsErr = assert.AnError
	_, err := NewService(repo).walkBlastRadius(t.Context(), "svc", 1, DirAttack)
	require.ErrorIs(t, err, assert.AnError)
}

// A GitHub workflow with a job on a self-hosted runner reaches that runner's
// host, network and credentials, which the graph holds no node for, so a walk
// that reaches nothing else is a floor, never "reaches no other asset"; so is
// one whose runners were not read. A workflow whose every job runs on a
// GitHub-hosted runner is a measurement. The account counts say the same.
func TestBlastRadius_WorkflowIsALowerBound(t *testing.T) {
	for name, tc := range map[string]struct {
		meta map[string]string
		want string
	}{
		"self-hosted":        {map[string]string{graphschema.WorkflowSelfHostedJobsKey: `["build"]`}, graphschema.BlastWorkflowRunnerNote},
		"runners not read":   {map[string]string{}, graphschema.BlastWorkflowRunnerNote},
		"GitHub-hosted only": {map[string]string{graphschema.WorkflowSelfHostedJobsKey: "[]"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			repo := newFakeRepo()
			repo.assets["wf"] = Asset{ID: "wf", Type: "github_workflow", Provider: ProviderGitHub, Metadata: tc.meta}
			repo.assets["repo"] = Asset{ID: "repo", Type: "github_repo", Provider: ProviderGitHub}
			repo.edges["wf"] = []Edge{{SrcID: "wf", SrcType: "github_workflow", DstID: "tok", DstType: "github_app_token_scope", EdgeType: "github_workflow_token"}}
			repo.assets["tok"] = Asset{ID: "tok", Type: "github_app_token_scope", Provider: ProviderGitHub}
			svc := NewService(repo)
			br, err := svc.BlastRadius(t.Context(), "wf", 0)
			require.NoError(t, err)
			assert.Equal(t, tc.want, br.LowerBound)
			counts, err := svc.BlastRadiusAccounts(t.Context(), "wf", 0)
			require.NoError(t, err)
			assert.Equal(t, tc.want, counts.LowerBound, "the account counts read the workflow's runners too")
		})
	}
}
