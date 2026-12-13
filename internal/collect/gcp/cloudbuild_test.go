package gcp

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	cloudbuild "google.golang.org/api/cloudbuild/v1"
)

type fakeBuild struct{ triggers []buildTrigger }

func (f fakeBuild) ListTriggers(context.Context, string) ([]buildTrigger, error) {
	return f.triggers, nil
}

func TestCollectCloudBuild_NamesAndFingerprintsOnly(t *testing.T) {
	token := "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"
	got, err := collectCloudBuild(context.Background(), fakeBuild{triggers: []buildTrigger{
		{ID: "t1", Name: "leaky", Env: map[string]string{"DB_PASSWORD": "hunter2hunter2", "REGION": "eu"}, Text: "curl -H 'Authorization: " + token + "'"},
		{ID: "t2", Name: "clean", Env: map[string]string{"REGION": "eu"}},
		{Name: "no id"},
	}}, "proj", time.Now())
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, "DB_PASSWORD", got[0].Metadata["plaintext_secret_env"])
	assert.Contains(t, got[0].Metadata["config_secrets"], "github-token:")
	for _, v := range got[0].Metadata {
		assert.NotContains(t, v, token)
		assert.NotContains(t, v, "hunter2hunter2")
	}
	assert.Equal(t, "", got[1].Metadata["plaintext_secret_env"])
	assert.Equal(t, "", got[1].Metadata["config_secrets"])
}

func TestTriggerView_ReadsStepsAndSubstitutions(t *testing.T) {
	v := triggerView(&cloudbuild.BuildTrigger{
		Id: "t", Substitutions: map[string]string{"_API_TOKEN": "abcdefghijkl"},
		Build: &cloudbuild.Build{Steps: []*cloudbuild.BuildStep{nil, {Env: []string{"SECRET_KEY=zzzzzzzzzz"}, Args: []string{"-c", "echo hi"}}}},
	})
	assert.Equal(t, "abcdefghijkl", v.Env["_API_TOKEN"])
	assert.Equal(t, "zzzzzzzzzz", v.Env["SECRET_KEY"])
	assert.Contains(t, v.Text, "echo hi")
}
