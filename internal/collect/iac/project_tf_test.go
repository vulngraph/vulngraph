package iac

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestProjectDeclaredTF(t *testing.T) {
	now := time.Date(2026, 7, 18, 0, 0, 0, 0, time.UTC)

	t.Run("resource with arn gets target_arn and account_id", func(t *testing.T) {
		resources := []StateResource{
			{Address: "aws_iam_role.app", State: "state-bucket/app.tfstate", ARN: "arn:aws:iam::123456789012:role/app"},
		}
		assets := ProjectDeclaredTF(resources, "org/repo", now)
		require.Len(t, assets, 1)
		a := assets[0]
		assert.Equal(t, "declared_tf_resource", a.Type)
		assert.Equal(t, "org/repo", a.Metadata["repo"])
		assert.Equal(t, "aws_iam_role.app", a.Metadata["address"])
		assert.Equal(t, "arn:aws:iam::123456789012:role/app", a.Metadata["target_arn"])
		assert.Equal(t, "123456789012", a.Metadata["account_id"])
		assert.NotContains(t, a.Metadata, "target_id")
		assert.Equal(t, "declared_tf_resource:org/repo:state-bucket/app.tfstate:aws_iam_role.app", a.ID)
		assert.Equal(t, "state-bucket/app.tfstate", a.Metadata["state"])
		assert.Equal(t, "aws_iam_role.app", a.Metadata["state_address"])
	})

	// Every one of these is the block `resource "aws_iam_role" "app"`, and each
	// is a different role. Keyed on the block address alone they were one row.
	t.Run("instances sharing a block address keep their own row and target", func(t *testing.T) {
		resources := []StateResource{
			{Address: "aws_iam_role.app", State: "tf/envs/dev.tfstate", ARN: "arn:aws:iam::111111111111:role/app"},
			{Address: "aws_iam_role.app", State: "tf/envs/prod.tfstate", ARN: "arn:aws:iam::222222222222:role/app"},
			{Address: "aws_iam_role.app", State: "tf/envs/prod.tfstate", Module: "module.worker", ARN: "arn:aws:iam::222222222222:role/worker"},
			{Address: "aws_iam_role.app", State: "tf/envs/prod.tfstate", Module: `module.region["eu"]`, Index: "[0]", ARN: "arn:aws:iam::222222222222:role/eu-0"},
			{Address: "aws_iam_role.app", State: "tf/envs/prod.tfstate", Module: `module.region["eu"]`, Index: "[1]", ARN: "arn:aws:iam::222222222222:role/eu-1"},
			{Address: "aws_iam_role.app", State: "tf/envs/prod.tfstate", Module: "module.fleet", Index: `["blue"]`, ARN: "arn:aws:iam::222222222222:role/blue"},
		}

		assets := ProjectDeclaredTF(resources, "org/infra", now)

		require.Len(t, assets, len(resources))
		ids, targets := map[string]bool{}, map[string]bool{}
		for _, a := range assets {
			ids[a.ID] = true
			targets[a.Metadata["target_arn"]] = true
			assert.Equal(t, "aws_iam_role.app", a.Metadata["address"], "the block address stays the attribution key")
		}
		assert.Len(t, ids, len(resources), "one row per instance")
		assert.Len(t, targets, len(resources), "and one ownership target per instance")
		assert.Contains(t, ids, "declared_tf_resource:org/infra:tf/envs/dev.tfstate:aws_iam_role.app")
		assert.Contains(t, ids, `declared_tf_resource:org/infra:tf/envs/prod.tfstate:module.region["eu"].aws_iam_role.app[1]`)
		assert.Contains(t, ids, `declared_tf_resource:org/infra:tf/envs/prod.tfstate:module.fleet.aws_iam_role.app["blue"]`)
	})

	t.Run("resource with only id gets target_id, no account_id", func(t *testing.T) {
		resources := []StateResource{
			{Address: "aws_s3_bucket.data", ID: "my-bucket"},
		}
		assets := ProjectDeclaredTF(resources, "org/repo", now)
		require.Len(t, assets, 1)
		a := assets[0]
		assert.Equal(t, "my-bucket", a.Metadata["target_id"])
		assert.NotContains(t, a.Metadata, "target_arn")
		assert.NotContains(t, a.Metadata, "account_id")
	})

	t.Run("resource with neither arn nor id is dropped", func(t *testing.T) {
		resources := []StateResource{{Address: "aws_iam_role.orphan"}}
		assets := ProjectDeclaredTF(resources, "org/repo", now)
		assert.Empty(t, assets)
	})
}

// A generated value in a non-identifier type's id must never reach a stored
// asset, whichever metadata key it might land under.
func TestProjectDeclaredTF_GeneratedIDNeverStored(t *testing.T) {
	const planted = "PLANTED-GENERATED-VALUE"
	state := []byte(`{"resources": [
    {"mode": "managed", "type": "random_string", "name": "pw",
     "instances": [{"attributes": {"id": "` + planted + `", "result": "` + planted + `"}}]},
    {"mode": "managed", "type": "random_id", "name": "key",
     "instances": [{"attributes": {"id": "` + planted + `"}}]},
    {"mode": "managed", "type": "aws_iam_role", "name": "app",
     "instances": [{"attributes": {"id": "app", "arn": "arn:aws:iam::123456789012:role/app"}}]}
  ]}`)
	resources, err := ParseTFState(state)
	require.NoError(t, err)

	assets := ProjectDeclaredTF(resources, "org/repo", time.Now())

	require.Len(t, assets, 1, "the random_* instances have nothing to join on")
	for _, a := range assets {
		assert.NotContains(t, a.ID, planted)
		assert.NotContains(t, a.Name, planted)
		for k, v := range a.Metadata {
			assert.NotContains(t, v, planted, "metadata %q", k)
		}
	}
}

func TestProjectDeclaredTF_ModuleProperties(t *testing.T) {
	now := time.Now()
	assets := ProjectDeclaredTF([]StateResource{
		{Address: "aws_s3_bucket.b", Module: "module.net", ID: "b", ModuleSource: "registry/x/aws", ModuleRef: "1.0.0"},
		{Address: "aws_s3_bucket.c", Module: "module.vpc", ID: "c"},
		{Address: "aws_s3_bucket.d", ID: "d"},
	}, "org/repo", now)
	require.Len(t, assets, 3)
	assert.Equal(t, "module.net", assets[0].Metadata["module_path"])
	assert.Equal(t, "registry/x/aws", assets[0].Metadata["module_source"])
	assert.Equal(t, "1.0.0", assets[0].Metadata["module_ref"])
	assert.Equal(t, "module.vpc", assets[1].Metadata["module_path"])
	assert.NotContains(t, assets[1].Metadata, "module_source")
	assert.NotContains(t, assets[2].Metadata, "module_path")
}
