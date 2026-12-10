package iac

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseTFBackend(t *testing.T) {
	tf := []byte(`
terraform {
  backend "s3" {
    bucket = "my-state"
    key    = "prod/app.tfstate"
    region = "eu-west-1"
  }
}
`)
	got := ParseTFBackend(tf)
	assert.Equal(t, []S3Backend{{Bucket: "my-state", Key: "prod/app.tfstate"}}, got)
}

func TestParseTFBackend_NoBackend(t *testing.T) {
	tf := []byte(`
resource "aws_iam_role" "app" {
  name = "app"
}
`)
	got := ParseTFBackend(tf)
	assert.Empty(t, got)
}

func TestParseTFBackend_NonS3Ignored(t *testing.T) {
	tf := []byte(`
terraform {
  backend "gcs" {
    bucket = "my-state"
    prefix = "terraform/state"
  }
}
`)
	got := ParseTFBackend(tf)
	assert.Empty(t, got)
}

func TestParseTFResourceAddresses(t *testing.T) {
	tf := []byte(`
resource "aws_iam_role" "app" {
  name = "app"
}

resource "aws_s3_bucket" "data" {
  bucket = "data"
}
`)
	got := ParseTFResourceAddresses(tf)
	assert.Equal(t, []string{"aws_iam_role.app", "aws_s3_bucket.data"}, got)
}

func TestParseTFResourceAddresses_ExcludesDataBlocks(t *testing.T) {
	tf := []byte(`
data "aws_ami" "x" {
  most_recent = true
}

resource "aws_iam_role" "app" {}
`)
	got := ParseTFResourceAddresses(tf)
	assert.Equal(t, []string{"aws_iam_role.app"}, got)
}

func TestParseTFState(t *testing.T) {
	state := []byte(`{
  "version": 4,
  "resources": [
    {
      "mode": "managed",
      "type": "aws_iam_role",
      "name": "app",
      "instances": [
        {
          "attributes": {
            "arn": "arn:aws:iam::123456789012:role/app",
            "id": "app",
            "assume_role_policy": "...secret-policy-document...",
            "some_password": "hunter2"
          }
        }
      ]
    },
    {
      "mode": "data",
      "type": "aws_ami",
      "name": "x",
      "instances": [
        {
          "attributes": {
            "arn": "arn:aws:ec2:us-east-1::image/ami-123",
            "id": "ami-123"
          }
        }
      ]
    }
  ]
}`)
	got, err := ParseTFState(state)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, StateResource{
		Address: "aws_iam_role.app",
		ARN:     "arn:aws:iam::123456789012:role/app",
		ID:      "app",
	}, got[0])
}

// TestParseTFState_DropsNonIdentifierAttributes is the hard secrets-safety
// guarantee: tfstate attributes routinely contain plaintext secrets
// (passwords, keys, tokens). ParseTFState must extract ONLY arn+id — the
// narrow decode struct must make it structurally impossible for any other
// attribute value to reach the returned []StateResource. This test proves
// it by asserting a planted secret string is absent from the JSON-marshaled
// output, not just "not asserted on".
func TestParseTFState_DropsNonIdentifierAttributes(t *testing.T) {
	const planted = "PLANTED-VALUE-MUST-NOT-LEAK"
	state := []byte(`{
  "resources": [
    {
      "mode": "managed",
      "type": "aws_db_instance",
      "name": "primary",
      "instances": [
        {
          "attributes": {
            "arn": "arn:aws:rds:us-east-1:123456789012:db:primary",
            "id": "primary",
            "master_password": "` + planted + `",
            "endpoint": "primary.abc123.us-east-1.rds.amazonaws.com"
          }
        }
      ]
    }
  ]
}`)
	got, err := ParseTFState(state)
	require.NoError(t, err)
	require.Len(t, got, 1)

	out, err := json.Marshal(got)
	require.NoError(t, err)
	assert.False(t, strings.Contains(string(out), planted), "secret leaked into ParseTFState output: %s", out)
}

// A state object that is not JSON (truncated, HTML error page, wrong object) is
// an error, not an empty state: an empty result would read as "this repo's
// Terraform manages nothing".
func TestParseTFState_MalformedIsAnError(t *testing.T) {
	for _, in := range []string{`{"resources": [`, `<html>denied</html>`, ``} {
		got, err := ParseTFState([]byte(in))
		require.Error(t, err, "%q", in)
		assert.Nil(t, got)
	}
}

func TestParseTFState_NoResources(t *testing.T) {
	got, err := ParseTFState([]byte(`{"resources": []}`))
	require.NoError(t, err)
	assert.Empty(t, got)
}

func TestParseTFState_MultipleInstances(t *testing.T) {
	state := []byte(`{
  "resources": [
    {
      "mode": "managed",
      "type": "aws_iam_role",
      "name": "app",
      "instances": [
        {"attributes": {"arn": "arn:1", "id": "app-0"}},
        {"attributes": {"arn": "arn:2", "id": "app-1"}}
      ]
    }
  ]
}`)
	got, err := ParseTFState(state)
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, "app-0", got[0].ID)
	assert.Equal(t, "app-1", got[1].ID)
}

// The block address is shared by every module and count/for_each instance of
// the block; the state address tells them apart.
func TestParseTFState_InstanceAddressesAreUniqueWithinAState(t *testing.T) {
	state := []byte(`{
  "resources": [
    {"mode": "managed", "type": "aws_iam_role", "name": "app",
     "instances": [{"attributes": {"arn": "arn:root"}}]},
    {"module": "module.worker", "mode": "managed", "type": "aws_iam_role", "name": "app",
     "instances": [
       {"index_key": 0, "attributes": {"arn": "arn:worker-0"}},
       {"index_key": 1, "attributes": {"arn": "arn:worker-1"}}]},
    {"module": "module.region[\"eu\"].module.db", "mode": "managed", "type": "aws_iam_role", "name": "app",
     "instances": [
       {"index_key": "blue", "attributes": {"arn": "arn:blue"}},
       {"index_key": "blue", "deposed": "a1b2c3d4", "attributes": {"arn": "arn:blue-old"}}]}
  ]
}`)

	got, err := ParseTFState(state)
	require.NoError(t, err)

	byAddress := map[string]string{}
	for _, r := range got {
		assert.Equal(t, "aws_iam_role.app", r.Address)
		byAddress[r.StateAddress()] = r.ARN
	}
	assert.Equal(t, map[string]string{
		"aws_iam_role.app":                                                          "arn:root",
		"module.worker.aws_iam_role.app[0]":                                         "arn:worker-0",
		"module.worker.aws_iam_role.app[1]":                                         "arn:worker-1",
		`module.region["eu"].module.db.aws_iam_role.app["blue"]`:                    "arn:blue",
		`module.region["eu"].module.db.aws_iam_role.app["blue"] (deposed a1b2c3d4)`: "arn:blue-old",
	}, byAddress)
}

// An index_key that is neither a count index nor a for_each key is not a
// state file this parser understands, and must not be read as some instance.
func TestParseTFState_UnreadableIndexKeyIsAnError(t *testing.T) {
	got, err := ParseTFState([]byte(`{"resources":[{"mode":"managed","type":"aws_iam_role","name":"app","instances":[{"index_key":{"a":1},"attributes":{"arn":"arn:x"}}]}]}`))
	require.Error(t, err)
	assert.Nil(t, got)
}

// Terraform puts a random_string's or random_id's generated value in its id.
// Only types whose id is a cloud identifier keep it.
func TestParseTFState_DropsNonJoinableTypeIDs(t *testing.T) {
	state := []byte(`{
  "resources": [
    {"mode": "managed", "type": "random_string", "name": "db",
     "instances": [{"attributes": {"id": "Zq8pLx2mW9", "result": "Zq8pLx2mW9"}}]},
    {"mode": "managed", "type": "random_id", "name": "suffix",
     "instances": [{"attributes": {"id": "c2VjcmV0", "hex": "736563726574"}}]},
    {"mode": "managed", "type": "tls_private_key", "name": "deploy",
     "instances": [{"attributes": {"id": "0f3a9c", "arn": "not-an-arn"}}]},
    {"mode": "managed", "type": "aws_lambda_function", "name": "api",
     "instances": [{"attributes": {"id": "api", "arn": "arn:aws:lambda:us-east-1:123456789012:function:api"}}]}
  ]
}`)
	got, err := ParseTFState(state)
	require.NoError(t, err)
	assert.Equal(t, []StateResource{
		{Address: "random_string.db"},
		{Address: "random_id.suffix"},
		{Address: "tls_private_key.deploy"},
		{Address: "aws_lambda_function.api", ID: "api", ARN: "arn:aws:lambda:us-east-1:123456789012:function:api"},
	}, got)
}
