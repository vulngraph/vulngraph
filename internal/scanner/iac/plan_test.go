package iac

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const samplePlan = `{
  "format_version": "1.2",
  "resource_changes": [
    {"address": "aws_db_instance.db", "mode": "managed", "type": "aws_db_instance", "name": "db",
     "change": {"actions": ["create"],
       "after": {"publicly_accessible": true, "storage_encrypted": false, "password": "hunter2", "engine": "postgres"},
       "after_unknown": {"endpoint": true, "kms_key_id": true},
       "after_sensitive": {"password": true}}},
    {"address": "module.net.aws_security_group.web[0]", "module_address": "module.net", "mode": "managed",
     "type": "aws_security_group", "name": "web", "index": 0,
     "change": {"actions": ["update"],
       "after": {"name": "web", "ingress": [{"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"], "ipv6_cidr_blocks": [], "prefix_list_ids": [], "security_groups": [], "self": false, "description": ""}], "egress": []},
       "after_unknown": {"id": true, "ingress": [{}], "egress": []},
       "after_sensitive": {}}},
    {"address": "aws_ebs_volume.gone", "mode": "managed", "type": "aws_ebs_volume", "name": "gone",
     "change": {"actions": ["delete"], "after": null}},
    {"address": "aws_ebs_volume.v", "mode": "managed", "type": "aws_ebs_volume", "name": "v",
     "change": {"actions": ["create"], "after": {"encrypted": null}, "after_unknown": {"encrypted": true}}},
    {"address": "random_password.p", "mode": "managed", "type": "random_password", "name": "p",
     "change": {"actions": ["create"], "after": {"result": "s3cret"}, "after_sensitive": {"result": true}}}
  ],
  "configuration": {"root_module": {"resources": [], "module_calls": {}}}
}`

func TestParsePlan_ResolvedValuesUnknownsAndSecrets(t *testing.T) {
	rs, err := ParsePlan(strings.NewReader(samplePlan))
	require.NoError(t, err)
	by := map[string]Resource{}
	for _, r := range rs {
		by[r.ResourceKey()] = r
	}
	require.NotContains(t, by, "aws_ebs_volume.gone", "a deleted resource is not declared")
	require.NotContains(t, by, "random_password.p", "a provider no translator reads is never decoded")

	db := by["aws_db_instance.db"]
	require.True(t, db.Attrs["publicly_accessible"].Bool)
	require.True(t, db.Unknown["password"])
	require.NotContains(t, db.Attrs, "password", "a sensitive value is never kept")
	require.True(t, db.Unknown["kms_key_id"])

	require.True(t, by["aws_ebs_volume.v"].Unknown["encrypted"], "known after apply is unknown, not unset")

	sg, ok := by["module.net.aws_security_group.web[0]"]
	require.True(t, ok)
	ingress, _ := sg.BlocksOf("ingress")
	require.Len(t, ingress, 1)
	require.Equal(t, []string{"0.0.0.0/0"}, ingress[0].Attrs["cidr_blocks"].List)
}

// A plan meets the same live checks a .tf file does, under the plan address.
func TestParsePlan_FeedsTheLiveChecks(t *testing.T) {
	rs, err := ParsePlan(strings.NewReader(samplePlan))
	require.NoError(t, err)
	got := map[string]bool{}
	for _, is := range EvaluatePosture(Translate(rs)).Issues {
		got[is.Resource+" "+is.RuleID] = true
	}
	require.True(t, got["aws_db_instance.db aws-rds-publicly-accessible"])
	require.True(t, got["aws_db_instance.db aws-rds-not-encrypted"])
	require.True(t, got["module.net.aws_security_group.web[0] aws-security-group-world-open-admin-port"])
	require.False(t, got["aws_ebs_volume.v aws-ebs-unencrypted"])
}

// A reference in the configuration attaches a split resource to its parent.
func TestParsePlan_ConfigurationReferences(t *testing.T) {
	plan := `{"format_version": "1.2",
  "resource_changes": [
    {"mode": "managed", "type": "aws_s3_bucket", "name": "b", "change": {"actions": ["create"], "after": {"bucket_prefix": "x"}, "after_unknown": {"bucket": true, "id": true}}},
    {"mode": "managed", "type": "aws_s3_bucket_versioning", "name": "v", "change": {"actions": ["create"],
      "after": {"versioning_configuration": [{"status": "Enabled", "mfa_delete": "Disabled"}]}, "after_unknown": {"bucket": true}}}
  ],
  "configuration": {"root_module": {"resources": [
    {"address": "aws_s3_bucket_versioning.v", "expressions": {"bucket": {"references": ["aws_s3_bucket.b.id", "aws_s3_bucket.b"]}}}
  ]}}}`
	rs, err := ParsePlan(strings.NewReader(plan))
	require.NoError(t, err)
	for _, r := range rs {
		if r.Type == "aws_s3_bucket_versioning" {
			require.Equal(t, "aws_s3_bucket.b", r.Refs["bucket"])
		}
	}
	got := map[string]Outcome{}
	for _, d := range Translate(rs) {
		for _, c := range registry().All() {
			if c.AppliesTo(d.Asset) {
				got[c.ID] = outcome(c, translators[d.Resource.Type], d.unknownChecks, d.Asset)
			}
		}
	}
	require.Equal(t, OutcomeClean, got["aws-s3-no-versioning"])
}

func TestParsePlan_RejectsWhatIsNotAPlan(t *testing.T) {
	for _, body := range []string{`not json`, `{}`, `[1,2]`} {
		_, err := ParsePlan(strings.NewReader(body))
		require.True(t, errors.Is(err, ErrInvalidPlan), body)
	}
}

func FuzzParsePlan(f *testing.F) {
	f.Add(samplePlan)
	f.Add(`{"format_version":"1","resource_changes":[{"mode":"managed","type":"aws_s3_bucket","change":{"actions":["create"],"after":{"a":[[[[[[[[[[1]]]]]]]]]]}}}]}`)
	f.Fuzz(func(t *testing.T, body string) {
		_, _ = ParsePlan(strings.NewReader(body))
	})
}

// A value marked sensitive anywhere inside an attribute leaves the whole
// attribute unknown and unread; a wholly sensitive resource leaves everything
// unknown; a type no translator reads is never decoded.
func TestParsePlan_SensitiveAtAnyDepth(t *testing.T) {
	body := `{"format_version":"1.2","resource_changes":[
 {"mode":"managed","type":"aws_lambda_function","name":"f","change":{"actions":["create"],
  "after":{"runtime":"python3.12","environment":[{"variables":{"DB_PASSWORD":"x","MODE":"prod"}}]},
  "after_sensitive":{"environment":[{"variables":{"DB_PASSWORD":true}}]}}},
 {"mode":"managed","type":"aws_ebs_volume","name":"v","change":{"actions":["create"],
  "after":{"encrypted":false},"after_sensitive":true}},
 {"mode":"managed","type":"aws_secretsmanager_secret_version","name":"s","change":{"actions":["create"],"after":{"secret_string":"x"}}}]}`
	rs, err := ParsePlan(strings.NewReader(body))
	require.NoError(t, err)
	by := map[string]Resource{}
	for _, r := range rs {
		by[r.Address] = r
	}
	require.NotContains(t, by, "aws_secretsmanager_secret_version.s")
	f := by["aws_lambda_function.f"]
	require.True(t, f.Unknown["environment"])
	envBlocks, _ := f.BlocksOf("environment")
	require.Empty(t, envBlocks)
	require.Equal(t, "python3.12", f.Attrs["runtime"].Str)
	v := by["aws_ebs_volume.v"]
	require.True(t, v.Unknown["encrypted"])
	require.Empty(t, v.Attrs)
}

// planSplitTypes is kept by hand, so it is pinned: every provider resource
// type a translator names (as a split resource it merges, or a lookup) must
// be read from a plan — a translated type or a split type. Otherwise a plan
// would drop the resource and the parent would read the provider default.
func TestPlanSplitTypesCoverTranslatorLookups(t *testing.T) {
	files, err := filepath.Glob("translate_*.go")
	require.NoError(t, err)
	quoted := regexp.MustCompile(`"((?:aws|google|azurerm)_[a-z0-9_]+)"`)
	notTypes := map[string]bool{"google_groups_rbac": true} // a GKE block name, not a resource type
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		src, err := os.ReadFile(f)
		require.NoError(t, err)
		for _, m := range quoted.FindAllStringSubmatch(string(src), -1) {
			if notTypes[m[1]] {
				continue
			}
			require.True(t, planReadType(m[1]), "%s names %s, which a plan never reads: add it to planSplitTypes", f, m[1])
		}
	}
}
