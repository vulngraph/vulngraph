package skill

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAppliesTo_Matches(t *testing.T) {
	a := AppliesTo{CheckIDs: []string{"s3-public-*", "CKV_AWS_20"}, AssetTypes: []string{"s3_bucket"}, Relations: []string{"deploys_from"}}
	cases := []struct {
		name string
		at   AppliesTo
		c    MatchContext
		want bool
	}{
		{"general skill matches an empty context", AppliesTo{}, MatchContext{}, true},
		{"general skill matches anything", AppliesTo{}, MatchContext{AssetType: "ec2_instance"}, true},
		{"nothing to match against", a, MatchContext{}, false},
		{"check id prefix", a, MatchContext{CheckIDs: []string{"s3-public-read"}}, true},
		{"prefix is not a substring", a, MatchContext{CheckIDs: []string{"xs3-public-read"}}, false},
		{"prefix alone", a, MatchContext{CheckIDs: []string{"s3-public-"}}, true},
		{"check id is case-insensitive", a, MatchContext{CheckIDs: []string{"ckv_aws_20"}}, true},
		{"exact check id is not a prefix", a, MatchContext{CheckIDs: []string{"CKV_AWS_200"}}, false},
		{"any of several check ids", a, MatchContext{CheckIDs: []string{"other", "s3-public-write"}}, true},
		{"asset type", a, MatchContext{AssetType: "s3_bucket"}, true},
		{"other asset type", a, MatchContext{AssetType: "ec2_instance"}, false},
		{"relation", a, MatchContext{Relations: []string{"runbook", "deploys_from"}}, true},
		{"other relation", a, MatchContext{Relations: []string{"runbook"}}, false},
		{"one list is enough", AppliesTo{AssetTypes: []string{"s3_bucket"}, Relations: []string{"runbook"}}, MatchContext{AssetType: "s3_bucket"}, true},
		{"empty asset type never matches a type", AppliesTo{AssetTypes: []string{""}}, MatchContext{}, false},
	}
	for _, c := range cases {
		require.Equal(t, c.want, c.at.Matches(c.c), c.name)
	}
}

func entry(name string, enabled, required bool, at AppliesTo) Entry {
	return Entry{Skill: Skill{Manifest: Manifest{Name: name, AppliesTo: at}}, Enabled: enabled, Required: required}
}

func TestHints(t *testing.T) {
	bucket := AppliesTo{AssetTypes: []string{"s3_bucket"}}
	c := MatchContext{AssetType: "s3_bucket"}

	t.Run("only enabled skills that match", func(t *testing.T) {
		got := Hints([]Entry{
			entry("on", true, false, bucket),
			entry("off", false, false, bucket),
			entry("elsewhere", true, false, AppliesTo{AssetTypes: []string{"ec2_instance"}}),
		}, c)
		require.Equal(t, []string{"on"}, got)
	})
	t.Run("a skill that does not parse is never hinted", func(t *testing.T) {
		e := entry("broken", true, false, bucket)
		e.Problem = "no longer parses"
		require.Empty(t, Hints([]Entry{e}, c))
	})
	t.Run("required first, then specific, then general, then by name", func(t *testing.T) {
		got := Hints([]Entry{
			entry("a-general", true, false, AppliesTo{}),
			entry("b-specific", true, false, bucket),
			entry("c-required-general", true, true, AppliesTo{}),
			entry("a-specific", true, false, bucket),
		}, c)
		require.Equal(t, []string{"c-required-general", "a-specific", "b-specific", "a-general"}, got)
	})
	t.Run("at most MaxHints names", func(t *testing.T) {
		var es []Entry
		for i := range MaxHints + 3 {
			es = append(es, entry(fmt.Sprintf("s%02d", i), true, false, bucket))
		}
		require.Equal(t, []string{"s00", "s01", "s02", "s03", "s04"}, Hints(es, c))
	})
	t.Run("none is an empty list", func(t *testing.T) {
		require.Empty(t, Hints(nil, c))
	})
}
