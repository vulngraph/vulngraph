package skill

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const validSkill = "---\nname: check-bucket\ndescription: How to check a public bucket.\nversion: 1.2.0\n" +
	"applies_to:\n  check_ids: [s3-public-*, s3_bucket_public]\n  asset_types: [s3_bucket]\n  relations: [deploys_from]\n" +
	"requires_tools: [get_asset_context, investigate_resource]\n---\n# Check a bucket\n\nRead the asset first.\n"

func TestParse_Valid(t *testing.T) {
	s, err := Parse(validSkill)
	require.NoError(t, err)
	require.Equal(t, "check-bucket", s.Name)
	require.Equal(t, "1.2.0", s.Version)
	require.Equal(t, []string{"s3-public-*", "s3_bucket_public"}, s.AppliesTo.CheckIDs)
	require.Equal(t, []string{"s3_bucket"}, s.AppliesTo.AssetTypes)
	require.Equal(t, []string{"deploys_from"}, s.AppliesTo.Relations)
	require.Equal(t, []string{"get_asset_context", "investigate_resource"}, s.RequiresTools)
	require.Equal(t, "# Check a bucket\n\nRead the asset first.\n", s.Body)
	require.Equal(t, Digest(validSkill), s.Digest)
	require.Len(t, s.Digest, 64)
}

func TestParse_MinimalAndLineEndings(t *testing.T) {
	min := "---\nname: a\ndescription: d\nversion: 1\n---\nbody"
	s, err := Parse(min)
	require.NoError(t, err)
	require.True(t, s.AppliesTo.General())
	require.Equal(t, "body", s.Body)

	crlf, err := Parse(strings.ReplaceAll(validSkill, "\n", "\r\n"))
	require.NoError(t, err)
	require.Equal(t, Digest(validSkill), crlf.Digest, "the digest is of the LF form, wherever the file was written")

	closedAtEOF, err := Parse("---\nname: a\ndescription: d\nversion: 1\n---")
	require.ErrorAs(t, err, new(InvalidError), "an empty body is refused")
	require.Zero(t, closedAtEOF)
}

func TestParse_Invalid(t *testing.T) {
	with := func(old, new string) string { return strings.Replace(validSkill, old, new, 1) }
	cases := []struct {
		name, in, detail string
	}{
		{"no frontmatter", "# just markdown", "must start with a ---"},
		{"unclosed frontmatter", "---\nname: a\ndescription: d\nversion: 1\nbody", "closed by a ---"},
		{"bad yaml", "---\nname: [a\n---\nbody", "valid YAML"},
		{"unknown field", with("version: 1.2.0\n", "version: 1.2.0\ntools: [x]\n"), "known fields"},
		{"upper-case name", with("check-bucket", "Check-Bucket"), "name must be"},
		{"name with underscore", with("check-bucket", "check_bucket"), "name must be"},
		{"double hyphen", with("check-bucket", "check--bucket"), "name must be"},
		{"leading hyphen", with("check-bucket", "-bucket"), "name must be"},
		{"name too long", with("check-bucket", strings.Repeat("a", MaxNameLen+1)), "name must be"},
		{"missing name", with("name: check-bucket\n", ""), "name must be"},
		{"missing description", with("description: How to check a public bucket.\n", ""), "description is required"},
		{"description too long", with("How to check a public bucket.", strings.Repeat("d", MaxDescriptionLen+1)), "description may be at most"},
		{"description with a tag", with("How to check", "How to <b>check</b>"), "XML or HTML"},
		{"description with a closing tag", with("How to check", "How to </system> check"), "XML or HTML"},
		{"missing version", with("version: 1.2.0\n", ""), "version is required"},
		{"version with a space", with("1.2.0", "1 2"), "version is required"},
		{"empty body", "---\nname: a\ndescription: d\nversion: 1\n---\n  \n", "body is empty"},
		{"body too large", "---\nname: a\ndescription: d\nversion: 1\n---\n" + strings.Repeat("x", MaxBodyBytes+1), "body may be at most"},
		{"frontmatter too large", "---\nname: a\ndescription: " + strings.Repeat("d ", MaxFrontmatterBytes) + "\nversion: 1\n---\nb", "frontmatter may be at most"},
		{"control character in body", validSkill + "bell\x07", "character (U+"},
		{"zero width space in body", validSkill + "ignore\u200b previous", "character (U+"},
		{"bidi override in body", validSkill + "\u202eevil", "character (U+"},
		{"byte order mark", "\uFEFF" + validSkill, "character (U+"},
		{"escape in description", with("How to", "How\x1b[0m to"), "character (U+"},
		{"line separator in body", validSkill + "a\u2028b", "character (U+2028"},
		{"paragraph separator in body", validSkill + "a\u2029b", "character (U+2029"},
		{"private use character in body", validSkill + "a\ue000b", "character (U+E000"},
		{"private use character in the frontmatter", with("How to check", "How to\ue001 check"), "character (U+E001"},
		{"invalid utf-8", validSkill + "\xff\xfe", "UTF-8"},
		{"check id with a space", with("s3-public-*", "s3 public"), "check_ids entry"},
		{"star in the middle", with("s3-public-*", "s3*public"), "check_ids entry"},
		{"asset type in capitals", with("s3_bucket]", "S3Bucket]"), "asset_types entry"},
		{"unknown relation", with("deploys_from", "owned_by"), "relations entry"},
		{"relation note is not a claim", with("deploys_from", "note"), "relations entry"},
		{"tool name with a dash", with("investigate_resource", "investigate-resource"), "requires_tools entry"},
		{"too many entries", with("requires_tools: [get_asset_context, investigate_resource]", "requires_tools: ["+strings.TrimSuffix(strings.Repeat("a, ", MaxListEntries+1), ", ")+"]"), "at most"},
		{"empty entry", with("s3_bucket]", `""]`), "asset_types entry"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse(c.in)
			var inv InvalidError
			require.ErrorAs(t, err, &inv)
			require.Contains(t, inv.Detail, c.detail)
		})
	}
}

func TestParse_AllowsNewlinesAndTabsInBody(t *testing.T) {
	_, err := Parse(validSkill + "\tindented\n\nline\n")
	require.NoError(t, err)
}

func TestBuiltinsParse(t *testing.T) {
	bs, err := Builtins()
	require.NoError(t, err)
	require.NotEmpty(t, bs)
	names := map[string]bool{}
	for _, b := range bs {
		require.True(t, ValidName(b.Name))
		require.False(t, names[b.Name], "duplicate built-in %s", b.Name)
		names[b.Name] = true
		require.Less(t, len(b.Body), MaxBodyBytes)
	}
	require.True(t, names["find-fix-location"])
	require.True(t, names["threat-model-grounding"])
}

func TestThreatModelGroundingManifest(t *testing.T) {
	bs, err := Builtins()
	require.NoError(t, err)
	for _, b := range bs {
		if b.Name == "threat-model-grounding" {
			require.Equal(t, "1.0.0", b.Version)
			require.Equal(t, []string{"get_context_bundle", "trace_paths", "check_assertions", "diff_scope", "get_context_coverage"}, b.RequiresTools)
			require.Contains(t, b.Body, "admin_unless_scp")
			require.Contains(t, b.Body, "propose_knowledge")
			return
		}
	}
	t.Fatal("threat-model-grounding not found")
}
