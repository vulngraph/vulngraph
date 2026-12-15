package note

import (
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/knowledge/contextfile"
)

const goodContext = `
version: 1
audience: ["*"]
reviewers: [team-a, team-b]
runbook: https://wiki.example.com/net
tracker: {system: linear, key: NET}
escalation: "#net-oncall"
rules:
  - "Never fix in the console; open a PR against this repo"
deploys:
  - account: "111122223333"
    path: envs/prod
`

func relationsOf(r ContextResult) []string {
	var out []string
	for _, c := range r.Claims {
		out = append(out, c.SubjectKind+"/"+c.Relation)
	}
	return out
}

func TestParseContextFile(t *testing.T) {
	t.Run("a full file derives every claim for its own repo", func(t *testing.T) {
		r := ParseContextFile("Acme/Net", goodContext)
		require.Empty(t, r.Reason)
		require.Zero(t, r.Skipped)
		require.Zero(t, r.Ignored)
		require.Equal(t, []string{
			"repo/reviewers", "repo/runbook", "repo/tracker", "repo/escalation", "repo/ground_rule", "account/deploys_from",
		}, relationsOf(r))
		for _, c := range r.Claims {
			require.Equal(t, []string{AudienceAll}, c.Audience)
		}
		require.Equal(t, SubjectRepo, r.Claims[0].SubjectKind)
		require.Equal(t, "acme/net", r.Claims[0].SubjectID, "the subject is the lower-cased repo")
		last := r.Claims[len(r.Claims)-1]
		require.Equal(t, "111122223333", last.SubjectID, "an unquoted-looking account id stays text")
		require.JSONEq(t, `{"repo":"acme/net","path":"envs/prod"}`, string(last.Value))
	})

	t.Run("the audience defaults to nobody scoped", func(t *testing.T) {
		r := ParseContextFile("acme/net", "version: 1\nrunbook: https://wiki.example.com/net\n")
		require.Len(t, r.Claims, 1)
		require.Empty(t, r.Claims[0].Audience)
	})

	cases := []struct {
		name    string
		file    string
		reason  string
		claims  int
		skipped int
		ignored int
	}{
		{name: "version 2 is refused whole", file: "version: 2\nrunbook: https://x.example.com\n", reason: "version must be 1", skipped: 1},
		{name: "no version is refused whole", file: "runbook: https://x.example.com\n", reason: "version must be 1", skipped: 1},
		{name: "a version that is text is refused", file: "version: one\n", reason: "version must be 1", skipped: 1},
		{name: "not yaml", file: "version: [1\n", reason: "the file is not valid YAML", skipped: 1},
		{name: "a list at the top", file: "- a\n- b\n", reason: "the file is not a YAML mapping", skipped: 1},
		{name: "an empty file", file: "", reason: "the file is not valid YAML", skipped: 1},
		{name: "two documents", file: "version: 1\n---\nversion: 1\n", reason: "the file holds more than one YAML document", skipped: 1},
		{name: "an anchor", file: "version: 1\nrules: &r [a]\n", reason: "anchors and aliases are not allowed", skipped: 1},
		{name: "an alias", file: "version: 1\nreviewers: &t [a]\nrules: *t\n", reason: "anchors and aliases are not allowed", skipped: 1},
		{name: "unknown keys are ignored and counted", file: "version: 1\nowner: me\nrunbook: https://x.example.com\ntracker: {system: jira, key: K, extra: 1}\n", claims: 2, ignored: 2},
		{name: "an http runbook is skipped, the rest kept", file: "version: 1\nrunbook: http://x.example.com\nescalation: '#oncall'\n", claims: 1, skipped: 1},
		{name: "a runbook with credentials", file: "version: 1\nrunbook: https://u:p@x.example.com\n", skipped: 1},
		{name: "a bad tracker system", file: "version: 1\ntracker: {system: trello, key: K}\n", skipped: 1},
		{name: "a hidden character in a rule", file: "version: 1\nrules: [\"a\\u202Eb\"]\nreviewers: [t]\n", claims: 1, skipped: 1},
		{name: "a control character in a team", file: "version: 1\nreviewers: [\"te\\tam\"]\n", skipped: 1},
		{name: "reviewers of the wrong shape", file: "version: 1\nreviewers: {a: b}\n", skipped: 1},
		{name: "a runbook of the wrong shape", file: "version: 1\nrunbook: [a]\n", skipped: 1},
		{name: "more than ten reviewer teams", file: "version: 1\nreviewers: [a,b,c,d,e,f,g,h,i,j,k]\n", skipped: 1},
		{name: "an invalid account", file: "version: 1\ndeploys:\n  - account: \"bad account\"\n", skipped: 1},
		{name: "a deploys path that escapes", file: "version: 1\ndeploys:\n  - account: '1'\n    path: ../x\n", skipped: 1},
		{name: "a deploys entry that is not a mapping", file: "version: 1\ndeploys:\n  - 5\n", skipped: 1},
		{name: "deploys that is not a list", file: "version: 1\ndeploys: x\n", skipped: 1},
		{name: "an audience that is not account ids", file: "version: 1\naudience: ['bad id']\nrunbook: https://x.example.com\n", claims: 1, skipped: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := ParseContextFile("acme/net", tc.file)
			require.Equal(t, tc.reason, r.Reason)
			require.Len(t, r.Claims, tc.claims)
			require.Equal(t, tc.skipped, r.Skipped, "skipped")
			require.Equal(t, tc.ignored, r.Ignored, "ignored")
		})
	}
}

func TestParseContextFile_Bounds(t *testing.T) {
	t.Run("a file over the size bound is dropped, not cut", func(t *testing.T) {
		big := "version: 1\nrules:\n" + strings.Repeat("  - \"x\"\n", MaxContextFileBytes/8+10)
		require.Greater(t, len(big), MaxContextFileBytes)
		r := ParseContextFile("acme/net", big)
		require.Empty(t, r.Claims)
		require.Contains(t, r.Reason, "larger than")
		require.Equal(t, 1, r.Skipped)
	})
	t.Run("a file at the bound is read", func(t *testing.T) {
		head := "version: 1\nreviewers: [a]\n#"
		file := head + strings.Repeat("x", MaxContextFileBytes-len(head))
		require.Len(t, file, MaxContextFileBytes)
		require.Len(t, ParseContextFile("acme/net", file).Claims, 1)
	})
	t.Run("at most 50 claims per file, the rest counted", func(t *testing.T) {
		var b strings.Builder
		b.WriteString("version: 1\nrules:\n")
		for i := range 60 {
			b.WriteString("  - \"rule " + strings.Repeat("a", i%5) + string(rune('a'+i%26)) + string(rune('a'+i/26)) + "\"\n")
		}
		r := ParseContextFile("acme/net", b.String())
		require.Len(t, r.Claims, MaxContextClaims)
		require.Equal(t, 10, r.Skipped)
	})
	t.Run("a tree that is too large is refused", func(t *testing.T) {
		file := "version: 1\nrules: [" + strings.Repeat("a, ", contextfile.MaxNodes) + "a]\n"
		require.Less(t, len(file), MaxContextFileBytes)
		r := ParseContextFile("acme/net", file)
		require.Equal(t, "the file holds too many values", r.Reason)
	})
	t.Run("a tree that is too deep is refused", func(t *testing.T) {
		file := "version: 1\nrules: " + strings.Repeat("[", 20) + strings.Repeat("]", 20) + "\n"
		require.Equal(t, "the file is nested too deeply", ParseContextFile("acme/net", file).Reason)
	})
	t.Run("invalid UTF-8", func(t *testing.T) {
		require.Equal(t, "the file is not valid UTF-8 text", ParseContextFile("acme/net", "version: 1\nrules: ['\xff']\n").Reason)
	})
	t.Run("the repo must be owner/name", func(t *testing.T) {
		require.NotEmpty(t, ParseContextFile("net", goodContext).Reason)
	})
}

// A file speaks for its own repo only: whatever it writes, no derived claim is
// about another repo, and the deploys claim always names this one.
func TestParseContextFile_OwnRepoOnly(t *testing.T) {
	r := ParseContextFile("acme/net", "version: 1\nreviewers: [t]\ndeploys:\n  - account: '1'\n    repo: other/repo\n")
	require.Equal(t, 1, r.Ignored, "a repo key on a deploys entry is not part of the schema")
	for _, c := range r.Claims {
		if c.SubjectKind == SubjectRepo {
			require.Equal(t, "acme/net", c.SubjectID)
		}
		if c.Relation == RelationDeploysFrom {
			var v repoValue
			require.NoError(t, json.Unmarshal(c.Value, &v))
			require.Equal(t, "acme/net", v.Repo)
		}
	}
}

func TestParseContextFile_Hardening(t *testing.T) {
	t.Run("a repeated key is skipped and counted, the first stands", func(t *testing.T) {
		r := ParseContextFile("acme/net", "version: 1\nrunbook: https://first.example.com\nrunbook: https://second.example.com\naudience: ['*']\naudience: ['111']\n")
		require.Equal(t, 2, r.Skipped)
		require.Len(t, r.Claims, 1)
		require.JSONEq(t, `{"url":"https://first.example.com"}`, string(r.Claims[0].Value))
		require.Equal(t, []string{"*"}, r.Claims[0].Audience)
	})
	t.Run("a repeated version is not read twice", func(t *testing.T) {
		r := ParseContextFile("acme/net", "version: 2\nversion: 1\n")
		require.Equal(t, "version must be 1", r.Reason)
	})
	t.Run("with * the other audience entries mean nothing and are counted", func(t *testing.T) {
		r := ParseContextFile("acme/net", "version: 1\naudience: ['*', '111', '222']\nrunbook: https://x.example.com\n")
		require.Equal(t, 2, r.Skipped)
		require.Equal(t, []string{AudienceAll}, r.Claims[0].Audience)
	})
	t.Run("at most five accounts are declared, the rest counted", func(t *testing.T) {
		var b strings.Builder
		b.WriteString("version: 1\ndeploys:\n")
		for i := range 9 {
			fmt.Fprintf(&b, "  - account: '%d'\n", 100+i)
		}
		r := ParseContextFile("acme/net", b.String())
		require.Len(t, r.Claims, contextfile.MaxDeploys)
		require.Equal(t, 4, r.Skipped)
	})
}

// A hostile import is refused on a count of bytes, before the parser allocates a node
// for each value: two megabytes of one-byte items would otherwise cost hundreds of megabytes.
func TestParseExport_RefusesAHostileDocumentCheaply(t *testing.T) {
	doc := []byte("version: 1\nsubjects: [" + strings.Repeat("a,", (MaxImportBytes-30)/2) + "a]\n")
	require.LessOrEqual(t, len(doc), MaxImportBytes)

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	_, err := parseExport(doc)
	runtime.ReadMemStats(&after)
	var invalid InvalidImportError
	require.ErrorAs(t, err, &invalid)
	require.Equal(t, "too many values", invalid.Detail)
	require.Less(t, after.TotalAlloc-before.TotalAlloc, uint64(16<<20), "refused without building a tree")

	t.Run("an export of every claim is under the bound", func(t *testing.T) {
		var b strings.Builder
		b.WriteString("version: 1\nsubjects:\n")
		for i := range MaxActiveClaims {
			fmt.Fprintf(&b, "  - kind: asset\n    id: a-%d\n    claims:\n      - relation: deploys_from\n        value: {repo: acme/infra-%d, path: stacks/db-%d}\n        audience: [\"111\", \"222\"]\n", i, i, i)
		}
		require.Less(t, contextfile.StructureTokens([]byte(b.String())), maxImportTokens)
	})
}
