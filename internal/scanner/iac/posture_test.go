package iac

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// postureOutcomes parses files, translates them and runs the live checks,
// returning each (resource key, check ID) outcome.
func postureOutcomes(t *testing.T, files map[string]string) map[string]map[string]Outcome {
	t.Helper()
	parsedRes := Parse(context.Background(), files)
	rs, errs := parsedRes.Resources, parsedRes.ParseErrors
	require.Nil(t, errs)
	out := map[string]map[string]Outcome{}
	for _, d := range Translate(rs) {
		tr := translators[d.Resource.Type]
		for _, c := range registry().All() {
			if !c.AppliesTo(d.Asset) {
				continue
			}
			key := d.Resource.ResourceKey()
			if out[key] == nil {
				out[key] = map[string]Outcome{}
			}
			out[key][c.ID] = outcome(c, tr, d.unknownChecks, d.Asset)
		}
	}
	return out
}

// requirePosture runs the REAL live check on a REAL Terraform snippet and
// requires its outcome for the given resource.
func requirePosture(t *testing.T, tf, resource, checkID string, want Outcome) {
	t.Helper()
	got := postureOutcomes(t, map[string]string{"main.tf": tf})
	require.Contains(t, got, resource, "resource %s was not translated", resource)
	o, ok := got[resource][checkID]
	require.True(t, ok, "check %s does not apply to %s", checkID, resource)
	require.Equal(t, want, o, "%s on %s", checkID, resource)
}

func TestPosture_EBSVolume(t *testing.T) {
	const id = "aws-ebs-unencrypted"
	requirePosture(t, `resource "aws_ebs_volume" "v" { encrypted = false }`, "aws_ebs_volume.v", id, OutcomeViolates)
	requirePosture(t, `resource "aws_ebs_volume" "v" { encrypted = true }`, "aws_ebs_volume.v", id, OutcomeClean)
	requirePosture(t, `resource "aws_ebs_volume" "v" { size = 1 }`, "aws_ebs_volume.v", id, OutcomeUnknown)
	requirePosture(t, `resource "aws_ebs_volume" "v" { encrypted = var.enc }`, "aws_ebs_volume.v", id, OutcomeUnknown)
	requirePosture(t, `resource "aws_ebs_volume" "v" { encrypted = true }`, "aws_ebs_volume.v", "aws-ebs-volume-no-snapshot", OutcomeUnknown)
}

// A declared asset ID can never collide with a collected one, and a module's
// resources are keyed by their directory.
func TestTranslate_DeclaredIdentity(t *testing.T) {
	rs, _ := parseFiles(map[string]string{"main.tf": `resource "aws_ebs_volume" "v" {}`, "mod/x/main.tf": `resource "aws_ebs_volume" "v" {}`})
	var ids []string
	for _, d := range Translate(rs) {
		ids = append(ids, d.Asset.ID)
	}
	require.ElementsMatch(t, []string{"declared:aws_ebs_volume.v", "declared:mod/x/aws_ebs_volume.v"}, ids)
}

// postureCase is one live check's expected outcome on one snippet.
type postureCase struct {
	name     string
	tf       string
	resource string
	check    string
	want     Outcome
}

func runPostureCases(t *testing.T, cases []postureCase) {
	t.Helper()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) { requirePosture(t, tc.tf, tc.resource, tc.check, tc.want) })
	}
}

// parseFiles parses files with no deadline.
func parseFiles(files map[string]string) ([]Resource, map[string]error) {
	p := Parse(context.Background(), files)
	return p.Resources, p.ParseErrors
}

// ParseHCL parses one Terraform file as a module of its own.
func ParseHCL(filename, content string) ([]Resource, error) {
	rs, errs := parseFiles(map[string]string{filename: content})
	if err, ok := errs[filename]; ok {
		return nil, err
	}
	return rs, nil
}

// Merging split resources is a lookup per parent, not a scan of every child:
// thousands of groups with a rule each translate quickly.
func TestTranslate_AttachedScales(t *testing.T) {
	var b strings.Builder
	for i := range 8000 {
		fmt.Fprintf(&b, "resource \"aws_security_group\" \"g%d\" {}\nresource \"aws_security_group_rule\" \"r%d\" {\n  type = \"ingress\"\n  security_group_id = aws_security_group.g%d.id\n  from_port = 443\n  to_port = 443\n  protocol = \"tcp\"\n  cidr_blocks = [\"10.0.0.0/8\"]\n}\n", i, i, i)
	}
	rs, errs := parseFiles(map[string]string{"main.tf": b.String()})
	require.Nil(t, errs)
	start := time.Now()
	require.Len(t, Translate(rs), 8000)
	require.Less(t, time.Since(start), 2*time.Second)
}
