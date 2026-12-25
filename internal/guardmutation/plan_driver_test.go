//go:build guardmutation

package guardmutation

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestPlanGuardRows writes CI's plan for the audit (see plan_test.go) to the
// file GUARD_PLAN_OUT names. GUARD_PLAN_CHANGED names a file listing a pull
// request's changed paths, one per line; without it every row runs.
func TestPlanGuardRows(t *testing.T) {
	out := os.Getenv("GUARD_PLAN_OUT")
	if out == "" {
		t.Skip("GUARD_PLAN_OUT is unset; CI sets it to the file the plan is written to")
	}
	plan := rowPlan{all: "not a pull request"}
	if listed := os.Getenv("GUARD_PLAN_CHANGED"); listed != "" {
		raw, err := os.ReadFile(listed)
		require.NoError(t, err, "the changed-file list")
		changed := strings.FieldsFunc(string(raw), func(r rune) bool { return r == '\n' || r == '\r' })
		root := moduleRoot(t)
		g, err := loadPackageGraph(t.Context(), root)
		if err == nil {
			g.pathRefs, err = loadPathRefs(root, mutations)
		}
		if err != nil {
			plan = rowPlan{all: "the package graph could not be built: " + err.Error()}
		} else {
			plan = planRows(mutations, changed, g)
		}
	}
	p := layout(mutations, plan)
	text, err := p.outputs()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(out, []byte(text), 0o600))
	t.Logf("%s; %d shard(s)", p.summary, len(p.packages))
	if plan.all == "" {
		for _, i := range plan.rows {
			t.Logf("  %s (%s): %s", mutations[i].Guard, mutations[i].Pkg, mutations[i].File)
		}
	}
}

// loadPackageGraph lists every package of the module with its tests.
func loadPackageGraph(ctx context.Context, root string) (packageGraph, error) {
	cmd := exec.CommandContext(ctx, "go", "list", "-test",
		"-json=ImportPath,Dir,Deps,EmbedFiles,TestEmbedFiles,XTestEmbedFiles", "./...")
	cmd.Dir = root
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	raw, err := cmd.Output()
	if err != nil {
		return packageGraph{}, fmt.Errorf("go list: %w: %s", err, strings.TrimSpace(stderr.String()))
	}
	var pkgs []listedPackage
	dec := json.NewDecoder(bytes.NewReader(raw))
	for {
		var p listedPackage
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return packageGraph{}, fmt.Errorf("decoding go list: %w", err)
		}
		pkgs = append(pkgs, p)
	}
	return newPackageGraph(root, pkgs), nil
}

// loadPathRefs reads, for each guard package in the catalogue, the repository
// paths its test files name (see pathRefs).
func loadPathRefs(root string, rows []Mutation) (map[string][]string, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, fmt.Errorf("listing the repository root: %w", err)
	}
	topLevel := map[string]bool{}
	for _, e := range entries {
		topLevel[e.Name()] = true
	}
	refs := map[string][]string{}
	for _, m := range rows {
		dir := path.Clean(m.Pkg)
		if _, done := refs[dir]; done {
			continue
		}
		var src strings.Builder
		files, globErr := filepath.Glob(filepath.Join(root, filepath.FromSlash(dir), "*_test.go"))
		if globErr != nil {
			return nil, fmt.Errorf("listing %s tests: %w", dir, globErr)
		}
		for _, f := range files {
			b, readErr := os.ReadFile(f)
			if readErr != nil {
				return nil, fmt.Errorf("reading %s: %w", f, readErr)
			}
			src.Write(b)
		}
		refs[dir] = pathRefs(dir, src.String(), topLevel)
	}
	return refs, nil
}
