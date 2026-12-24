package github

import (
	"context"
	"strings"
)

const (
	workflowConcurrency = 8
	workflowMaxFiles    = 50
)

// workflowPathsChecked reports tree/file-cap truncation separately from an
// observed empty workflow directory. Only complete reads license retirement.
func (c *Collector) workflowPathsChecked(ctx context.Context, baseURL, token string, r repo) ([]string, bool) {
	tree, ok := c.repoTree(ctx, baseURL, token, r)
	if !ok || tree.Tree == nil {
		return nil, false
	}
	complete := !tree.Truncated
	var paths []string
	for _, e := range tree.Tree {
		if e.Type != "blob" || !isActionsWorkflow(e.Path) {
			continue
		}
		if len(paths) >= workflowMaxFiles {
			complete = false
			break
		}
		paths = append(paths, e.Path)
	}
	return paths, complete
}

// isActionsWorkflow reports whether p is a workflow GitHub Actions runs: a YAML
// file directly under .github/workflows/.
func isActionsWorkflow(p string) bool {
	rest, ok := strings.CutPrefix(p, ".github/workflows/")
	return ok && !strings.Contains(rest, "/") && (strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".yaml"))
}
