package codefix

import (
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const executorPkg = "github.com/vulngraph/vulngraph/internal/app/executor"

// codeFixFiles are the files that carry a code fix: the plan, the link, the
// tracking, the proposal kind and the two MCP tools. None may import the
// executor. A code fix opens a pull request the agent makes with its own
// access; nothing in Vulngraph runs it (ADR 107), and a file that cannot name
// an ExecutionRequest cannot build one.
func codeFixFiles(t *testing.T) []string {
	t.Helper()
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	files = append(files, "../agentwork/service_codefix.go", "../mcp/tools_codefix.go")
	var out []string
	for _, f := range files {
		if !strings.HasSuffix(f, "_test.go") {
			out = append(out, f)
		}
	}
	return out
}

func TestCodeFixNeverImportsTheExecutor(t *testing.T) {
	files := codeFixFiles(t)
	require.Greater(t, len(files), 3, "the code-fix files were not found")
	for _, f := range files {
		if _, err := os.Stat(f); err != nil {
			require.Failf(t, "a code-fix file is missing", "%s: %v", f, err)
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		require.NoError(t, err)
		for _, imp := range parsed.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			require.NoError(t, err)
			require.NotEqualf(t, executorPkg, path,
				"%s imports the executor: a code fix never runs anything in Vulngraph (ADR 107, ADR 087)", f)
		}
	}
}
