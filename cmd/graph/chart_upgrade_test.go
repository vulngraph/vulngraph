package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// helmRenderFails renders like helmRender and requires the render to fail,
// returning helm's output.
func helmRenderFails(t *testing.T, extra ...string) string {
	t.Helper()
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not installed")
	}
	secrets := "secret.secretKey=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=,secret.postgresPassword=ci-pg,secret.postgresSuperuserPassword=ci-pg-su," +
		"secret.postgresScannerPassword=ci-pg-scan,secret.clickhousePassword=ci-ch,secret.clickhouseMigratePassword=ci-ch-migrate," +
		"secret.clickhouseScannerPassword=ci-ch-scan"
	args := append([]string{"template", "graph", chartDir, "--set-string", secrets}, extra...)
	out, err := exec.Command(helm, args...).CombinedOutput() //nolint:gosec // fixed helm arguments in a test
	require.Error(t, err, "the render must fail:\n%s", out)
	return string(out)
}

// TestChartRefusesRemovedValues: a value the chart no longer reads fails the
// render and names its replacement (templates/removed-values.yaml), so an
// upgrade with an old values file cannot drop a setting silently. These are
// the former graph engine's value names, which this test and that template
// alone keep.
func TestChartRefusesRemovedValues(t *testing.T) {
	for _, tc := range []struct{ set, want string }{
		{"ladybug.enabled=true", "ladybug is now graphEngine"},
		{"ladybug.bufferPoolMB=2048", "graphEngine.memoryMB"},
		{"serveLadybug.enabled=false", "serveLadybug is removed"},
		{"serveEngine=x", "serveEngine is removed"},
		{"secret.ladybugRpcSecret=x", "secret.ladybugRpcSecret is now secret.graphRpcSecret"},
		{"graphEngine.bufferPoolMB=2048", "graphEngine.bufferPoolMB is now graphEngine.memoryMB"},
		{"graphEngine.engine=native", "graphEngine.engine is removed"},
		{"worker.mallocArenaMax=2", "worker.mallocArenaMax is removed"},
	} {
		t.Run(tc.set, func(t *testing.T) {
			require.Contains(t, helmRenderFails(t, "--set-string", tc.set), tc.want)
		})
	}

	out := helmRenderFails(t, "--set-string", "serveEngine=x", "--set-string", "worker.mallocArenaMax=2")
	require.Contains(t, out, "serveEngine is removed")
	require.Contains(t, out, "worker.mallocArenaMax is removed", "every removed value set is named at once")
}

// rpcSecretRefs returns the Secret keys serve's and the worker's
// GRAPH_RPC_SECRET env read.
func rpcSecretRefs(t *testing.T, rendered string) []string {
	t.Helper()
	re := regexp.MustCompile(`name: GRAPH_RPC_SECRET\n\s+valueFrom:\n\s+secretKeyRef:\n\s+key: (\S+)\n\s+name: graph-secrets\n`)
	var keys []string
	for _, m := range re.FindAllStringSubmatch(rendered, -1) {
		keys = append(keys, m[1])
	}
	return keys
}

// TestChartRPCSecretKey: secret.graphRpcSecretKey names the Secret data key
// the RPC secret is written under and read from, so a secret.create=false
// Secret made for an earlier release keeps working by naming its key.
func TestChartRPCSecretKey(t *testing.T) {
	pods := []string{"--show-only", "templates/deployment-serve.yaml", "--show-only", "templates/deployment-worker.yaml"}

	def := helmRender(t, append(pods, "--show-only", "templates/secret.yaml")...)
	require.Regexp(t, `(?m)^  graph-rpc-secret: "[0-9a-f]{64}"$`, def)
	refs := rpcSecretRefs(t, def)
	require.NotEmpty(t, refs)
	for _, k := range refs {
		require.Equal(t, "graph-rpc-secret", k)
	}

	external := helmRender(t, append(pods, "--set", "secret.create=false")...)
	require.Equal(t, refs, rpcSecretRefs(t, external), "an external Secret is read under the default key")

	renamed := helmRender(t, append(pods, "--set", "secret.create=false", "--set-string", "secret.graphRpcSecretKey=rpc-old")...)
	got := rpcSecretRefs(t, renamed)
	require.Len(t, got, len(refs))
	for _, k := range got {
		require.Equal(t, "rpc-old", k)
	}

	created := helmRender(t, "--set-string", "secret.graphRpcSecretKey=rpc-old", "--show-only", "templates/secret.yaml")
	require.Regexp(t, `(?m)^  rpc-old: "[0-9a-f]{64}"$`, created)
	require.NotContains(t, created, "graph-rpc-secret:")

	require.Contains(t, helmRenderFails(t, "--set-string", "secret.graphRpcSecretKey=a b"), "not a valid Secret data key")
}

// TestComposeInitSecretsAddsRPCSecretOnUpgrade: an app file from before the
// RPC secret's rename gains GRAPH_RPC_SECRET and keeps every other value; a
// current one is left alone.
func TestComposeInitSecretsAddsRPCSecretOnUpgrade(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	root := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(root, "app"), 0o755))
	appFile := filepath.Join(root, "app", "env")
	old := "DATABASE_URL=postgres://graph:p@postgres:5432/graph?sslmode=disable\nGRAPH_SECRET_KEY=k\n"
	require.NoError(t, os.WriteFile(appFile, []byte(old), 0o444))
	run := func() string {
		cmd := exec.Command(sh, composeDir+"init-secrets.sh")
		cmd.Env = append(os.Environ(), "SECRETS_DIR="+root)
		msg, err := cmd.CombinedOutput()
		require.NoError(t, err, string(msg))
		return readRepoFile(t, appFile)
	}

	upgraded := run()
	require.True(t, strings.HasPrefix(upgraded, old), "the existing values are kept:\n%s", upgraded)
	require.Regexp(t, `\nGRAPH_RPC_SECRET=[0-9a-f]{64}\n$`, upgraded)
	require.Equal(t, upgraded, run(), "a later start changes nothing")
	for _, dir := range []string{"postgres", "clickhouse", "migrate"} {
		require.NoDirExists(t, filepath.Join(root, dir), "the other consumers' files are not rewritten")
	}
}
