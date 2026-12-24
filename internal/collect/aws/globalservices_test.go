package aws

import (
	"bufio"
	"bytes"
	"encoding/json"
	"testing"

	"github.com/rs/zerolog"
	zlog "github.com/rs/zerolog/log"
	"github.com/stretchr/testify/require"
)

// One sweep writes one info line naming how long each global service took
// and one with the IAM read's phases and throttled retries, so the next slow
// sweep shows which service held the scope.
func TestCollect_GlobalServicesLogTheirTiming(t *testing.T) {
	noNetworkCfg(t)
	var buf bytes.Buffer
	orig := zlog.Logger
	zlog.Logger = zerolog.New(&buf).Level(zerolog.InfoLevel)
	t.Cleanup(func() { zlog.Logger = orig })
	cfg := staticKeysFor("123456789012")
	cfg["region"], cfg["regions"] = "r1", "r1"
	c := withSTS(&Collector{newClient: regionClient("r1", fakeRegion())}, &fakeSTS{account: "123456789012"})

	_, err := c.Collect(t.Context(), cfg)
	require.NoError(t, err)

	lines := map[string][]map[string]any{}
	sc := bufio.NewScanner(&buf)
	sc.Buffer(make([]byte, 0, 1<<20), 1<<24)
	for sc.Scan() {
		var line map[string]any
		require.NoError(t, json.Unmarshal(sc.Bytes(), &line))
		msg, _ := line["message"].(string)
		lines[msg] = append(lines[msg], line)
	}
	require.Len(t, lines["global services timing"], 1)
	g := lines["global services timing"][0]
	require.Equal(t, "info", g["level"])
	services, ok := g["services"].(map[string]any)
	require.True(t, ok)
	for _, name := range []string{"iam", "iam account-wide", "s3", "route53", "cloudfront", "scp", "organizations posture", "account settings"} {
		require.Contains(t, services, name)
	}
	require.NotEmpty(t, g["slowest"])
	require.Equal(t, false, g["cut"])

	require.Len(t, lines["iam collection timing"], 1, "written even though the read failed")
	iamLine := lines["iam collection timing"][0]
	for _, k := range []string{"root", "roles", "users", "total", "throttled_retries"} {
		require.Contains(t, iamLine, k)
	}
}
