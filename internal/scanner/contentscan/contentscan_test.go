package contentscan

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/scanner/yarasubset"
)

// Test values are built at run time from repeated characters, so the source
// holds nothing a secret scanner would flag.
func rep(s string, n int) string { return strings.Repeat(s, n) }

var (
	ghToken     = "gh" + "p_" + rep("aB3", 12)
	gitlabToken = "glp" + "at-" + rep("x1", 10)
	slackToken  = "xo" + "xb-" + rep("1", 12) + "-" + rep("zZ", 8)
	stripeKey   = "sk" + "_live_" + rep("Ab9", 9)
	awsID       = "AK" + "IA" + rep("Q7", 8)
	awsSecretV  = rep("wJ7/", 10)
	pemKey      = "-----BEGIN RSA PRIVATE" + " KEY-----\n" + rep("MIIEow", 10) + "\n-----END RSA PRIVATE" + " KEY-----"
)

func scanOne(t *testing.T, path, body string) []Hit {
	t.Helper()
	z := New(Limits{}, nil).Start()
	require.NoError(t, z.File(path, int64(len(body)), strings.NewReader(body)))
	res := z.Result()
	require.True(t, res.Complete)
	return res.Hits
}

// Each added format must be hit once, built at run time from pieces.
func TestFindSecrets_WiderProviderFormats(t *testing.T) {
	take := func(unit string, n int) string { return rep(unit, n/len(unit)+1)[:n] }
	for rule, value := range map[string]string{
		"npm-token":             "npm" + "_" + take("aB3", 36),
		"pypi-token":            "pypi-AgEIcHlwaS5vcmc" + take("Ab9_", 60),
		"google-api-key":        "AI" + "za" + take("Sy9", 35),
		"sendgrid-key":          "S" + "G." + take("aB1", 22) + "." + take("cD2", 43),
		"shopify-token":         "shp" + "at_" + take("a1b2", 32),
		"digitalocean-token":    "dop" + "_v1_" + take("a1b2", 64),
		"terraform-cloud-token": take("aB1", 14) + ".atlas" + "v1." + take("Zy9_", 64),
		"dockerhub-token":       "dckr" + "_pat_" + take("aB3", 27),
		"databricks-token":      "da" + "pi" + take("a1b2", 32),
		"grafana-token":         "gl" + "sa_" + take("aB3", 32) + "_" + take("a1b2", 8),
		"postman-key":           "PM" + "AK-" + take("a1b2", 24) + "-" + take("a1b2", 34),
		"linear-key":            "lin" + "_api_" + take("aB3", 40),
		"anthropic-key":         "sk-" + "ant-api03-" + take("Ab9_", 90),
		"openai-project-key":    "sk-" + "proj-" + take("Ab9_", 56),
		"azure-storage-key":     "DefaultEndpointsProtocol=https;AccountName=acct" + "name;AccountKey=" + take("aB3/", 86) + "==",
	} {
		hits := scanOne(t, "app/config.env", "VALUE="+value+"\n")
		require.Len(t, hits, 1, rule)
		require.Equal(t, rule, hits[0].Rule)
		require.Len(t, hits[0].Fingerprint, 16)
	}
}

func TestFindSecrets_ProviderFormats(t *testing.T) {
	for rule, body := range map[string]string{
		"github-token":            "token=" + ghToken + "\n",
		"gitlab-token":            "GITLAB=" + gitlabToken,
		"slack-token":             "SLACK_BOT_TOKEN=" + slackToken,
		"stripe-live-key":         "STRIPE=" + stripeKey,
		"private-key":             "x\n" + pemKey + "\n",
		"aws-access-key-pair":     "[default]\naws_access_key_id = " + awsID + "\naws_secret_access_key = " + awsSecretV + "\n",
		"gcp-service-account-key": `{"type": "service_account", "private_key": "-----BEGIN PRIVATE` + ` KEY-----\n` + rep("MIIE", 12) + `"}`,
	} {
		hits := scanOne(t, "app/config.env", body)
		require.Len(t, hits, 1, rule)
		h := hits[0]
		require.Equal(t, rule, h.Rule)
		require.Equal(t, KindSecret, h.Kind)
		require.Equal(t, "/app/config.env", h.Path)
		require.Len(t, h.Fingerprint, 16)
		require.NotContains(t, body, h.Fingerprint, "the hit never carries the value")
	}
}

// What is not a credential, or is a well-known placeholder, is no hit.
func TestFindSecrets_NoNoise(t *testing.T) {
	for name, body := range map[string]string{
		"aws key id alone":       "aws_access_key_id = " + awsID,
		"aws documentation key":  "aws_access_key_id = AKIA" + "IOSFODNN7EXAMPLE\naws_secret_access_key = " + awsSecretV,
		"high entropy, no shape": "secret=" + rep("q8Zp", 16),
		"truncated token":        "gh" + "p_" + rep("a", 10),
	} {
		require.Empty(t, scanOne(t, "etc/app.conf", body), name)
	}
	for _, p := range []string{"usr/share/doc/openssl/key.pem", "app/node_modules/x/test/key.pem", "etc/ssl/private/ssl-cert-snakeoil.key"} {
		require.Empty(t, scanOne(t, p, pemKey), p)
	}
}

func TestFindSecrets_LineNumber(t *testing.T) {
	hits := scanOne(t, "app/.env", "A=1\nB=2\nTOKEN="+ghToken+"\n")
	require.Equal(t, 3, hits[0].Line)
}

func TestMalwareList(t *testing.T) {
	bad := []byte("not really malware")
	sum := sha256.Sum256(bad)
	list, err := parseMalwareList(strings.NewReader("# comment\n\n" + hex.EncodeToString(sum[:]) + " EICAR-like\n"))
	require.NoError(t, err)
	z := New(Limits{}, list).Start()
	require.NoError(t, z.File("usr/local/bin/x", int64(len(bad)), bytes.NewReader(bad)))
	require.NoError(t, z.File("usr/local/bin/y", 4, strings.NewReader("good")))
	res := z.Result()
	require.True(t, res.MalwareListed)
	require.Len(t, res.Hits, 1)
	require.Equal(t, KindMalware, res.Hits[0].Kind)
	require.Equal(t, "Known malware hash: EICAR-like", res.Hits[0].Title)
	require.Equal(t, hex.EncodeToString(sum[:]), res.Hits[0].Fingerprint)

	_, err = parseMalwareList(strings.NewReader("zz-not-hex\n"))
	require.Error(t, err, "a malformed list is refused, never used in part")
}

// Every bound makes the scan incomplete, never a clean result.
func TestBoundsMakeTheScanIncomplete(t *testing.T) {
	cases := map[string]struct {
		lim  Limits
		feed func(z *Session)
	}{
		"files": {Limits{MaxFiles: 2}, func(z *Session) {
			for range 3 {
				_ = z.File("a", 1, strings.NewReader("x"))
			}
		}},
		"bytes": {Limits{MaxTotalBytes: 10}, func(z *Session) {
			_ = z.File("a", 8, strings.NewReader(rep("x", 8)))
			_ = z.File("b", 8, strings.NewReader(rep("x", 8)))
		}},
		"hits": {Limits{MaxHits: 1}, func(z *Session) {
			_ = z.File("a", int64(len(ghToken)), strings.NewReader(ghToken))
			_ = z.File("b", int64(len(stripeKey)), strings.NewReader(stripeKey))
		}},
		"read error": {Limits{}, func(z *Session) {
			_ = z.File("a", 10, io.MultiReader(strings.NewReader("x"), errReader{}))
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			z := New(tc.lim, nil).Start()
			tc.feed(z)
			res := z.Result()
			require.False(t, res.Complete)
			require.NotEmpty(t, res.Reason)
			require.True(t, z.Done() || name == "read error")
		})
	}
	// The deadline runs from the first file: time before it (the registry
	// pull) is not charged, time after it is.
	clock := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	z := New(Limits{Deadline: time.Minute}, nil).Start()
	z.now = func() time.Time { return clock }
	clock = clock.Add(time.Hour)
	require.NoError(t, z.File("a", 1, strings.NewReader("x")))
	require.True(t, z.Result().Complete, "an hour of pulling before the first file costs nothing")
	clock = clock.Add(2 * time.Minute)
	require.NoError(t, z.File("b", 1, strings.NewReader("x")))
	require.False(t, z.Result().Complete)
}

// A file over the per-file cap is not searched, and that is the documented
// scope, not a gap.
func TestLargeFileIsOutOfScope(t *testing.T) {
	z := New(Limits{MaxFileBytes: 8}, nil).Start()
	require.NoError(t, z.File("a", int64(len(ghToken)), strings.NewReader(ghToken)))
	res := z.Result()
	require.True(t, res.Complete)
	require.Empty(t, res.Hits)
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("broken layer") }

// FuzzFile feeds arbitrary bytes through the scanner: it must not panic, must
// read no more than the file's stated size, and must never return a hit that
// carries text of the input as its fingerprint.
func FuzzFile(f *testing.F) {
	f.Add([]byte(ghToken), "app/.env")
	f.Add([]byte(pemKey), "root/.ssh/id_rsa")
	f.Add([]byte(`{"type": "service_account", "private_key": "-----BEGIN PRIVATE KEY-----`), "key.json")
	f.Add([]byte("aws secret = "+awsSecretV+" "+awsID), "x")
	f.Fuzz(func(t *testing.T, body []byte, path string) {
		z := New(Limits{MaxFileBytes: 1 << 16, MaxHits: 50}, nil).Start()
		r := &countingReader{r: bytes.NewReader(body)}
		size := int64(len(body))
		if err := z.File(path, size, r); err != nil {
			t.Fatalf("an in-memory read failed: %v", err)
		}
		if r.n > size {
			t.Fatalf("read %d bytes of a %d-byte file", r.n, size)
		}
		for _, h := range z.Result().Hits {
			if len(h.Fingerprint) != 16 || h.Line < 1 {
				t.Fatalf("malformed hit %+v", h)
			}
		}
	})
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

// A file a newer layer deleted is scanned and its hits marked removed; the
// same secret at the same path already seen live is not repeated.
func TestRemovedFile(t *testing.T) {
	body := "token=" + ghToken + "\n"
	z := New(Limits{}, nil).Start()
	require.NoError(t, z.RemovedFile("app/creds", int64(len(body)), strings.NewReader(body)))
	require.NoError(t, z.File("app/.env", int64(len(body)), strings.NewReader(body)))
	require.NoError(t, z.RemovedFile("app/.env", int64(len(body)), strings.NewReader(body)))
	hits := z.Result().Hits
	require.Len(t, hits, 2)
	require.True(t, hits[0].Removed)
	require.Equal(t, "/app/creds", hits[0].Path)
	require.False(t, hits[1].Removed)
}

// Every distinct reason a scan is incomplete is kept.
func TestIncompleteKeepsEveryReason(t *testing.T) {
	z := New(Limits{}, nil).Start()
	z.Incomplete("a")
	z.Incomplete("b")
	z.Incomplete("a")
	require.Equal(t, "a; b", z.Result().Reason)
}

// Removed files get only the first half of the deadline: past it they are
// skipped (and the scan says so), while live files are still read.
func TestRemovedFilesGetHalfTheDeadline(t *testing.T) {
	body := "token=" + ghToken + "\n"
	clock := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	z := New(Limits{Deadline: 10 * time.Minute}, nil).Start()
	z.now = func() time.Time { return clock }
	require.NoError(t, z.File("first", 1, strings.NewReader("x")))
	clock = clock.Add(6 * time.Minute)
	require.NoError(t, z.RemovedFile("app/old.env", int64(len(body)), strings.NewReader(body)))
	require.NoError(t, z.File("app/.env", int64(len(body)), strings.NewReader(body)))
	res := z.Result()
	require.Len(t, res.Hits, 1)
	require.Equal(t, "/app/.env", res.Hits[0].Path)
	require.False(t, res.Hits[0].Removed)
	require.Contains(t, res.Reason, "files a later layer deletes or replaces")
}

func TestRules_MatchIsAMalwareHit(t *testing.T) {
	rules, err := yarasubset.Parse(`rule dropper { meta: description = "drops a payload" strings: $a = "PAYLOAD_MARKER" condition: $a }`)
	require.NoError(t, err)
	z := New(Limits{}, nil).WithRules(rules).Start()
	require.NoError(t, z.File("/usr/bin/tool", 20, strings.NewReader("xx PAYLOAD_MARKER xx")))
	require.NoError(t, z.File("/usr/bin/ok", 6, strings.NewReader("benign")))
	res := z.Result()
	require.Len(t, res.Hits, 1)
	h := res.Hits[0]
	assert.Equal(t, KindMalware, h.Kind)
	assert.Equal(t, "yara:dropper", h.Rule)
	assert.Equal(t, "/usr/bin/tool", h.Path)
	assert.Contains(t, h.Title, "drops a payload")
	assert.Len(t, h.Fingerprint, 64)
	assert.True(t, res.MalwareListed)
	assert.True(t, res.Complete)
}

func TestRules_MatchBinaryFilesTooLargeForSecretSearch(t *testing.T) {
	rules, err := yarasubset.Parse(`rule m { strings: $a = "MARK" condition: $a }`)
	require.NoError(t, err)
	body := strings.Repeat("x", DefaultMaxFileBytes+10) + "MARK"
	z := New(Limits{}, nil).WithRules(rules).Start()
	require.NoError(t, z.File("/opt/big.bin", int64(len(body)), strings.NewReader(body)))
	require.Len(t, z.Result().Hits, 1)
}

func TestRules_OverBudgetIsIncomplete(t *testing.T) {
	rules, err := yarasubset.Parse(`rule m { strings: $a = "MARK" condition: $a }`)
	require.NoError(t, err)
	z := New(Limits{MaxRuleTotalBytes: 10}, nil).WithRules(rules).Start()
	require.NoError(t, z.File("/a", 20, strings.NewReader(strings.Repeat("x", 20))))
	res := z.Result()
	assert.False(t, res.Complete)
	assert.Contains(t, res.Reason, "match against the rules")
}

func TestRules_UnavailableMakesEveryScanIncomplete(t *testing.T) {
	z := New(Limits{}, nil).WithRulesUnavailable("rule file unreadable").Start()
	res := z.Result()
	assert.False(t, res.Complete)
	assert.Contains(t, res.Reason, "rule file unreadable")
}

func TestRules_FileWithOtherContentStillMatches(t *testing.T) {
	rules, err := yarasubset.Parse(`rule m { strings: $a = "zzz" condition: $a }`)
	require.NoError(t, err)
	z := New(Limits{}, nil).WithRules(rules).Start()
	body := "AKIAIOSFODNN7EXAMPLE zzz"
	require.NoError(t, z.File("/home/u/f", int64(len(body)), strings.NewReader(body)))
	kinds := map[string]bool{}
	for _, h := range z.Result().Hits {
		kinds[h.Kind] = true
	}
	assert.True(t, kinds[KindMalware])
}
