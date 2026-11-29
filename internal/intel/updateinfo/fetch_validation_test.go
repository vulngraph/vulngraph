package updateinfo

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFetch_IntegrityAndSemanticValidationAreSeparate(t *testing.T) {
	for _, tc := range []struct {
		name, body       string
		matchingChecksum bool
		valid            bool
	}{
		{"valid empty document", `<updates/>`, true, true},
		{"transit corruption already rejected", `<updates/>`, false, false},
		{"wrong root with matching checksum", `<html>unavailable</html>`, true, false},
		{"unread security record with matching checksum", `<updates><update type="security"><id>ALAS-1</id></update></updates>`, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			repo := newFakeRepo(t, "al2023-updateinfo.xml")
			srv := repo.server(t)
			client := testClient(srv)
			src := Source{Ecosystem: "Amazon Linux:2023", Repos: []Repo{{BaseURL: srv.URL + "/core/snapshot-1/x86_64/"}}}
			previous, err := client.Fetch(t.Context(), src)
			require.NoError(t, err)
			require.NotEmpty(t, previous)

			var payload bytes.Buffer
			zw := gzip.NewWriter(&payload)
			_, err = zw.Write([]byte(tc.body))
			require.NoError(t, err)
			require.NoError(t, zw.Close())
			repo.gz = payload.Bytes()
			repo.etag = `"v2"`
			sum := sha256.Sum256(repo.gz)
			if !tc.matchingChecksum {
				sum[0] ^= 1
			}
			repo.sum = hex.EncodeToString(sum[:])
			advs, err := client.Fetch(t.Context(), src)
			if tc.valid {
				require.NoError(t, err)
				require.Empty(t, advs)
				return
			}
			require.Error(t, err)
			if !tc.matchingChecksum {
				require.ErrorContains(t, err, "sha256 mismatch")
			}
			require.Equal(t, previous, client.repo[src.Repos[0].key()].advisories,
				"a failed refresh must not replace the last validated repository")
		})
	}
}
