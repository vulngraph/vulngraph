package epss

import (
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFetch_ValidGzipDoesNotMakeInvalidScoresAuthoritative(t *testing.T) {
	for _, tc := range []struct {
		name, row string
		corrupt   bool
		valid     bool
		score     float64
	}{
		{name: "zero probability", row: "CVE-2021-44228,0,0\n", valid: true},
		{name: "high probability", row: "CVE-2021-44228,0.97,0.99\n", valid: true, score: 0.97},
		{name: "unparseable probability", row: "CVE-2021-44228,unavailable,0.99\n"},
		{name: "non-finite probability", row: "CVE-2021-44228,NaN,0.99\n"},
		{name: "invalid gzip checksum", row: "CVE-2021-44228,0.97,0.99\n", corrupt: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var payload bytes.Buffer
			zw := gzip.NewWriter(&payload)
			_, err := zw.Write([]byte("#model_version:v4,score_date:2026-06-15\ncve,epss,percentile\nCVE-2020-0001,0.02,0.1\n" + tc.row))
			require.NoError(t, err)
			require.NoError(t, zw.Close())
			if tc.corrupt {
				payload.Bytes()[payload.Len()-8] ^= 1
			}
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write(payload.Bytes())
			}))
			defer srv.Close()
			fetcher := &Fetcher{client: srv.Client(), url: srv.URL}
			cat, err := fetcher.Fetch(t.Context())
			if !tc.valid {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			score, ok := cat.Score("CVE-2021-44228")
			require.True(t, ok)
			require.InDelta(t, tc.score, score, 1e-9)
		})
	}
}
