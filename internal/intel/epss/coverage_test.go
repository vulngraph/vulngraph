package epss

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestIncompleteEPSSCannotReplaceScores(t *testing.T) {
	for _, tail := range []string{"CVE-2021-44228,garbage,0.9\n", "CVE-2021-44228,NaN,0.9\n", "CVE-2021-44228,Inf,0.9\n", "CVE-2021-44228,-0.1,0.9\n", "CVE-2021-44228,1.1,0.9\n", "CVE-2021-44228\n", ",0.2,0.9\n", "CVE-2020-0001,0.1,0.9\n"} {
		t.Run(strings.TrimSpace(tail), func(t *testing.T) {
			cache := NewCache()
			cache.Set(NewCatalog(map[string]float64{"CVE-2021-44228": 0.97}))
			cat, err := parseCSV(strings.NewReader("cve,epss,percentile\nCVE-2020-0001,0.2,0.5\n" + tail))
			if err == nil {
				cache.Set(cat)
			}
			require.Error(t, err)
			score, ok := cache.Score("CVE-2021-44228")
			require.True(t, ok)
			require.Equal(t, 0.97, score)
		})
	}
	for _, body := range []string{"", "<html>temporarily unavailable</html>\n", "cve,epss,percentile\n", "CVE-2021-44228,0.97,0.99\n"} {
		t.Run(body, func(t *testing.T) {
			_, err := parseCSV(strings.NewReader(body))
			require.Error(t, err)
		})
	}
}
