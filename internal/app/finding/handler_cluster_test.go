package finding

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/stretchr/testify/require"
)

// fakeClusters resolves one cluster key to ids.
type fakeClusters struct {
	key      string
	ids      []string
	complete bool
	err      error
}

func (f fakeClusters) ClusterFindingIDs(_ context.Context, key string) ([]string, bool, error) {
	if f.err != nil {
		return nil, false, f.err
	}
	if key != f.key {
		return nil, false, nil
	}
	return f.ids, f.complete, nil
}

func listWith(h *Handler, q url.Values) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.List(rec, httptest.NewRequest(http.MethodGet, "/api/findings?"+q.Encode(), nil))
	return rec
}

// A queue card links its cluster by key; the server narrows to exactly the
// cluster's findings, past the ?ids= bound, and says when the queue scan did
// not read the whole cluster.
func TestListHandler_ClusterKeyListsExactlyItsFindings(t *testing.T) {
	ids := make([]string, MaxFindingIDs+20)
	for i := range ids {
		ids[i] = fmt.Sprintf("f%d", i)
	}
	h, repo := newTestHandler(nil)
	h.WithQueueClusters(fakeClusters{key: "CVE-1|remediate", ids: ids})

	rec := listWith(h, url.Values{"cluster": {"CVE-1|remediate"}})
	require.Equal(t, http.StatusOK, rec.Code, rec.Body.String())
	require.Equal(t, ids, repo.filter.IDIn, "every finding of the cluster, not a check search")
	var page struct {
		ClusterComplete *bool `json:"cluster_complete"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &page))
	require.NotNil(t, page.ClusterComplete)
	require.False(t, *page.ClusterComplete)

	require.Equal(t, http.StatusNotFound, listWith(h, url.Values{"cluster": {"gone|remediate"}}).Code,
		"an unknown cluster is not every finding")
	require.Equal(t, http.StatusBadRequest, listWith(h, url.Values{"cluster": {"CVE-1|remediate"}, "ids": {"f1"}}).Code)

	h.WithQueueClusters(fakeClusters{err: errors.New("postgres down")})
	require.Equal(t, http.StatusInternalServerError, listWith(h, url.Values{"cluster": {"CVE-1|remediate"}}).Code)

	bare, _ := newTestHandler(nil)
	require.Equal(t, http.StatusBadRequest, listWith(bare, url.Values{"cluster": {"CVE-1|remediate"}}).Code)
}
