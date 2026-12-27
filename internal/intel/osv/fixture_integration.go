//go:build integration

package osv

import "net/http/httptest"

// NewFixtureClient runs the ordinary batch and hydration requests against an
// in-process OSV test server. Only integration builds expose this constructor.
func NewFixtureClient(server *httptest.Server) *Client {
	return &Client{client: server.Client(), baseURL: server.URL, partAdvisories: maxPartAdvisories, cacheBytes: maxCacheBytes}
}
