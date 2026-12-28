//go:build integration

package github

import "net/http/httptest"

// UseFixture points the collector at an in-process GitHub test server
// (internal/invariants/conformance.GitHub): its client trusts the server's
// certificate and dials loopback, which the production client refuses. Only
// integration builds expose it; the invariant suite calls it on the
// production-wired collector it finds in the worker's registry.
func (c *Collector) UseFixture(server *httptest.Server) {
	c.client = server.Client()
	c.baseURL = server.URL
}
