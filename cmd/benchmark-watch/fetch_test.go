package main

import (
	"bytes"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestFetchPublicGitHubListing(t *testing.T) {
	const listing = githubAPI + "aquasecurity/kube-bench/contents/cfg"
	for _, tc := range []struct {
		name, url, token string
		statuses         []int
		headers          http.Header
		wantAuth         []string
	}{
		{"token succeeds", listing, "example", []int{200}, nil, []string{"Bearer example"}},
		{"public fallback", listing, "example", []int{403, 200}, nil, []string{"Bearer example", ""}},
		{"public also forbidden", listing, "example", []int{403, 403}, nil, []string{"Bearer example", ""}},
		{"anonymous forbidden", listing, "", []int{403}, nil, []string{""}},
		{"upstream error", listing, "example", []int{500}, nil, []string{"Bearer example"}},
		{"primary rate limit", listing, "example", []int{403}, http.Header{"X-Ratelimit-Remaining": {"0"}}, []string{"Bearer example"}},
		{"secondary rate limit", listing, "example", []int{403}, http.Header{"Retry-After": {"60"}}, []string{"Bearer example"}},
		{"raw host", githubRaw + "aquasecurity/kube-bench/main/cfg/config.yaml", "example", []int{403}, nil, []string{""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("GITHUB_TOKEN", tc.token)
			var auth []string
			var log bytes.Buffer
			client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				require.Equal(t, tc.url, r.URL.String())
				require.Less(t, len(auth), len(tc.statuses))
				status := tc.statuses[len(auth)]
				auth = append(auth, r.Header.Get("Authorization"))
				return &http.Response{StatusCode: status, Header: tc.headers, Body: io.NopCloser(strings.NewReader("listing"))}, nil
			})}
			f := &fetcher{client: client, log: &log}
			got, err := f.get(t.Context(), tc.url)
			require.Equal(t, tc.wantAuth, auth)
			if tc.statuses[len(tc.statuses)-1] == http.StatusOK {
				require.NoError(t, err)
				require.Equal(t, "listing", string(got))
			} else {
				require.Error(t, err)
				require.Empty(t, got)
			}
			require.NotContains(t, log.String(), "example")
		})
	}
}
