package estate

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/collect"
)

type scopedFixture struct{}

func (scopedFixture) Collect(context.Context, map[string]string) (collect.Result, error) {
	return collect.Result{}, nil
}

func (scopedFixture) PlanScopes(context.Context, map[string]string) ([][]string, error) {
	return nil, nil
}

func (scopedFixture) CollectScopes(context.Context, map[string]string, []string) (collect.Part, error) {
	return collect.Part{}, nil
}

func (scopedFixture) Join(context.Context, map[string]string, []collect.Part, []string) (collect.Result, error) {
	var result collect.Result
	result.MarkComplete("acme/other/github:sbom", []string{"package"}, 1)
	result.MarkComplete("acme/unread/github:sbom", []string{"package"}, 1)
	return result, nil
}

func TestGitHubRouterKeepsUnreadClaimsOutWithoutChangingJoin(t *testing.T) {
	router := &GitHubRouter{}
	router.SetReal(scopedFixture{})
	result, err := router.Join(t.Context(), nil, nil, []string{"acme/unread"})
	require.NoError(t, err)
	require.Len(t, result.CompletedEnumerations, 2)
	kept := router.Last().CompletedEnumerations
	require.Len(t, kept, 1)
	require.Equal(t, "acme/other/github:sbom", kept[0].Scope)
}

func TestGitHubRouterConcurrentAccess(t *testing.T) {
	router := &GitHubRouter{}
	router.SetReal(scopedFixture{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if p := recover(); p != nil {
					t.Errorf("router panic: %v", p)
				}
			}()
			for range 100 {
				router.SetReal(scopedFixture{})
				if _, err := router.Join(t.Context(), nil, nil, []string{"acme/unread"}); err != nil {
					t.Errorf("Join: %v", err)
				}
				_ = router.Last()
			}
		}()
	}
	wg.Wait()
}
