package finding

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// exclRecorder records the excluded scopes each compliance read was given.
type exclRecorder struct {
	*fakeRepo
	got [][]ExcludedScope
}

func (r *exclRecorder) OpenCheckIDs(ctx context.Context, source string, excl []ExcludedScope) (OpenChecks, error) {
	r.got = append(r.got, excl)
	return r.fakeRepo.OpenCheckIDs(ctx, source, excl)
}

func (r *exclRecorder) OpenResourceCounts(ctx context.Context, pairs []ControlCheck, excl []ExcludedScope) (map[string]ResourceCount, map[string]ResourceCount, error) {
	r.got = append(r.got, excl)
	return r.fakeRepo.OpenResourceCounts(ctx, pairs, excl)
}

func (r *exclRecorder) OpenResourceSets(ctx context.Context, ids []string, excl []ExcludedScope) (map[string]CheckResources, error) {
	r.got = append(r.got, excl)
	return r.fakeRepo.OpenResourceSets(ctx, ids, excl)
}

func (r *exclRecorder) List(ctx context.Context, f Filter) ([]Finding, error) {
	r.got = append(r.got, f.ExcludedScopes)
	return nil, nil
}

// The compliance drill-down (a live-only list) drops the excluded regions
// too; an ordinary list is not a compliance read and is left alone.
func TestService_LiveOnlyListExcludesAdminExcludedRegions(t *testing.T) {
	scopes := []ExcludedScope{{ConnectorID: "c1", Region: "ap-east-1"}}
	rec := &exclRecorder{fakeRepo: &fakeRepo{}}
	svc := NewService(rec).WithExcludedScopes(ExcludedScopesFunc(func(context.Context) ([]ExcludedScope, error) { return scopes, nil }))
	_, err := svc.List(context.Background(), Filter{CheckID: "k", LiveOnly: true})
	require.NoError(t, err)
	_, err = svc.List(context.Background(), Filter{CheckID: "k"})
	require.NoError(t, err)
	require.Equal(t, [][]ExcludedScope{scopes, nil}, rec.got)
}

// Every compliance read drops the admin-excluded regions.
func TestService_ComplianceReadsExcludeAdminExcludedRegions(t *testing.T) {
	ctx := context.Background()
	scopes := []ExcludedScope{{ConnectorID: "c1", Region: "ap-east-1"}}
	rec := &exclRecorder{fakeRepo: &fakeRepo{}}
	svc := NewService(rec).WithExcludedScopes(ExcludedScopesFunc(func(context.Context) ([]ExcludedScope, error) { return scopes, nil }))
	_, err := svc.OpenCheckIDs(ctx, "")
	require.NoError(t, err)
	_, _, err = svc.OpenResourceCounts(ctx, []ControlCheck{{Control: "c", Check: "k"}})
	require.NoError(t, err)
	_, err = svc.OpenResourceSets(ctx, []string{"k"})
	require.NoError(t, err)
	require.Equal(t, [][]ExcludedScope{scopes, scopes, scopes}, rec.got)
}

func TestService_ComplianceExclusionsFailureIsAnError(t *testing.T) {
	ctx := context.Background()
	rec := &exclRecorder{fakeRepo: &fakeRepo{}}
	boom := errors.New("pg down")
	svc := NewService(rec).WithExcludedScopes(ExcludedScopesFunc(func(context.Context) ([]ExcludedScope, error) { return nil, boom }))
	_, err := svc.List(ctx, Filter{LiveOnly: true})
	require.ErrorIs(t, err, boom)
	_, err = svc.OpenCheckIDs(ctx, "")
	require.ErrorIs(t, err, boom)
	_, err = svc.OpenResourcesByCheck(ctx, nil)
	require.ErrorIs(t, err, boom)
	_, _, err = svc.OpenResourceCounts(ctx, nil)
	require.ErrorIs(t, err, boom)
	_, err = svc.OpenGradeCounts(ctx, nil, nil)
	require.ErrorIs(t, err, boom)
	_, err = svc.OpenResourceSets(ctx, nil)
	require.ErrorIs(t, err, boom)
	require.Empty(t, rec.got)
}
