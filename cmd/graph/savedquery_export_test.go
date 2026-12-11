package main

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/savedquery"
	"github.com/vulngraph/vulngraph/internal/cypher/corpus"
)

type stubSavedQueries []savedquery.SavedQuery

func (s stubSavedQueries) List(context.Context) ([]savedquery.SavedQuery, error) { return s, nil }

// The export is the corpus format, ordered by id, scrubbed with one
// placeholder per value across queries, and without names or descriptions.
func TestExportSavedQueries(t *testing.T) {
	repo := stubSavedQueries{
		{ID: "b", Name: "alice's secret detection", Cypher: "MATCH (r:IamRole {account_id: '123456789012'}) RETURN r"},
		{ID: "a", Name: "n", Description: "d", Cypher: "MATCH (a:Asset) WHERE a.account_id = '123456789012' AND a.provider = 'aws' RETURN a"},
	}
	var b strings.Builder
	require.NoError(t, exportSavedQueries(context.Background(), repo, &b))
	require.NotContains(t, b.String(), "123456789012")
	require.NotContains(t, b.String(), "alice")
	require.Equal(t, []corpus.Entry{
		{ID: "saved-1", Query: "MATCH (a:Asset) WHERE a.account_id = 'id-1' AND a.provider = 'aws' RETURN a"},
		{ID: "saved-2", Query: "MATCH (r:IamRole {account_id: 'id-1'}) RETURN r"},
	}, corpus.Parse(b.String()))
}

func TestSavedQueryCmdRequiresScrub(t *testing.T) {
	err := savedQueryCmd(context.Background(), []string{"export"}, func(string) string { return "" }, nil)
	require.ErrorContains(t, err, "--scrub is required")
	require.ErrorContains(t, savedQueryCmd(context.Background(), nil, nil, nil), "usage")
	require.ErrorContains(t, savedQueryCmd(context.Background(), []string{"export", "--bogus"}, nil, nil), "usage")
}
