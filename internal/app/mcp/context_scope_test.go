package mcp

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/auth"
)

func TestParseContextScope(t *testing.T) {
	scoped := limitedCtx(auth.CredentialLimits{Accounts: []string{"111"}})
	_, err := parseContextScope(viewerCtx(), nil, true)
	require.ErrorIs(t, err, errInvalidParams)
	_, err = parseContextScope(viewerCtx(), nil, false)
	require.NoError(t, err)
	for _, key := range []string{"repo", "owner", "service"} {
		v := "test"
		if key == "repo" {
			v = "org/repo"
		}
		_, err = parseContextScope(scoped, map[string]any{key: v, "account_id": "111"}, true)
		require.ErrorIs(t, err, errInvalidParams, key)
		require.Contains(t, err.Error(), "account-limited")
	}
	_, err = parseContextScope(scoped, map[string]any{"account_id": "222"}, true)
	require.Equal(t, errOutOfScope("account", "222").Error(), err.Error())
	for _, args := range []map[string]any{{"asset_ids": []any{}}, {"asset_ids": nil}, {"asset_ids": []any{"x", ""}}, {"repo": "org/"}, {"tag": "key"}, {"paths": []any{"path"}}} {
		_, err = parseContextScope(viewerCtx(), args, true)
		require.ErrorIs(t, err, errInvalidParams, args)
	}
	many := make([]any, 26)
	for i := range many {
		many[i] = strings.Repeat("a", i+1)
	}
	_, err = parseContextScope(viewerCtx(), map[string]any{"asset_ids": many}, true)
	require.ErrorIs(t, err, errInvalidParams)
	s, err := parseContextScope(scoped, map[string]any{"account_id": "111", "tag": "env=prod", "asset_ids": []any{"a"}}, true)
	require.NoError(t, err)
	require.Equal(t, []string{"a"}, s.AssetIDs)
}
