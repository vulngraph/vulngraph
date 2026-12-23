package main

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCostCollectEnabled(t *testing.T) {
	cases := []struct {
		env     map[string]string
		want    bool
		wantErr bool
	}{
		{env: nil, want: true},
		{env: map[string]string{"COST_COLLECT_DISABLED": "true"}, want: false},
		{env: map[string]string{"COST_COLLECT_DISABLED": "1"}, want: false},
		{env: map[string]string{"COST_COLLECT_DISABLED": "false"}, want: true},
		{env: map[string]string{"OFFLINE_MODE": "true"}, want: false},
		{env: map[string]string{"COST_COLLECT_DISABLED": "ture"}, wantErr: true},
		{env: map[string]string{"OFFLINE_MODE": "maybe"}, wantErr: true},
	}
	for _, tc := range cases {
		got, err := costCollectEnabled(func(k string) string { return tc.env[k] })
		if tc.wantErr {
			require.Errorf(t, err, "env %v", tc.env)
			require.Falsef(t, got, "env %v: an unreadable switch must not collect", tc.env)
			continue
		}
		require.NoErrorf(t, err, "env %v", tc.env)
		require.Equalf(t, tc.want, got, "env %v", tc.env)
	}
}

// Switched off, the deps say so (the job records it and makes no AWS call);
// either way every dep is set, since a nil one would panic mid-run instead.
func TestCostCollectDeps(t *testing.T) {
	off, err := costCollectDeps(func(k string) string {
		return map[string]string{"COST_COLLECT_DISABLED": "true"}[k]
	}, nil, nil)
	require.NoError(t, err)
	require.NotNil(t, off)
	require.False(t, off.Enabled)
	require.NotNil(t, off.Costs)

	_, err = costCollectDeps(func(k string) string {
		return map[string]string{"OFFLINE_MODE": "maybe"}[k]
	}, nil, nil)
	require.Error(t, err)

	on, err := costCollectDeps(func(string) string { return "" }, nil, nil)
	require.NoError(t, err)
	require.NotNil(t, on)
	require.True(t, on.Enabled)
	require.NotNil(t, on.Costs)
	require.NotNil(t, on.AWSConfig)
}
