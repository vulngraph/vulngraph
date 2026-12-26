package main

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/costdata"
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
	}, nil, nil, nil)
	require.NoError(t, err)
	require.NotNil(t, off)
	require.False(t, off.Enabled)
	require.NotNil(t, off.Costs)

	_, err = costCollectDeps(func(k string) string {
		return map[string]string{"OFFLINE_MODE": "maybe"}[k]
	}, nil, nil, nil)
	require.Error(t, err)

	on, err := costCollectDeps(func(string) string { return "" }, nil, nil, nil)
	require.NoError(t, err)
	require.NotNil(t, on)
	require.True(t, on.Enabled)
	require.NotNil(t, on.Costs)
	require.NotNil(t, on.AWSConfig)
	require.NotNil(t, on.Security, "the security spend rules run after every collection")

	_, err = costCollectDeps(func(k string) string {
		return map[string]string{"COST_SECURITY_MIN_DAILY_USD": "twenty"}[k]
	}, nil, nil, nil)
	require.Error(t, err, "a malformed threshold stops the worker instead of silently using the default")
}

func TestCostSecurityThresholds(t *testing.T) {
	def := costdata.DefaultSecurityThresholds()
	cases := []struct {
		name    string
		env     map[string]string
		want    func(*costdata.SecurityThresholds)
		wantErr bool
	}{
		{name: "defaults", env: nil, want: func(*costdata.SecurityThresholds) {}},
		{name: "every setting", env: map[string]string{
			"COST_SECURITY_MIN_DAILY_USD": "5.5", "COST_SECURITY_SPIKE_MULTIPLE": "4", "COST_SECURITY_MIN_BASELINE_DAYS": "14",
			"COST_SECURITY_EVAL_DAYS": "3", "COST_SECURITY_INSTANCE_CLASSES": "P, G ,trn", "COST_SECURITY_ALLOWED_REGIONS": "us-east-1,eu-west-1",
		}, want: func(th *costdata.SecurityThresholds) {
			th.MinDailyUSD, th.SpikeMultiple, th.MinBaselineDays, th.EvalDays = 5.5, 4, 14, 3
			th.InstanceClasses = []string{"p", "g", "trn"}
			th.AllowedRegions = []string{"us-east-1", "eu-west-1"}
		}},
		{name: "blank list empties the watched classes", env: map[string]string{"COST_SECURITY_INSTANCE_CLASSES": " "}, want: func(th *costdata.SecurityThresholds) {
			th.InstanceClasses = []string{}
		}},
		{name: "not a number", env: map[string]string{"COST_SECURITY_MIN_DAILY_USD": "x"}, wantErr: true},
		{name: "negative floor", env: map[string]string{"COST_SECURITY_MIN_DAILY_USD": "-1"}, wantErr: true},
		{name: "NaN multiple", env: map[string]string{"COST_SECURITY_SPIKE_MULTIPLE": "NaN"}, wantErr: true},
		{name: "multiple below one", env: map[string]string{"COST_SECURITY_SPIKE_MULTIPLE": "0.5"}, wantErr: true},
		{name: "zero eval days", env: map[string]string{"COST_SECURITY_EVAL_DAYS": "0"}, wantErr: true},
		{name: "window too small for both", env: map[string]string{"COST_SECURITY_EVAL_DAYS": "14", "COST_SECURITY_MIN_BASELINE_DAYS": "20"}, wantErr: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := costSecurityThresholds(func(k string) string { return tc.env[k] })
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			want := def
			tc.want(&want)
			require.Equal(t, want, got)
		})
	}
}
