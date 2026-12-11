package main

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/runtimeevent"
)

// A RUNTIME_EVENT_FINDINGS typo stops serve rather than silently leaving
// alerts off or on.
func TestRuntimeEventService_RefusesUnknownMode(t *testing.T) {
	env := func(v string) func(string) string {
		return func(k string) string {
			if k == "RUNTIME_EVENT_FINDINGS" {
				return v
			}
			return ""
		}
	}
	_, err := runtimeEventService(env("high"), nil, nil, nil, nil, nil, nil)
	require.ErrorIs(t, err, runtimeevent.ErrPromotionMode)
	for _, v := range []string{"", "off", "critical", "Critical"} {
		svc, err := runtimeEventService(env(v), nil, nil, nil, nil, nil, nil)
		require.NoError(t, err, v)
		require.NotNil(t, svc)
	}
}
