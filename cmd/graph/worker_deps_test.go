package main

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/graphstore"
)

// An engine the operator asked for (LADYBUG_INTERNAL_PORT set) that fails to
// open stops the worker. Returning nil would be indistinguishable from "no
// graph configured", and reach and blast-radius signals would silently vanish.
func TestOpenGraphDB_RequestedEngineThatFailsStopsStartup(t *testing.T) {
	failing := func(int, int, string) (*graphstore.Service, error) {
		return nil, errors.New("buffer pool allocation failed")
	}
	env := map[string]string{"LADYBUG_INTERNAL_PORT": "8090"}
	db, err := openGraphDBWith(func(k string) string { return env[k] }, failing)
	require.ErrorContains(t, err, "LADYBUG_INTERNAL_PORT")
	require.ErrorContains(t, err, "buffer pool allocation failed")
	assert.Nil(t, db)
}

func TestOpenGraphDB_UnsetPortIsDisabledNotAnError(t *testing.T) {
	called := false
	opener := func(int, int, string) (*graphstore.Service, error) {
		called = true
		return nil, errors.New("must not be called")
	}
	db, err := openGraphDBWith(func(string) string { return "" }, opener)
	require.NoError(t, err)
	assert.Nil(t, db)
	assert.False(t, called, "no engine is opened when none was requested")
}

// ADJUDICATOR_ENABLED spends LLM budget, so "false" must not turn it on.
func TestSeverityAdjudicatorSwitch(t *testing.T) {
	for _, v := range []string{"", "false", "0", "no"} {
		adj, err := severityAdjudicator(t.Context(), func(k string) string {
			return map[string]string{"ADJUDICATOR_ENABLED": v}[k]
		}, nil, nil)
		require.NoErrorf(t, err, "value %q", v)
		assert.Nilf(t, adj, "value %q", v)
	}
	_, err := severityAdjudicator(t.Context(), func(k string) string {
		return map[string]string{"ADJUDICATOR_ENABLED": "ture"}[k]
	}, nil, nil)
	require.ErrorContains(t, err, "ADJUDICATOR_ENABLED")
}
