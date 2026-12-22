package main

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/llmusage"
	"github.com/vulngraph/vulngraph/internal/llm"
)

// recordingLLM captures the request the metered client sends it.
type recordingLLM struct{ got llm.Request }

func (c *recordingLLM) Complete(_ context.Context, req llm.Request) (*llm.Response, error) {
	c.got = req
	return &llm.Response{}, nil
}

func (c *recordingLLM) Stream(ctx context.Context, req llm.Request, _ func(string)) (*llm.Response, error) {
	return c.Complete(ctx, req)
}

func (c *recordingLLM) Provider() llm.Provider { return "fake" }

// unreachablePool is a pool that builds without connecting; the ledger write
// after a call fails fast and is held in memory, which these tests ignore.
func unreachablePool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), "postgres://u:p@127.0.0.1:1/db")
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	return pool
}

func envOf(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestNewLLMUsage_PurposeModels(t *testing.T) {
	pool := unreachablePool(t)

	for _, bad := range []string{"reason=x", "chatt=x", "chat=", "chat"} {
		_, err := newLLMUsage(context.Background(), pool, envOf(map[string]string{"LLM_PURPOSE_MODELS": bad}))
		require.ErrorContains(t, err, "LLM_PURPOSE_MODELS", bad)
	}

	svc, err := newLLMUsage(context.Background(), pool, envOf(map[string]string{"LLM_PURPOSE_MODELS": "chat=sonnet-x"}))
	require.NoError(t, err)
	next := &recordingLLM{}
	_, err = svc.Client(next, llmusage.PurposeChat).Complete(context.Background(), llm.Request{MaxTokens: 1})
	require.NoError(t, err)
	require.Equal(t, "sonnet-x", next.got.Model, "the route reaches the provider call")

	_, err = svc.Client(next, llmusage.PurposeNLQuery).Complete(context.Background(), llm.Request{MaxTokens: 1})
	require.NoError(t, err)
	require.Empty(t, next.got.Model, "an unrouted purpose is unchanged")

	plain, err := newLLMUsage(context.Background(), pool, envOf(nil))
	require.NoError(t, err)
	_, err = plain.Client(next, llmusage.PurposeChat).Complete(context.Background(), llm.Request{MaxTokens: 1})
	require.NoError(t, err)
	require.Empty(t, next.got.Model, "unset routes nothing")
}
