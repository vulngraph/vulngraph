package llmusage

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/llm"
)

// resolvingClient is a backend that resolves the tier to a configured model
// and remembers the request it was sent.
type resolvingClient struct {
	resp         *llm.Response
	fast, strong string
	got          llm.Request
	err          error
}

func (c *resolvingClient) Provider() llm.Provider { return "fake" }

func (c *resolvingClient) ResolveModel(req llm.Request) string {
	if req.Tier == llm.TierFast {
		return c.fast
	}
	return c.strong
}

func (c *resolvingClient) Complete(_ context.Context, req llm.Request) (*llm.Response, error) {
	c.got = req
	return c.resp, c.err
}

func (c *resolvingClient) Stream(ctx context.Context, req llm.Request, _ func(string)) (*llm.Response, error) {
	return c.Complete(ctx, req)
}

func TestClient_TierCallIsReservedAtTheResolvedModelsPrice(t *testing.T) {
	// A free local model by "*" and a priced Claude by prefix: a tier call
	// must not be reserved at the free "*" price.
	prices := PriceTable{"*": {}, "claude-opus": {Input: 1, Output: 1}}
	repo := &fakeRepo{spend: Spend{TotalMicroUSD: 99}}
	svc := NewService(repo, prices, Budget{MonthlyMicroUSD: 100})
	svc.now = func() time.Time { return now }
	next := &resolvingClient{strong: "claude-opus-5", resp: &llm.Response{}}

	_, err := svc.Client(next, PurposeReason).Complete(context.Background(), llm.Request{MaxTokens: 5})
	require.ErrorIs(t, err, llm.ErrBudgetExceeded, "5 output tokens at $1/M pass the cap only at the free price")

	free := &resolvingClient{strong: "local-model", resp: &llm.Response{}}
	_, err = svc.Client(free, PurposeReason).Complete(context.Background(), llm.Request{MaxTokens: 5})
	require.NoError(t, err, "a model the table prices at zero by \"*\" still reserves nothing")
}

func TestClient_UnresolvedModelStaysUnknown(t *testing.T) {
	repo := &fakeRepo{}
	svc := newSvc(repo, Budget{})
	next := &countingClient{resp: &llm.Response{}}
	_, err := svc.Client(next, PurposeChat).Complete(context.Background(), llm.Request{MaxTokens: 1})
	require.NoError(t, err)
	require.Equal(t, "unknown", repo.inserted[0].Model)
}

func TestClient_FailedCallIsRecordedUnderTheResolvedModel(t *testing.T) {
	repo := &fakeRepo{}
	svc := newSvc(repo, Budget{})
	next := &resolvingClient{fast: "haiku-x", strong: "opus-x", err: errors.New("boom")}

	_, err := svc.Client(next, PurposeCTTriage).Complete(context.Background(), llm.Request{Tier: llm.TierFast, MaxTokens: 1})
	require.Error(t, err)
	require.Len(t, repo.inserted, 1)
	require.Equal(t, "haiku-x", repo.inserted[0].Model)
	require.True(t, repo.inserted[0].Failed)
}

func TestClient_PurposeRouting(t *testing.T) {
	routes := PurposeModels{PurposeChat: "sonnet-x"}
	tests := []struct {
		name    string
		purpose Purpose
		req     llm.Request
		want    string
	}{
		{"routed purpose uses its model", PurposeChat, llm.Request{}, "sonnet-x"},
		{"routed model beats the tier", PurposeChat, llm.Request{Tier: llm.TierFast}, "sonnet-x"},
		{"a caller's pin beats the route", PurposeChat, llm.Request{Model: "pinned"}, "pinned"},
		{"unrouted purpose uses its tier", PurposeNLQuery, llm.Request{}, "opus-x"},
		{"unrouted fast tier", PurposeCTTriage, llm.Request{Tier: llm.TierFast}, "haiku-x"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := &fakeRepo{}
			next := &resolvingClient{fast: "haiku-x", strong: "opus-x", resp: &llm.Response{}}
			c := newSvc(repo, Budget{}).WithPurposeModels(routes).Client(next, tt.purpose)
			_, err := c.Complete(context.Background(), tt.req)
			require.NoError(t, err)
			require.Equal(t, tt.want, next.got.Model, "the model the backend is sent")
			require.Equal(t, tt.want, repo.inserted[0].Model, "the model the ledger records")
		})
	}
}

func TestClient_StreamRoutesToo(t *testing.T) {
	next := &resolvingClient{strong: "opus-x", resp: &llm.Response{}}
	c := newSvc(&fakeRepo{}, Budget{}).WithPurposeModels(PurposeModels{PurposeRefine: "m-r"}).Client(next, PurposeRefine)
	_, err := c.Stream(context.Background(), llm.Request{}, nil)
	require.NoError(t, err)
	require.Equal(t, "m-r", next.got.Model)
}

func TestParsePurposeModels(t *testing.T) {
	good, err := ParsePurposeModels(" chat = sonnet-x , ct_triage=openrouter/a:b ")
	require.NoError(t, err)
	require.Equal(t, PurposeModels{PurposeChat: "sonnet-x", PurposeCTTriage: "openrouter/a:b"}, good)

	empty, err := ParsePurposeModels("  ")
	require.NoError(t, err)
	require.Empty(t, empty)

	for name, raw := range map[string]string{
		"pinned reason":     "reason=x",
		"pinned adjudicate": "adjudicate=x",
		"pinned drift":      "drift_analysis=x",
		"unknown purpose":   "chatt=x",
		"retired purpose":   "template_gen=x",
		"empty model":       "chat=",
		"blank model":       "chat=  ",
		"no equals":         "chat",
		"empty purpose":     "=x",
		"trailing comma":    "chat=x,",
		"duplicate":         "chat=x,chat=y",
	} {
		_, err := ParsePurposeModels(raw)
		require.Error(t, err, name)
		require.Contains(t, err.Error(), "LLM_PURPOSE_MODELS", name)
	}
	_, err = ParsePurposeModels("reason=x")
	require.ErrorContains(t, err, "pinned")
}
