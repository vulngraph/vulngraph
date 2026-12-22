package llmusage

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/llm"
)

func TestClient_StreamTierCallIsReservedAtTheResolvedModelsPrice(t *testing.T) {
	prices := PriceTable{"*": {}, "claude-opus": {Input: 1, Output: 1}}
	svc := NewService(&fakeRepo{spend: Spend{TotalMicroUSD: 99}}, prices, Budget{MonthlyMicroUSD: 100})
	svc.now = func() time.Time { return now }
	next := &resolvingClient{strong: "claude-opus-5", resp: &llm.Response{}}

	_, err := svc.Client(next, PurposeReason).Stream(context.Background(), llm.Request{MaxTokens: 5}, nil)
	require.ErrorIs(t, err, llm.ErrBudgetExceeded)
}

func TestRecord_ChargesTheDearerOfRequestedAndServedModel(t *testing.T) {
	usage := llm.Usage{OutputTokens: 1000, Reported: true}
	tests := []struct {
		name      string
		prices    PriceTable
		requested string
		served    string
		wantCost  int64
	}{
		{"reported name missing from the table: the high default, never below the requested price",
			PriceTable{"gpt-5": {Output: 10}}, "gpt-5", "openai/gpt-5", 75000},
		{"reported name priced explicitly by the operator",
			PriceTable{"gpt-5": {Output: 10}, "openai/gpt-5": {Output: 12}}, "gpt-5", "openai/gpt-5", 12000},
		{"free star must not make a priced requested model free",
			PriceTable{"*": {}, "gpt-5": {Output: 10}}, "gpt-5", "gateway-alias", 10000},
		{"explicitly priced alias served for an unlisted request under a free star",
			PriceTable{"*": {}, "alias-big": {Output: 10}}, "local", "alias-big", 10000},
		{"served model dearer than requested is charged",
			PriceTable{"cheap": {Output: 1}, "dear": {Output: 10}}, "cheap", "dear", 10000},
		{"served model cheaper than requested still charges the reserved price",
			PriceTable{"cheap": {Output: 1}, "dear": {Output: 10}}, "dear", "cheap", 10000},
		{"empty requested model adds no default price",
			PriceTable{"known": {Output: 1}}, "", "known", 1000},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			repo := &fakeRepo{}
			svc := NewService(repo, tt.prices, Budget{})
			next := &resolvingClient{resp: &llm.Response{Model: tt.served, Usage: usage}}
			_, err := svc.Client(next, PurposeChat).Complete(context.Background(), llm.Request{Model: tt.requested, MaxTokens: 1000})
			require.NoError(t, err)
			require.Equal(t, tt.served, repo.inserted[0].Model, "the ledger keeps the served name")
			require.Equal(t, tt.wantCost, repo.inserted[0].CostMicroUSD)
		})
	}
}

func TestPriceTable_Explicit(t *testing.T) {
	table := PriceTable{"*": {}, "claude-opus": {Input: 1}}
	require.False(t, table.Explicit("*"), "\"*\" is the fallback, not a match")
	require.False(t, PriceTable{"": {Input: 1}}.Explicit("gpt-5"), "an empty key never matches")
	require.True(t, table.Explicit("claude-opus"))
	require.True(t, table.Explicit("claude-opus-5-5"), "a prefix key counts")
	require.False(t, table.Explicit("gpt-5"), "only \"*\" prices it")
	require.False(t, PriceTable{}.Explicit("gpt-5"), "only the default prices it")
}
