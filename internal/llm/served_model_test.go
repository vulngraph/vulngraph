package llm

import (
	"context"
	"fmt"
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOpenAI_RecordsTheModelThatAnswered(t *testing.T) {
	tests := []struct {
		name, body, want string
	}{
		{"gateway routed elsewhere", `{"model":"routed-model","choices":[{"message":{"content":"ok"},"finish_reason":"stop"}]}`, "routed-model"},
		{"server omits the model", `{"choices":[{"message":{"content":"ok"},"finish_reason":"stop"}]}`, "m-big"},
		{"server sends an empty model", `{"model":"","choices":[{"message":{"content":"ok"},"finish_reason":"stop"}]}`, "m-big"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, _ := newTestOpenAI(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, tt.body) })
			resp, err := c.Complete(context.Background(), Request{Messages: []Message{UserText("x")}, MaxTokens: 5})
			require.NoError(t, err)
			require.Equal(t, tt.want, resp.Model)
		})
	}
}

func TestOpenAI_StreamRecordsTheModelThatAnswered(t *testing.T) {
	stream := "data: {\"model\":\"first-model\",\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n" +
		"data: {\"model\":\"routed-model\",\"choices\":[{\"delta\":{\"content\":\"!\"}}]}\n\n" +
		"data: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\n" +
		"data: [DONE]\n\n"
	c, _ := newTestOpenAI(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, stream) })
	resp, err := c.Stream(context.Background(), Request{Messages: []Message{UserText("x")}, MaxTokens: 5}, nil)
	require.NoError(t, err)
	require.Equal(t, "routed-model", resp.Model, "the last non-empty chunk wins; a later chunk without a model must not erase it")

	plain, _ := newTestOpenAI(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
	})
	resp, err = plain.Stream(context.Background(), Request{Messages: []Message{UserText("x")}, MaxTokens: 5}, nil)
	require.NoError(t, err)
	require.Equal(t, "m-big", resp.Model)
}

func TestClients_ResolveModel(t *testing.T) {
	cfg := Config{Model: "big", FastModel: "small"}
	for _, c := range []ModelResolver{newOpenAI(cfg), newAnthropic(cfg)} {
		require.Equal(t, "big", c.ResolveModel(Request{}))
		require.Equal(t, "small", c.ResolveModel(Request{Tier: TierFast}))
		require.Equal(t, "pin", c.ResolveModel(Request{Model: "pin", Tier: TierFast}))
	}
}
