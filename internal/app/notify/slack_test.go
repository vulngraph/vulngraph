package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type captureTransport struct{ body []byte }

func (c *captureTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	c.body = b
	return &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(strings.NewReader(`{"ok":true}`)),
		Header:     http.Header{},
	}, nil
}

// The Slack attachment names the product: the footer and the default link
// label say Vulngraph.
func TestSlackPost_NamesVulngraph(t *testing.T) {
	tr := &captureTransport{}
	c := &slackClient{http: &http.Client{Transport: tr}}
	n := Notification{EventType: EventTest, Title: "t", LinkURL: "https://vg.example/findings/1"}

	require.NoError(t, c.post(context.Background(), Channel{SlackChannel: "#sec", BotToken: "x"}, n, time.Unix(0, 0)))

	var msg slackMessage
	require.NoError(t, json.Unmarshal(tr.body, &msg))
	require.Len(t, msg.Attachments, 1)
	att := msg.Attachments[0]
	require.Equal(t, "Vulngraph · "+string(EventTest), att.Footer)
	require.Len(t, att.Fields, 1)
	require.Equal(t, "<https://vg.example/findings/1|View in Vulngraph>", att.Fields[0].Value)
}

// Text taken from a finding is escaped, so a title, message, field or link
// label carrying Slack control syntax renders as literal text; the link the
// code builds stays a link.
func TestSlackPost_EscapesControlSequences(t *testing.T) {
	tr := &captureTransport{}
	c := &slackClient{http: &http.Client{Transport: tr}}
	n := Notification{
		EventType: EventTest,
		Title:     "<!channel> bucket <https://evil.example|open>",
		Message:   "a & b <@U123>",
		Fields:    []Field{{Label: "<!here>", Value: "<https://x|y>"}},
		LinkURL:   "https://vg.example/findings/1?a=1|b>",
		LinkText:  "<!everyone>",
	}

	require.NoError(t, c.post(context.Background(), Channel{SlackChannel: "#sec", BotToken: "x"}, n, time.Unix(0, 0)))

	var msg slackMessage
	require.NoError(t, json.Unmarshal(tr.body, &msg))
	require.Equal(t, ":information_source: &lt;!channel&gt; bucket &lt;https://evil.example|open&gt;", msg.Text)
	att := msg.Attachments[0]
	require.Equal(t, "&lt;!channel&gt; bucket &lt;https://evil.example|open&gt;", att.Title)
	require.Equal(t, "a &amp; b &lt;@U123&gt;", att.Text)
	require.Len(t, att.Fields, 2)
	require.Equal(t, "&lt;!here&gt;", att.Fields[0].Title)
	require.Equal(t, "&lt;https://x|y&gt;", att.Fields[0].Value)
	require.Equal(t, "<https://vg.example/findings/1?a=1%7Cb&gt;|&lt;!everyone&gt;>", att.Fields[1].Value)
}
