package notify

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/pkg/safenet"
)

type failingTransport struct{}

func (failingTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("connection refused")
}

// A failed delivery must not leak the secret webhook URL into last_error,
// which GET /api/alerts/channels returns to every viewer.
func TestDeliver_FailedWebhookDoesNotStoreURL(t *testing.T) {
	const secretURL = "https://hooks.example.com/services/T000/B000/s3cr3t-token"
	client := safenet.New(time.Second)
	client.Transport = failingTransport{}
	repo := &fakeRepo{channels: []Channel{{ID: "w", Type: TypeWebhook, Enabled: true, WebhookURL: secretURL}}}
	svc := &Service{repo: repo, webhook: &webhookClient{http: client}, now: time.Now}

	delivered, err := svc.Deliver(context.Background(), Notification{EventType: EventFinding, Title: "t"})
	require.NoError(t, err)
	require.Zero(t, delivered)
	require.Equal(t, []string{"error"}, repo.statuses)
	require.Contains(t, repo.errMsgs[0], "connection refused")
	require.NotContains(t, repo.errMsgs[0], "s3cr3t-token")
	require.NotContains(t, repo.errMsgs[0], "hooks.example.com")
}

// A stored URL that no longer parses fails at request build, and that
// *url.Error carries the whole URL; it must be scrubbed the same way.
func TestPost_UnparseableURLDoesNotLeakIt(t *testing.T) {
	const secretURL = "https://hooks.example.com/services/s3cr3t-token\n"
	c := &webhookClient{http: safenet.New(time.Second)}
	err := c.post(context.Background(), Channel{WebhookURL: secretURL}, Notification{EventType: EventFinding}, time.Now())
	require.Error(t, err)
	require.NotContains(t, err.Error(), "s3cr3t-token")
	require.NotContains(t, err.Error(), "hooks.example.com")
}

func TestWithoutURL(t *testing.T) {
	inner := errors.New("dial tcp: blocked")
	err := withoutURL(&url.Error{Op: "Post", URL: "https://x.example/secret", Err: inner})
	require.Equal(t, "Post: dial tcp: blocked", err.Error())
	require.ErrorIs(t, err, inner)

	plain := errors.New("plain")
	require.Equal(t, plain, withoutURL(plain))
}

func TestCreateValidatesWebhookURL(t *testing.T) {
	for _, tc := range []struct {
		url     string
		wantErr bool
	}{
		{"https://hooks.example.com/x", false},
		{"http://hooks.example.com:80/x", false},
		{"ftp://hooks.example.com/x", true},
		{"https://hooks.example.com:8443/x", true},
		{"https:///no-host", true},
		{"://bad", true},
	} {
		t.Run(tc.url, func(t *testing.T) {
			repo := &fakeRepo{}
			svc := &Service{repo: repo, now: time.Now}
			_, err := svc.Create(context.Background(), Channel{Type: TypeWebhook, WebhookURL: tc.url})
			if tc.wantErr {
				require.ErrorIs(t, err, ErrInvalidURL)
				require.Empty(t, repo.created, "an invalid URL must not be stored")
				return
			}
			require.NoError(t, err)
			require.Len(t, repo.created, 1)
		})
	}
}

func TestUpdateValidatesWebhookURL(t *testing.T) {
	repo := &fakeRepo{channels: []Channel{{ID: "w", Type: TypeWebhook}}}
	svc := &Service{repo: repo, now: time.Now}

	_, err := svc.Update(context.Background(), Channel{ID: "w", WebhookURL: "https://hooks.example.com:22/x"})
	require.ErrorIs(t, err, ErrInvalidURL)
	require.Empty(t, repo.updated)

	_, err = svc.Update(context.Background(), Channel{ID: "w"})
	require.NoError(t, err, "an empty URL keeps the stored secret")
	_, err = svc.Update(context.Background(), Channel{ID: "w", WebhookURL: "https://hooks.example.com/x"})
	require.NoError(t, err)
	require.Len(t, repo.updated, 2)
}

// A webhook whose host resolves to an internal address fails with an SSRF
// refusal; last_error (viewer-readable) says it was blocked but not the
// address the host resolved to.
func TestWithoutURL_SSRFRefusalDropsResolvedAddress(t *testing.T) {
	dialErr := &net.OpError{Op: "dial", Net: "tcp",
		Err: errors.New("safenet: SSRF blocked — hooks.example.com resolves to private address 10.20.30.40")}
	err := withoutURL(&url.Error{Op: "Post", URL: "https://hooks.example.com/s3cr3t", Err: dialErr})
	require.NotContains(t, err.Error(), "10.20.30.40")
	require.NotContains(t, err.Error(), "s3cr3t")
	require.Contains(t, err.Error(), "blocked")

	repo := &fakeRepo{channels: []Channel{{ID: "w", Type: TypeWebhook, Enabled: true, WebhookURL: "https://127.0.0.1/hook"}}}
	svc := &Service{repo: repo, webhook: &webhookClient{http: safenet.New(time.Second)}, now: time.Now}
	_, err = svc.Deliver(context.Background(), Notification{EventType: EventFinding, Title: "t"})
	require.NoError(t, err)
	require.Equal(t, []string{"error"}, repo.statuses)
	require.Contains(t, repo.errMsgs[0], "blocked")
	require.NotContains(t, repo.errMsgs[0], "127.0.0.1")
}

// A PUT carrying the other type's secret field would re-seal the config with
// only that field and wipe the channel's own secret: refused, 400, unwritten.
func TestUpdate_CrossTypeSecretRefused(t *testing.T) {
	repo := &fakeRepo{channels: []Channel{{ID: "s", Type: TypeSlack}, {ID: "w", Type: TypeWebhook}}}
	svc := &Service{repo: repo, now: time.Now}
	ctx := context.Background()

	_, err := svc.Update(ctx, Channel{ID: "s", WebhookURL: "https://hooks.example.com/x"})
	require.ErrorIs(t, err, ErrSecretTypeMismatch)
	_, err = svc.Update(ctx, Channel{ID: "w", BotToken: "xoxb-placeholder"})
	require.ErrorIs(t, err, ErrSecretTypeMismatch)
	_, err = svc.Update(ctx, Channel{ID: "missing", BotToken: "xoxb-placeholder"})
	require.ErrorIs(t, err, ErrNotFound)
	require.Empty(t, repo.updated)

	_, err = svc.Update(ctx, Channel{ID: "s", BotToken: "xoxb-placeholder"})
	require.NoError(t, err)
	_, err = svc.Update(ctx, Channel{ID: "w", WebhookURL: "https://hooks.example.com/x"})
	require.NoError(t, err)
	require.Len(t, repo.updated, 2)

	h := NewHandler(svc)
	req := httptest.NewRequest(http.MethodPut, "/api/alerts/channels/s", strings.NewReader(`{"webhook_url":"https://hooks.example.com/x"}`))
	req.SetPathValue("id", "s")
	rec := httptest.NewRecorder()
	h.Update(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Len(t, repo.updated, 2)
}

// A test send that fails before delivery (a secret that will not open, a
// database error) answers a generic 500; only a delivery failure carries its
// message back as a 400.
func TestTest_InternalErrorNotEchoed(t *testing.T) {
	const internal = "GetWithSecret: decrypt: key kek-7f3a not found (SQLSTATE 22P02)"
	h := NewHandler(&Service{repo: &fakeRepo{getErr: errors.New(internal)}, now: time.Now})
	req := httptest.NewRequest(http.MethodPost, "/api/alerts/channels/x/test", nil)
	req.SetPathValue("id", "x")
	rec := httptest.NewRecorder()
	h.Test(rec, req)
	require.Equal(t, http.StatusInternalServerError, rec.Code)
	require.NotContains(t, rec.Body.String(), "kek-7f3a")
	require.NotContains(t, rec.Body.String(), "22P02")

	h = NewHandler(&Service{repo: &fakeRepo{getErr: ErrNotFound}, now: time.Now})
	rec = httptest.NewRecorder()
	h.Test(rec, req)
	require.Equal(t, http.StatusNotFound, rec.Code)

	slack := &fakePoster{err: errors.New("slack error: channel_not_found")}
	h = NewHandler(&Service{repo: &fakeRepo{get: Channel{ID: "x", Type: TypeSlack}}, slack: slack, now: time.Now})
	rec = httptest.NewRecorder()
	h.Test(rec, req)
	require.Equal(t, http.StatusBadRequest, rec.Code)
	require.Contains(t, rec.Body.String(), "channel_not_found")
}
