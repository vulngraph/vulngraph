package webhook

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/pkg/webhooksig"
)

type changeQueue struct {
	calls   []string
	covered bool
	err     error
}

func (q *changeQueue) ScheduleChange(_ context.Context, id string) (bool, error) {
	q.calls = append(q.calls, id)
	return q.covered, q.err
}

const changeID = "4d63fcff-6ecb-4eab-aa42-ec8b23b62b4b"
const changeBody = `{"connector_id":"` + changeID + `","delivery_id":"provider-event-35"}`

func deliver(h *ChangeHandler, body, key string, at time.Time) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	r.SetPathValue("id", changeID)
	webhooksig.SetHeaders(r.Header, key, at, []byte(body))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func TestConnectorChangeDelivery(t *testing.T) {
	for _, provider := range []connector.Type{connector.TypeAWS, connector.TypeGCP, connector.TypeAzure, connector.TypeGitHub, connector.TypeKubernetes, connector.TypeOkta, connector.TypeGoogleWorkspace, "cloudflare", "oci"} {
		t.Run(string(provider), func(t *testing.T) {
			if (provider == "oci" || provider == "cloudflare") && !provider.Valid() {
				t.Skip("requires inventory connector registration")
			}
			c := connector.Connector{ID: changeID, Type: provider, Enabled: true, Config: map[string]string{"change_event_secret": "relay-secret"}}
			q := &changeQueue{}
			h := NewChangeHandler(fakeConnectors{conn: c}, q)
			for _, tc := range []struct {
				body, key string
				at        time.Time
				code      int
			}{
				{changeBody, "wrong", time.Now(), 401}, {changeBody, "relay-secret", time.Now().Add(-6 * time.Minute), 401}, {strings.Replace(changeBody, changeID, "another-connector", 1), "relay-secret", time.Now(), 400}, {strings.Repeat("x", 4097), "relay-secret", time.Now(), 400},
			} {
				require.Equal(t, tc.code, deliver(h, tc.body, tc.key, tc.at).Code)
			}
			require.Empty(t, q.calls)
			for _, state := range []connector.Connector{{ID: changeID, Type: provider, Enabled: false, Config: c.Config}, {ID: changeID, Type: provider, Enabled: true}, {ID: changeID, Type: connector.TypeAWSOrg, Enabled: true, Config: c.Config}, {ID: changeID, Type: connector.TypeDemo, Enabled: true, Config: c.Config}, {ID: changeID, Type: "unknown", Enabled: true, Config: c.Config}} {
				require.Equal(t, 401, deliver(NewChangeHandler(fakeConnectors{conn: state}, q), changeBody, "relay-secret", time.Now()).Code)
			}
			require.Empty(t, q.calls)
			q.err = errors.New("queue unavailable")
			require.Equal(t, 503, deliver(h, changeBody, "relay-secret", time.Now()).Code)
			q.err = nil
			w := deliver(h, changeBody, "relay-secret", time.Now())
			require.Equal(t, 503, w.Code)
			require.Equal(t, "15", w.Header().Get("Retry-After"))
			q.covered = true
			require.Equal(t, 202, deliver(h, changeBody, "relay-secret", time.Now()).Code)
			require.Equal(t, []string{changeID, changeID, changeID}, q.calls)
		})
	}
}
