//go:build integration

package jobs

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/riverdriver/riverpgxv5"
	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/webhook"
)

type changeFixtureConnector struct{ c *connector.Connector }

func (f changeFixtureConnector) Get(context.Context, string) (connector.Connector, error) {
	return *f.c, nil
}

func changeTestEndpoint(t *testing.T, receiver http.Handler) (origin, cert string) {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle("POST /api/webhooks/connectors/{id}", receiver)
	server := httptest.NewTLSServer(mux)
	t.Cleanup(server.Close)
	cert = filepath.Join(t.TempDir(), "ca.pem")
	require.NoError(t, os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600))
	return server.URL, cert
}

// Run the distributed sender against the TLS receiver and a real isolated River
// schema. Model a fetch between two deliveries, when acknowledging the already
// running job would lose the second change.
func TestSignedChangeAcrossRiverFetch(t *testing.T) {
	ctx := t.Context()
	pool, schema := capacityFairnessPool(t, ctx)
	client, err := river.NewClient(riverpgxv5.New(pool), &river.Config{Schema: schema})
	require.NoError(t, err)
	c := connector.Connector{ID: uuid.NewString(), Enabled: true, Type: connector.TypeGCP, Config: map[string]string{"change_event_secret": "connector-local-key"}}
	receiver := webhook.NewChangeHandler(changeFixtureConnector{&c}, NewEnqueuer(client))
	origin, cert := changeTestEndpoint(t, receiver)
	send := func(id string) (string, error) {
		p := exec.CommandContext(ctx, "python3", "../../deploy/change-events/relay.py", id)
		p.Env = append(os.Environ(), "VG_CONNECTOR_ID="+c.ID, "VG_ORIGIN="+origin, "VG_CHANGE_SECRET=connector-local-key", "SSL_CERT_FILE="+cert, "NO_PROXY=127.0.0.1")
		out, err := p.CombinedOutput()
		return string(out), err
	}
	success := func(id string) { t.Helper(); out, err := send(id); require.NoError(t, err, out) }
	success("opened")
	success("duplicate")
	var n int
	count := func(want int) {
		t.Helper()
		require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM river_job WHERE kind='sync_connector' AND args->>'connector_id'=$1", c.ID).Scan(&n))
		require.Equal(t, want, n)
	}
	count(1)
	_, err = pool.Exec(ctx, "UPDATE river_job SET state='running', attempted_at=now(),attempt=1")
	require.NoError(t, err)
	out, err := send("closed")
	require.Error(t, err)
	require.Contains(t, out, "503")
	count(1)
	_, err = pool.Exec(ctx, "UPDATE river_job SET state='completed', finalized_at=$1", time.Now())
	require.NoError(t, err)
	// The sync that just finished stamps the connector. The next notification
	// is covered by a sync held back to the floor, and later ones join it.
	finished := time.Now()
	c.LastSyncedAt = &finished
	success("closed")
	count(2)
	success("closed again")
	count(2)
	var state string
	var scheduledAt time.Time
	require.NoError(t, pool.QueryRow(ctx, "SELECT state, scheduled_at FROM river_job WHERE kind='sync_connector' AND args->>'connector_id'=$1 AND state<>'completed'", c.ID).Scan(&state, &scheduledAt))
	require.Equal(t, "scheduled", state)
	require.WithinDuration(t, finished.Add(5*time.Minute), scheduledAt, time.Second)
}

// A second notification for the same EC2 group can share a future provider
// read. After fetch, the original job may already have observed the old rules.
func TestAWSRuleEventQueueAcrossRiverFetch(t *testing.T) {
	ctx := t.Context()
	pool, schema := capacityFairnessPool(t, ctx)
	client, err := river.NewClient(riverpgxv5.New(pool), &river.Config{Schema: schema})
	require.NoError(t, err)
	q := &testRuleDelivery{msg: ruleEventBody}
	id := uuid.NewString()
	url := "fixture"
	poll := func(wantAck bool) {
		t.Helper()
		q.deleted = false
		_, err := ReceiveAWSRuleEvent(ctx, q, &url, "us-east-1", id, client)
		require.NoError(t, err)
		require.Equal(t, wantAck, q.deleted)
	}
	poll(true)
	poll(true)
	var n int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM river_job").Scan(&n))
	require.Equal(t, 1, n)
	_, err = pool.Exec(ctx, "UPDATE river_job SET state='running', attempted_at=now(), attempt=1")
	require.NoError(t, err)
	poll(false)
	_, err = pool.Exec(ctx, "UPDATE river_job SET state='completed', finalized_at=now()")
	require.NoError(t, err)
	poll(true)
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM river_job WHERE state='available'").Scan(&n))
	require.Equal(t, 1, n)
}

func TestNativeGitHubRedeliveryAcrossRiverFetch(t *testing.T) {
	ctx := t.Context()
	pool, schema := capacityFairnessPool(t, ctx)
	client, err := river.NewClient(riverpgxv5.New(pool), &river.Config{Schema: schema})
	require.NoError(t, err)
	c := connector.Connector{ID: uuid.NewString(), Type: connector.TypeGitHub, Enabled: true, Config: map[string]string{"webhook_secret": "fixture-secret"}}
	h := webhook.NewHandler(changeFixtureConnector{&c}, NewEnqueuer(client))
	deliver := func(body string) int {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		r.SetPathValue("id", c.ID)
		mac := hmac.New(sha256.New, []byte(c.Config["webhook_secret"]))
		mac.Write([]byte(body))
		r.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		r.Header.Set("X-GitHub-Delivery", "fixture-delivery")
		r.Header.Set("X-GitHub-Event", "push")
		w := httptest.NewRecorder()
		h.GitHub(w, r)
		return w.Code
	}
	require.Equal(t, 202, deliver(`{"after":"first"}`))
	_, err = pool.Exec(ctx, "UPDATE river_job SET state='running', attempted_at=now(), attempt=1")
	require.NoError(t, err)
	const later = `{"after":"later"}`
	require.Equal(t, 503, deliver(later))
	_, err = pool.Exec(ctx, "UPDATE river_job SET state='completed', finalized_at=now()")
	require.NoError(t, err)
	require.Equal(t, 202, deliver(later))
	require.Equal(t, 200, deliver(later))
	var n int
	require.NoError(t, pool.QueryRow(ctx, "SELECT count(*) FROM river_job WHERE state='available'").Scan(&n))
	require.Equal(t, 1, n)
}
