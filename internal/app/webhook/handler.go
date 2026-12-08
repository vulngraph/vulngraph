package webhook

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// maxBody caps the payload we read. GitHub webhook deliveries are well under
// this; the limit bounds memory for an unauthenticated endpoint.
const maxBody = 1 << 20 // 1 MiB

// webhookSecretKey is the connector config key holding the shared HMAC secret.
const webhookSecretKey = "webhook_secret"

// ConnectorLookup loads a connector with its decrypted config. connector.Service
// implements it.
type ConnectorLookup interface {
	Get(ctx context.Context, id string) (connector.Connector, error)
}

type Handler struct {
	connectors ConnectorLookup
	syncer     ChangeScheduler
	// replay dedups on a hash of the signed body so a captured, validly-signed
	// payload can't be replayed to force repeated syncs. See GitHub's doc
	// comment for the threat model this does and does not cover.
	replay     *replayGuard
	deliveries singleflight.Group
}

func NewHandler(connectors ConnectorLookup, syncer ChangeScheduler) *Handler {
	return &Handler{connectors: connectors, syncer: syncer, replay: newReplayGuard(replayGuardCapacity)}
}

// GitHub handles a GitHub webhook for one connector (id in the path). It verifies
// the X-Hub-Signature-256 HMAC against the connector's stored webhook_secret,
// then — for any verified event other than ping and a push that leaves the
// default branch untouched (pushOffDefaultBranch) — enqueues an immediate sync
// of that connector. The sync is of the whole connector: the GitHub collector
// re-reads only repositories whose default-branch tree changed, so there is no
// per-repository job.
// The sync job is unique-while-queued, so a burst of pushes coalesces into one
// sync rather than a thundering herd.
//
// Replay protection: verified requests are deduped on the SHA-256 of the
// signed body (h.replay), checked AFTER signature verification so an
// unauthenticated request can never populate or probe the dedup set. The
// X-GitHub-Delivery header is NOT part of the key: it is outside the HMAC, so
// a replayer could change it at will and every variant would look new. Every
// genuine delivery has a distinct body (push payloads carry the commit range
// and timestamps), and a manual "Redeliver" in GitHub resends the same body,
// which is exactly a replay. The delivery header is still required and logged,
// since GitHub always sends it.
//
// This is a per-process, bounded, in-memory set (replayGuard), not a
// persisted or shared one — deliberately, given the actual threat: the only
// effect of a successful replay is a redundant SyncConnectorArgs job, not a
// mutation. That job is itself
// unique-while-queued-or-running (jobs.SyncConnectorArgs), which ALREADY
// blocks a replay landing anywhere in the cluster while the original sync is
// still in flight, regardless of which pod's replay guard sees it. What this
// guard adds is catching a delayed replay — one arriving after the original
// sync has already finished — on whichever pod happens to receive it. With
// multiple graph-serve replicas running (the normal deployment shape) a
// delayed replay that lands on a DIFFERENT pod than the original is NOT caught: each pod's guard
// is independent, so that request still enqueues one more sync. Accepted
// rather than closed with a shared store (Postgres/Redis) because the
// residual cost is one redundant, side-effect-free sync job — the same cost
// class as the periodic reconciliation sweep finding the same change a few
// minutes early — which does not justify a shared store.
func (h *Handler) GitHub(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")

	// An unknown connector id falls through with no secret, so it fails
	// verification with the same 401 as a bad signature: the endpoint does
	// not reveal which connector ids exist.
	c, err := h.connectors.Get(r.Context(), id)
	if errors.Is(err, connector.ErrNotFound) {
		c, err = connector.Connector{}, nil
	}
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Str("connector_id", id).Msg("webhook: load connector failed")
		errs.WriteHTTPError(w, errs.Internal("failed to load connector"))
		return
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		errs.WriteHTTPError(w, errs.InvalidInput("failed to read request body"))
		return
	}

	// Authenticity is the signature. An unknown connector, a missing/wrong
	// secret and a forged payload are reported identically, so the endpoint
	// reveals nothing about any of them.
	if !c.Enabled || c.Type != connector.TypeGitHub || !verifyGitHubSignature(c.Config[webhookSecretKey], body, r.Header.Get("X-Hub-Signature-256")) {
		errs.WriteHTTPErrorCtx(r.Context(), w, "signature verification failed", http.StatusUnauthorized)
		return
	}

	deliveryID := r.Header.Get("X-GitHub-Delivery")
	if deliveryID == "" {
		errs.WriteHTTPError(w, errs.InvalidInput("missing X-GitHub-Delivery header"))
		return
	}
	switch r.Header.Get("X-GitHub-Event") {
	case "":
		errs.WriteHTTPError(w, errs.InvalidInput("missing X-GitHub-Event header"))
		return
	case "ping":
		// GitHub's setup handshake — verified, nothing to sync.
		w.WriteHeader(http.StatusOK)
		return
	case "push":
		if pushOffDefaultBranch(body) {
			log.FromContext(r.Context()).Debug().Str("connector_id", id).Str("delivery_id", deliveryID).
				Msg("webhook: push off the default branch ignored")
			w.WriteHeader(http.StatusOK)
			return
		}
	}

	sum := sha256.Sum256(body)
	key := id + ":" + hex.EncodeToString(sum[:])
	// Concurrent redeliveries share the outcome of the queue insert. Remember
	// only successful inserts so a transient failure can be retried.
	status, err, _ := h.deliveries.Do(key, func() (any, error) {
		if h.replay.contains(key) {
			return http.StatusOK, nil
		}
		covered, err := h.syncer.ScheduleChange(r.Context(), id, time.Time{})
		if err != nil {
			return nil, err
		}
		if !covered {
			return http.StatusServiceUnavailable, nil
		}
		h.replay.seenBefore(key)
		return http.StatusAccepted, nil
	})
	if err != nil {
		log.FromContext(r.Context()).Error().Err(err).Str("connector_id", id).Msg("webhook: enqueue sync failed")
		errs.WriteHTTPError(w, errs.Internal("failed to enqueue sync"))
		return
	}
	if status == http.StatusServiceUnavailable {
		w.Header().Set("Retry-After", "15")
		errs.WriteHTTPErrorCtx(r.Context(), w, "redeliver after the running sync completes", http.StatusServiceUnavailable)
		return
	}
	log.FromContext(r.Context()).Info().Str("connector_id", id).
		Str("event", r.Header.Get("X-GitHub-Event")).Int("status", status.(int)).Msg("webhook: delivery handled")
	w.WriteHeader(status.(int))
}

// pushOffDefaultBranch reports whether a push payload names a ref other than
// its repository's default branch. The connector reads repository content only
// from the default branch, so such a push (a feature branch, a tag) changes
// none of it. Secret-scanning alerts are the exception — GitHub raises them
// for any branch — and they still reach the connector through their own event
// or the periodic sync. A payload that cannot be read, or that lacks either
// field, reports false: an event is only ever ignored on positive evidence.
//
// It is called only on a body whose signature has been verified.
func pushOffDefaultBranch(body []byte) bool {
	var push struct {
		Ref        string `json:"ref"`
		Repository struct {
			DefaultBranch string `json:"default_branch"`
		} `json:"repository"`
	}
	if err := json.Unmarshal(body, &push); err != nil {
		return false
	}
	return push.Ref != "" && push.Repository.DefaultBranch != "" && push.Ref != "refs/heads/"+push.Repository.DefaultBranch
}
