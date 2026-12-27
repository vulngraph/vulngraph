package graphstore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// The enrich-context lane: the job workers' batched reads (enrich pages and
// respond's blast walks) get their own slots and deadline, apart from the
// caller-Cypher pool. A full lane answers 503 at once, which the caller reads
// as an unavailable engine and answers from ClickHouse, so enrichment never
// queues on the engine.
const (
	enrichLaneSlots = 16
	// EnrichContextDeadline bounds one enrich-context read on the engine.
	EnrichContextDeadline = 2 * time.Second
	// BlastWalkDeadline bounds one blast walk, under the caller's own 5 s
	// (cmd/graph remoteWalkTimeout), so a slow walk answers 504 from the
	// engine instead of reading as a client timeout.
	BlastWalkDeadline = 4 * time.Second
	// enrichContextMaxBody bounds a lane request body, well above a page of
	// 128 ids and its repository sets; a larger one is refused with 413.
	enrichContextMaxBody int64 = 1 << 20
)

// EnrichLaneFullMessage is the 503 detail of a full enrich-context lane, so
// the caller can count it apart from a graph that is not ready.
const EnrichLaneFullMessage = "enrich-context lane full"

// EnrichOtherEngineMessage is the 409 detail of a read pinned to a sibling
// replica (ErrOtherEngine): the caller asks again, and another try may reach
// the replica that pinned it. Any other 409 is a graph that moved.
const EnrichOtherEngineMessage = "pinned to another graph engine replica"

func newEngineID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// acquireEnrichLane takes a lane slot without waiting.
func (h *Handler) acquireEnrichLane() (release func(), ok bool) {
	select {
	case h.enrichLane <- struct{}{}:
		return func() { <-h.enrichLane }, true
	default:
		return nil, false
	}
}

// EnrichContext handles POST /internal/graph/enrich-context.
func (h *Handler) EnrichContext(w http.ResponseWriter, r *http.Request) {
	var req EnrichContextRequest
	if !h.decodeLaneBody(w, r, &req) {
		return
	}
	if msg := validateEnrichContext(req); msg != "" {
		badRequest(w, msg)
		return
	}
	release, ok := h.acquireEnrichLane()
	if !ok {
		errs.WriteHTTPError(w, errs.Unavailable(EnrichLaneFullMessage))
		return
	}
	defer release()
	ctx, cancel := context.WithTimeout(r.Context(), EnrichContextDeadline)
	defer cancel()
	resp, err := h.svc.EnrichContext(ctx, h.engine, req)
	if err != nil {
		writeLaneError(ctx, w, err)
		return
	}
	writeJSON(w, resp)
}

// BlastWalk handles POST /internal/graph/blast-walk.
func (h *Handler) BlastWalk(w http.ResponseWriter, r *http.Request) {
	var req BlastWalkRequest
	if !h.decodeLaneBody(w, r, &req) {
		return
	}
	if req.SeedID == "" || len(req.SeedID) > EnrichContextMaxIDBytes || req.MaxDepth > 5 {
		badRequest(w, "seed_id is required and bounded, max_depth at most 5")
		return
	}
	release, ok := h.acquireEnrichLane()
	if !ok {
		errs.WriteHTTPError(w, errs.Unavailable(EnrichLaneFullMessage))
		return
	}
	defer release()
	ctx, cancel := context.WithTimeout(r.Context(), BlastWalkDeadline)
	defer cancel()
	resp, err := h.svc.BlastWalkWire(ctx, h.engine, req)
	if err != nil {
		writeLaneError(ctx, w, err)
		return
	}
	writeJSON(w, resp)
}

func (h *Handler) decodeLaneBody(w http.ResponseWriter, r *http.Request, v any) bool {
	if ok, err := decodeRPCBodyLimit(w, r, v, enrichContextMaxBody); !ok {
		return false
	} else if err != nil {
		badRequest(w, "invalid request body")
		return false
	}
	return true
}

// validateEnrichContext refuses a request past its bounds, rather than
// answering part of it.
func validateEnrichContext(req EnrichContextRequest) string {
	if len(req.IDs) == 0 && len(req.RepoSets) == 0 {
		return "ids or repo_sets is required"
	}
	if len(req.IDs) > EnrichContextMaxIDs {
		return fmt.Sprintf("at most %d ids", EnrichContextMaxIDs)
	}
	if len(req.RepoSets) > EnrichContextMaxRepoSets {
		return fmt.Sprintf("at most %d repo_sets", EnrichContextMaxRepoSets)
	}
	if req.BlastDepth < 0 || req.BlastDepth > 5 {
		return "blast_depth must be between 0 and 5"
	}
	for _, id := range req.IDs {
		if id == "" || len(id) > EnrichContextMaxIDBytes {
			return "every id must be non-empty and bounded"
		}
	}
	for _, set := range req.RepoSets {
		if len(set) == 0 || len(set) > EnrichContextMaxRepoIDs {
			return fmt.Sprintf("every repo set must hold 1 to %d ids", EnrichContextMaxRepoIDs)
		}
		for _, id := range set {
			if id == "" || len(id) > EnrichContextMaxIDBytes {
				return "every repo id must be non-empty and bounded"
			}
		}
	}
	return ""
}

// writeLaneError answers a lane read that failed: a graph that moved is 409,
// one not built yet or gone is 503, a read past its deadline 504.
func writeLaneError(ctx context.Context, w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, ErrOtherEngine):
		errs.WriteHTTPError(w, errs.Conflict(EnrichOtherEngineMessage))
	case errors.Is(err, ErrGenerationMoved):
		errs.WriteHTTPError(w, errs.Conflict("graph generation moved"))
	case errors.Is(err, ErrEngineNotReady), errors.Is(err, ErrEngineUnavailable):
		errs.WriteHTTPError(w, errs.Unavailable("graph not ready"))
	case errors.Is(err, context.DeadlineExceeded):
		errs.WriteHTTPError(w, errs.Timeout("graph read timed out"))
	default:
		log.FromContext(ctx).Error().Err(err).Msg("graphstore: enrich-context lane read failed")
		internalErr(w, err)
	}
}
