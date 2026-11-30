package asset

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/loadset"
)

// LoadSetMarker records load-set writes so the graph worker can skip reading
// an unchanged load set. *loadset.Service implements it; see that package for
// the invariant. Nil disables marking, which is only correct where no graph
// worker gates on the marker (unit tests).
type LoadSetMarker interface {
	Begin(ctx context.Context, key string, digest []byte, seq uint64) (loadset.Write, error)
	BeginOnce(ctx context.Context) (loadset.Write, error)
	End(ctx context.Context, w loadset.Write, digest []byte) error
	EndDestructive(ctx context.Context, w loadset.Write) error
	Hold(ctx context.Context) error
}

// WithLoadSetMarker makes every write through this service record itself.
// Every asset and edge write in the codebase goes through the service, so this
// is the one chokepoint: a write with no further information bumps
// unconditionally, and only the two narrower forms below can avoid the bump.
func (s *Service) WithLoadSetMarker(m LoadSetMarker) *Service {
	s.loadSet = m
	return s
}

// loadSetEndBudget bounds the Postgres call that completes a write. It runs on
// a context detached from the caller's cancellation: a write that hit its
// deadline has still changed rows, and must still be completed rather than
// left looking like a dead writer.
const loadSetEndBudget = 10 * time.Second

// findingRiskLoadSet keys the finding-risk generation.
const findingRiskLoadSet = "finding_risk"

type loadSetKeyCtx struct{}
type loadSetStreamCtx struct{}

// WithLoadSet declares that the next Ingest or IngestEdges under ctx writes the
// COMPLETE current row set of the writer named key (one connector's inventory,
// say). The service then compares the set with the one that key wrote last and
// treats an identical one as a restamp.
//
// The claim must be true. A caller that passes a subset under a key that
// usually writes more is safe (the digest differs, so it bumps); a caller that
// reuses one key for unrelated row sets only loses the benefit.
func WithLoadSet(ctx context.Context, key string) context.Context {
	return context.WithValue(ctx, loadSetKeyCtx{}, key)
}

// LoadSetStream collects the rows a multi-call writer (a correlation sweep)
// writes under one key, for the same comparison once the last call returned.
type LoadSetStream struct {
	marker LoadSetMarker
	write  loadset.Write
	mu     sync.Mutex
	digest loadSetDigest
}

// OpenLoadSetStream records the intent of a streamed write under key and
// returns a context under which Ingest, IngestEdges and WriteAnnotations add to
// the stream instead of bumping per call. The caller must Close it.
func (s *Service) OpenLoadSetStream(ctx context.Context, key string) (context.Context, *LoadSetStream, error) {
	stream := &LoadSetStream{marker: s.loadSet}
	if s.loadSet == nil {
		return ctx, stream, nil
	}
	w, err := s.loadSet.Begin(ctx, key, nil, 0)
	if err != nil {
		return ctx, nil, fmt.Errorf("OpenLoadSetStream: %w", err)
	}
	stream.write = w
	return context.WithValue(ctx, loadSetStreamCtx{}, stream), stream, nil
}

// Close completes the stream. complete says every call succeeded AND the calls
// together wrote the key's whole row set; anything else (a failed sweep, a
// partial one) leaves the content unknown, which always bumps.
func (st *LoadSetStream) Close(ctx context.Context, complete bool) error {
	if st.marker == nil {
		return nil
	}
	var digest []byte
	if complete {
		st.mu.Lock()
		digest = st.digest.sum()
		st.mu.Unlock()
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), loadSetEndBudget)
	defer cancel()
	if err := st.marker.End(ctx, st.write, digest); err != nil {
		return fmt.Errorf("LoadSetStream.Close: %w", err)
	}
	return nil
}

func (st *LoadSetStream) add(assets []Asset, edges []Edge, annotations []Annotation) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.digest.add(assets, edges)
	for _, a := range annotations {
		st.digest.addAnnotation(a)
	}
}

// markedWrite runs one upsert under the marker protocol.
func (s *Service) markedWrite(ctx context.Context, assets []Asset, edges []Edge, annotations []Annotation, write func() error) error {
	if s.loadSet == nil {
		return write()
	}
	if stream, ok := ctx.Value(loadSetStreamCtx{}).(*LoadSetStream); ok {
		stream.add(assets, edges, annotations)
		return write()
	}
	var (
		w      loadset.Write
		digest []byte
		err    error
	)
	if key, ok := ctx.Value(loadSetKeyCtx{}).(string); ok && key != "" && len(annotations) == 0 {
		var d loadSetDigest
		d.add(assets, edges)
		digest = d.sum()
		w, err = s.loadSet.Begin(ctx, key, digest, 0)
	} else {
		w, err = s.loadSet.BeginOnce(ctx)
	}
	if err != nil {
		return fmt.Errorf("load-set marker: %w", err)
	}
	writeErr := write()
	if writeErr != nil {
		// A prefix of the rows may be visible.
		digest = nil
	}
	return errors.Join(writeErr, s.endLoadSetWrite(ctx, w, digest))
}

func (s *Service) endLoadSetWrite(ctx context.Context, w loadset.Write, digest []byte) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), loadSetEndBudget)
	defer cancel()
	if err := s.loadSet.End(ctx, w, digest); err != nil {
		return fmt.Errorf("load-set marker: %w", err)
	}
	return nil
}

// markedDelete runs a synchronous delete under the marker protocol.
func (s *Service) markedDelete(ctx context.Context, del func() error) error {
	if s.loadSet == nil {
		return del()
	}
	w, err := s.loadSet.BeginOnce(ctx)
	if err != nil {
		return fmt.Errorf("load-set marker: %w", err)
	}
	delErr := del()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), loadSetEndBudget)
	defer cancel()
	if err := s.loadSet.EndDestructive(ctx, w); err != nil {
		return errors.Join(delErr, fmt.Errorf("load-set marker: %w", err))
	}
	return delErr
}

// holdLoadSet precedes an asynchronous delete; see loadset.Service.Hold.
func (s *Service) holdLoadSet(ctx context.Context) error {
	if s.loadSet == nil {
		return nil
	}
	if err := s.loadSet.Hold(ctx); err != nil {
		return fmt.Errorf("load-set marker: %w", err)
	}
	return nil
}
