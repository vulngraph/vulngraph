package graphstore

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// faultEngine wraps a Service's engine to inject the failures a test needs:
// queries whose text contains failQuery fail, column writes fail while
// failWrites is set, and a load fails with failLoad.
type faultEngine struct {
	GraphEngine
	failQuery  string
	failWrites atomic.Bool
	failLoad   bool
}

func (f *faultEngine) Load() (GraphLoader, error) {
	if f.failLoad {
		return nil, errInjected
	}
	return f.GraphEngine.Load()
}

var errInjected = errors.New("injected engine failure")

// injectFaults puts a faultEngine in front of svc's current engine.
func injectFaults(t *testing.T, svc *Service) *faultEngine {
	t.Helper()
	svc.mu.Lock()
	defer svc.mu.Unlock()
	require.NotNil(t, svc.db)
	f := &faultEngine{GraphEngine: svc.db}
	svc.db = f
	return f
}

func (f *faultEngine) wrap(fn func(GraphQuerier) error) func(GraphQuerier) error {
	return func(q GraphQuerier) error { return fn(faultQuerier{q, f}) }
}

func (f *faultEngine) Read(ctx context.Context, timeout time.Duration, fn func(GraphQuerier) error) error {
	return f.GraphEngine.Read(ctx, timeout, f.wrap(fn))
}

func (f *faultEngine) ReadCypher(ctx context.Context, timeout time.Duration, fn func(GraphQuerier) error) error {
	return f.GraphEngine.ReadCypher(ctx, timeout, f.wrap(fn))
}

func (f *faultEngine) TryRead(ctx context.Context, timeout time.Duration, fn func(GraphQuerier) error) error {
	return f.GraphEngine.TryRead(ctx, timeout, f.wrap(fn))
}

func (f *faultEngine) Writer() (NodeColumnWriter, error) {
	w, err := f.GraphEngine.Writer()
	if err != nil {
		return nil, err
	}
	return faultWriter{w, f}, nil
}

type faultQuerier struct {
	GraphQuerier
	f *faultEngine
}

func (q faultQuerier) fails(cypher string) bool {
	return q.f.failQuery != "" && strings.Contains(cypher, q.f.failQuery)
}

func (q faultQuerier) Query(cypher string, params map[string]any) (ResultRows, error) {
	if q.fails(cypher) {
		return nil, errInjected
	}
	return q.GraphQuerier.Query(cypher, params)
}

func (q faultQuerier) QueryUntrusted(cypher string, budget ResultBudget) (ResultRows, error) {
	if q.fails(cypher) {
		return nil, errInjected
	}
	return q.GraphQuerier.QueryUntrusted(cypher, budget)
}

type faultWriter struct {
	NodeColumnWriter
	f *faultEngine
}

func (w faultWriter) SetNodeColumns(label string, cols []string, rows []map[string]any) error {
	if w.f.failWrites.Load() {
		return errInjected
	}
	return w.NodeColumnWriter.SetNodeColumns(label, cols, rows)
}

// setNodeColumns writes columns of loaded nodes in place, through the
// engine's writer.
func setNodeColumns(t *testing.T, eng GraphEngine, label string, cols []string, rows []map[string]any) {
	t.Helper()
	w, err := eng.Writer()
	require.NoError(t, err)
	defer w.Close()
	require.NoError(t, w.SetNodeColumns(label, cols, rows))
}
