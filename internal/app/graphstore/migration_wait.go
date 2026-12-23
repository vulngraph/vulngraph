package graphstore

import (
	"net/http"
	"sync"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/pkg/errs"
)

// MigrationWait records that the worker is held at start-up because the
// database schema is behind the binary. The wait loop writes it; the status
// handler and the worker_waiting_for_migrations gauge read it.
type MigrationWait struct {
	mu      sync.Mutex
	pending []string
	since   time.Time
}

func NewMigrationWait() *MigrationWait { return &MigrationWait{} }

// Set records the migration sets still behind the binary. Since is kept from
// the first call after a Clear, so it measures the whole wait.
func (m *MigrationWait) Set(pending []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.since.IsZero() {
		m.since = time.Now()
	}
	m.pending = append([]string(nil), pending...)
}

// Clear ends the wait.
func (m *MigrationWait) Clear() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pending, m.since = nil, time.Time{}
}

// Waiting reports whether the worker is currently held for migrations.
func (m *MigrationWait) Waiting() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return !m.since.IsZero()
}

func (m *MigrationWait) snapshot() (explore.MigrationWait, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return explore.MigrationWait{Pending: append([]string(nil), m.pending...), Since: m.since}, !m.since.IsZero()
}

// migrationWaitResponse is the waiting_for_migrations block of the internal
// health response.
type migrationWaitResponse struct {
	Pending []string  `json:"pending"`
	Since   time.Time `json:"since"`
}

// MigrationWaitHandler serves the internal RPC while the worker waits for
// migrations, before the graph exists. Health says why the worker is idle,
// readiness stays 503, and every other route refuses with the same reason.
// Until the wait is known to be a migration wait (the migration status has not
// been read yet), Health answers 503: unknown, never a healthy-looking empty
// graph.
type MigrationWaitHandler struct{ wait *MigrationWait }

func NewMigrationWaitHandler(w *MigrationWait) *MigrationWaitHandler {
	return &MigrationWaitHandler{wait: w}
}

// Register mounts the waiting routes on mux.
func (h *MigrationWaitHandler) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /internal/graph/health", h.health)
	mux.HandleFunc("/internal/graph/", h.refuse)
}

func (h *MigrationWaitHandler) health(w http.ResponseWriter, _ *http.Request) {
	snap, waiting := h.wait.snapshot()
	if !waiting {
		errs.WriteHTTPError(w, errs.Unavailable("worker is starting"))
		return
	}
	writeJSON(w, internalHealthResponse{
		WaitingForMigrations: &migrationWaitResponse{Pending: snap.Pending, Since: snap.Since},
	})
}

func (h *MigrationWaitHandler) refuse(w http.ResponseWriter, _ *http.Request) {
	if !h.wait.Waiting() {
		errs.WriteHTTPError(w, errs.Unavailable("worker is starting"))
		return
	}
	errs.WriteHTTPError(w, errs.Unavailable(explore.WaitingForMigrationsMessage))
}
