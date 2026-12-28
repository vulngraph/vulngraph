// Package conformance is the provider conformance kit (ADR 118, phase 3): a
// fault DSL over httptest protocol fixtures and the collector contract every
// provider's collector is held to. A provider plugs in with a fixture that
// speaks its API's protocol and a Protocol that names each request's
// operation and renders the provider's own errors; its contract tests then
// run in go test ./..., with no database and no network
// (docs/invariants.md, "Add a provider to the conformance kit").
package conformance

import (
	"bufio"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"
)

// Class is one way a provider's API fails a read.
type Class string

// The fault classes every provider is checked under.
const (
	// Forbidden is a permission the connector lacks (HTTP 403).
	Forbidden Class = "forbidden"
	// Throttle is the provider's rate limit (HTTP 429, or the provider's own
	// throttling answer).
	Throttle Class = "throttle"
	// ServerError is the provider failing (HTTP 5xx).
	ServerError Class = "server_error"
	// CutPage is a listing page whose body is cut off mid-response.
	CutPage Class = "cut_page"
	// Timeout is a read the provider never answers within the caller's
	// deadline.
	Timeout Class = "timeout"
	// Unreachable is an endpoint the collector's network cannot reach (a
	// region behind an egress rule). It is not an HTTP answer, so a provider
	// adapter applies it at the transport or its probe seam.
	Unreachable Class = "unreachable"
)

// Classes is every fault class, in the order the kit reports them.
var Classes = []Class{Forbidden, Throttle, ServerError, CutPage, Timeout, Unreachable}

// Fault is one scripted failure: every request for Op (in Scope, when set)
// fails as Class. Page, when positive, limits it to that page of a listing
// (1 is the first), so a listing can be cut after a page it read.
type Fault struct {
	Class Class
	Op    string
	Scope string
	Page  int
}

// Request is what a Protocol reads from one request.
type Request struct {
	Op    string
	Scope string
	Page  int
}

// Protocol is how a provider's API names its requests and fails them.
type Protocol interface {
	// Parse names the operation, scope and listing page a request is for.
	Parse(r *http.Request) Request
	// WriteError answers r with the provider's own error for class
	// (Forbidden, Throttle or ServerError), naming op where the provider
	// does (an AWS AccessDenied names the action it refused).
	WriteError(w http.ResponseWriter, r *http.Request, c Class, op string)
}

// Faulty serves a fixture with faults injected. It is safe for concurrent
// use, and its faults can be changed between sweeps.
type Faulty struct {
	Next  http.Handler
	Proto Protocol
	// Hold is how long a Timeout fault holds a request that its caller's
	// context does not end first.
	Hold time.Duration

	mu     sync.Mutex
	faults []Fault
	hits   map[Class]int
}

// Set replaces the faults.
func (f *Faulty) Set(faults ...Fault) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.faults = slices.Clone(faults)
}

// Hits is how many requests each class failed since the last Set.
func (f *Faulty) Hits(c Class) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits[c]
}

func (f *Faulty) match(req Request) (Fault, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, ft := range f.faults {
		if ft.Op != req.Op || (ft.Scope != "" && ft.Scope != req.Scope) || (ft.Page > 0 && ft.Page != req.Page) {
			continue
		}
		if f.hits == nil {
			f.hits = map[Class]int{}
		}
		f.hits[ft.Class]++
		return ft, true
	}
	return Fault{}, false
}

// ServeHTTP answers a request the faults name with its fault, and any other
// with the fixture.
func (f *Faulty) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ft, ok := f.match(f.Proto.Parse(r))
	if !ok {
		f.Next.ServeHTTP(w, r)
		return
	}
	switch ft.Class {
	case Forbidden, Throttle, ServerError:
		f.Proto.WriteError(w, r, ft.Class, ft.Op)
	case CutPage:
		cut(w, r, f.Next)
	case Timeout:
		hold := f.Hold
		if hold <= 0 {
			hold = time.Minute
		}
		select {
		case <-r.Context().Done():
		case <-time.After(hold):
		}
		f.Proto.WriteError(w, r, ServerError, ft.Op)
	default:
		// Unreachable never reaches a handler: the adapter applies it before
		// a connection is made. Answering it here would read as an answer.
		panic("conformance: " + string(ft.Class) + " is applied by the provider adapter, not the fixture")
	}
}

// cut serves the page as the fixture would, then closes the connection
// halfway through its body: the client reads a short body against the
// length the headers promised.
func cut(w http.ResponseWriter, r *http.Request, next http.Handler) {
	rec := &recorder{header: http.Header{}, code: http.StatusOK}
	next.ServeHTTP(rec, r)
	conn, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	defer func() { _ = conn.Close() }()
	body := rec.body
	writeHead(buf, rec.code, rec.header, len(body))
	_, _ = buf.Write(body[:len(body)/2])
	_ = buf.Flush()
}

func writeHead(buf *bufio.ReadWriter, code int, h http.Header, length int) {
	_, _ = buf.WriteString("HTTP/1.1 " + strconv.Itoa(code) + " " + http.StatusText(code) + "\r\n")
	h.Set("Content-Length", strconv.Itoa(length))
	_ = h.Write(buf)
	_, _ = buf.WriteString("\r\n")
}

// recorder keeps a fixture's answer so cut can send part of it.
type recorder struct {
	header http.Header
	code   int
	body   []byte
}

func (r *recorder) Header() http.Header { return r.header }
func (r *recorder) WriteHeader(code int) {
	r.code = code
}
func (r *recorder) Write(b []byte) (int, error) {
	r.body = append(r.body, b...)
	return len(b), nil
}
