//go:build integration

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/pkg/promptfence"
)

// caller is one way a person or agent reaches the API.
type caller struct {
	name    string
	cookie  *http.Cookie
	bearer  string
	mcpOnly bool // a limited key is refused everywhere but /api/mcp
}

var rpcID atomic.Int64

// pollEvery is the quiescence poll interval: a condition wait, not a sleep
// standing in for one.
const pollEvery = 500 * time.Millisecond

func (h *harness) waitTick(ctx context.Context) {
	select {
	case <-ctx.Done():
	case <-time.After(pollEvery):
	}
}

// callTimeout bounds one request: a read that hangs fails, naming itself,
// instead of holding the suite until its deadline.
const callTimeout = 90 * time.Second

func (h *harness) do(ctx context.Context, c caller, method, path string, body any) (int, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	start := time.Now()
	defer func() {
		if d := time.Since(start); d > 10*time.Second && h.logf != nil {
			h.logf("slow read: %s %s %v took %s", method, path, body, d.Round(time.Second))
		}
	}()
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, h.base+path, rd)
	if err != nil {
		return 0, nil, err
	}
	if method == http.MethodGet {
		req.Header.Set("Cache-Control", "no-cache")
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if c.cookie != nil {
		req.AddCookie(c.cookie)
	}
	if c.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearer)
	}
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	return resp.StatusCode, b, err
}

func (h *harness) postJSON(t *testing.T, ctx context.Context, c caller, path string, body, out any) {
	t.Helper()
	code, b, err := h.do(ctx, c, http.MethodPost, path, body)
	require.NoError(t, err)
	require.Truef(t, code >= 200 && code < 300, "POST %s: %d %s", path, code, b)
	if out != nil {
		require.NoError(t, json.Unmarshal(b, out), "POST %s", path)
	}
}

func (h *harness) getJSON(t *testing.T, ctx context.Context, c caller, path string, out any) {
	t.Helper()
	code, b, err := h.do(ctx, c, http.MethodGet, path, nil)
	require.NoError(t, err)
	require.Equalf(t, http.StatusOK, code, "GET %s: %s", path, b)
	require.NoError(t, json.Unmarshal(b, out), "GET %s", path)
}

// get reads a REST GET as a generic document and records it for the
// artifact the frontend checks read.
func (h *harness) get(ctx context.Context, c caller, path string) (int, any, error) {
	code, b, err := h.do(ctx, c, http.MethodGet, path, nil)
	h.report.CountCall()
	if err != nil {
		return 0, nil, err
	}
	var doc any
	if trimmed := bytes.TrimSpace(b); len(trimmed) > 0 {
		if trimmed[0] != '{' && trimmed[0] != '[' {
			return code, nil, nil // an export or digest: text, not a JSON document
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			return code, nil, fmt.Errorf("GET %s: %w", path, err)
		}
	}
	if c.name == "session" && code == http.StatusOK {
		h.recorded["GET "+path] = doc
	}
	return code, doc, nil
}

// mcp calls one tool. A tool error is returned as an error; the document is
// the tool's JSON result, unfenced.
func (h *harness) mcp(ctx context.Context, c caller, tool string, args map[string]any) (any, error) {
	// The per-user MCP budget answers -32029 with when to retry; the survey
	// waits that long rather than reading the refusal as the tool's answer.
	for attempt := 0; ; attempt++ {
		doc, err := h.mcpOnce(ctx, c, tool, args)
		var rpc *rpcError
		if !errors.As(err, &rpc) || rpc.code != rpcRateLimited || attempt >= 5 {
			if err == nil && c.name == "session" {
				h.recordedMCP[fmt.Sprintf("%s %v", tool, args)] = doc
			}
			return doc, err
		}
		wait := time.Second
		if m := retryIn.FindStringSubmatch(rpc.msg); m != nil {
			if d, perr := time.ParseDuration(m[1]); perr == nil {
				wait = d
			}
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
}

const rpcRateLimited = -32029

var retryIn = regexp.MustCompile(`retry in ([0-9.]+[a-z]+)`)

func (h *harness) mcpOnce(ctx context.Context, c caller, tool string, args map[string]any) (any, error) {
	if args == nil {
		args = map[string]any{}
	}
	body := map[string]any{"jsonrpc": "2.0", "id": rpcID.Add(1), "method": "tools/call",
		"params": map[string]any{"name": tool, "arguments": args}}
	code, b, err := h.do(ctx, c, http.MethodPost, "/api/mcp", body)
	h.report.CountCall()
	if err != nil {
		return nil, err
	}
	if code != http.StatusOK {
		return nil, fmt.Errorf("mcp %s: HTTP %d %s", tool, code, b)
	}
	var rpc struct {
		Result struct {
			IsError bool `json:"isError"`
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
		} `json:"result"`
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(b, &rpc); err != nil {
		return nil, fmt.Errorf("mcp %s: %w", tool, err)
	}
	if rpc.Error != nil {
		return nil, &rpcError{code: rpc.Error.Code, msg: rpc.Error.Message}
	}
	if rpc.Result.IsError || len(rpc.Result.Content) == 0 {
		return nil, fmt.Errorf("mcp %s: tool execution failed", tool)
	}
	text := rpc.Result.Content[0].Text
	text = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(text), promptfence.Open), promptfence.Close)
	var doc any
	if err := json.Unmarshal([]byte(promptfence.Unescape(strings.TrimSpace(text))), &doc); err != nil {
		return nil, fmt.Errorf("mcp %s: result is not JSON: %w", tool, err)
	}
	return doc, nil
}

// rpcError is a JSON-RPC error: invalid params (-32602) or a refusal
// (-32001) is an answer, not a broken tool.
type rpcError struct {
	code int
	msg  string
}

func (e *rpcError) Error() string { return fmt.Sprintf("rpc %d: %s", e.code, e.msg) }

// tools lists the MCP tools the caller sees.
func (h *harness) tools(t *testing.T, ctx context.Context, c caller) []map[string]any {
	t.Helper()
	code, b, err := h.do(ctx, c, http.MethodPost, "/api/mcp", map[string]any{"jsonrpc": "2.0", "id": rpcID.Add(1), "method": "tools/list"})
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, code, string(b))
	var rpc struct {
		Result struct {
			Tools []map[string]any `json:"tools"`
		} `json:"result"`
	}
	require.NoError(t, json.Unmarshal(b, &rpc))
	return rpc.Result.Tools
}

// generation is what says the graph was rebuilt between two reads.
func (h *harness) generation(ctx context.Context) string {
	code, b, err := h.do(ctx, h.callers["session"], http.MethodGet, "/api/graph/status", nil)
	if err != nil || code != http.StatusOK {
		return fmt.Sprintf("unreadable:%d:%v", code, err)
	}
	var s struct {
		LastBuiltAt string `json:"last_built_at"`
		NodeCount   *int   `json:"node_count"`
		State       string `json:"state"`
	}
	_ = json.Unmarshal(b, &s)
	n := -1
	if s.NodeCount != nil {
		n = *s.NodeCount
	}
	return fmt.Sprintf("%s/%s/%d", s.State, s.LastBuiltAt, n)
}

// guarded runs a check between two generation reads. If the graph was
// rebuilt meanwhile the check is retried once; a second rebuild fails it,
// because then no read saw one graph.
func (h *harness) guarded(ctx context.Context, id string, check func() string) {
	for attempt := 0; attempt < 2; attempt++ {
		before := h.generation(ctx)
		detail := check()
		if h.generation(ctx) == before {
			h.report.Check(id, detail)
			return
		}
	}
	h.report.Fail(id, "the graph was rebuilt during the check twice; no read saw one generation")
}

func (h *harness) login(t *testing.T, ctx context.Context, email, password string) *http.Cookie {
	t.Helper()
	b, _ := json.Marshal(map[string]string{"email": email, "password": password})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.base+"/api/auth/login", bytes.NewReader(b))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultTransport.RoundTrip(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	require.Equalf(t, http.StatusOK, resp.StatusCode, "login: %s", body)
	for _, c := range resp.Cookies() {
		if c.Name == auth.SessionCookie {
			return c
		}
	}
	t.Fatal("login set no session cookie")
	return nil
}

// waitHTTP waits for serve to accept requests, failing early if a process
// exited.
func (h *harness) waitHTTP(t *testing.T, ctx context.Context, done <-chan error) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Minute)
	for {
		select {
		case err := <-done:
			t.Fatalf("an instance process exited during startup: %v", err)
		default:
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, h.base+"/api/auth/me", nil)
		if resp, err := http.DefaultTransport.RoundTrip(req); err == nil {
			_ = resp.Body.Close()
			return
		}
		require.True(t, time.Now().Before(deadline), "serve did not start listening")
		h.waitTick(ctx)
	}
}

// followUps are the jobs a sweep's result is not complete without, which
// production schedules minutes to hours out (the advisory match five
// minutes after new packages, the image and advisory sweeps past the boot
// storm, the boot correlation). The suite brings each one forward once,
// when nothing else is pending, as if that time had passed; it never inserts
// a job itself.
var followUps = []string{"refresh_osv", "refresh_image_vuln", "refresh_vm_vuln", "correlate"}

// quiesce waits until River has nothing available, running or retryable, no
// follow-up is still scheduled, (with fullCorrelation) a full correlation has
// completed after the last sync, and the graph generation is the same on three
// reads a poll apart:
// every job the sweep caused has run, and the graph holds its result.
func (h *harness) quiesce(t *testing.T, ctx context.Context, what string, fullCorrelation bool) {
	t.Helper()
	start := time.Now()
	last, stable := "", 0
	for {
		var pending int
		var kinds string
		err := h.pool.QueryRow(ctx, `SELECT count(*), coalesce(string_agg(DISTINCT kind, ','), '') FROM river_job
			WHERE state IN ('available','running','retryable') OR (state = 'scheduled' AND scheduled_at < now() + interval '5 seconds')`).Scan(&pending, &kinds)
		require.NoError(t, err)
		if pending == 0 {
			rows, err := h.pool.Query(ctx, `UPDATE river_job SET scheduled_at = now()
				WHERE state = 'scheduled' AND kind = ANY($1) AND NOT (id = ANY($2)) RETURNING id`, followUps, append([]int64{}, h.advanced...))
			require.NoError(t, err)
			moved := 0
			for rows.Next() {
				var id int64
				require.NoError(t, rows.Scan(&id))
				h.advanced = append(h.advanced, id)
				moved++
			}
			require.NoError(t, rows.Err())
			if moved > 0 {
				stable = 0
				h.waitTick(ctx)
				continue
			}
		}
		behind := false
		if fullCorrelation {
			err = h.pool.QueryRow(ctx, `SELECT NOT EXISTS (SELECT 1 FROM river_job j WHERE j.kind = 'correlate' AND j.state = 'completed'
				AND NOT (j.args ? 'changed_ids') AND j.finalized_at > (SELECT coalesce(max(finalized_at), 'epoch') FROM river_job
				WHERE kind IN ('sync_connector','sync_scope') AND state = 'completed'))`).Scan(&behind)
			require.NoError(t, err)
		}
		gen := h.generation(ctx)
		if pending == 0 && !behind && gen == last && strings.HasPrefix(gen, "ready/") {
			stable++
		} else {
			stable = 0
		}
		if stable >= 3 {
			return
		}
		last = gen
		if ctx.Err() != nil {
			t.Fatalf("%s: not quiescent after %s: %d jobs pending (%s), full correlation still due: %v, graph %s",
				what, time.Since(start).Round(time.Second), pending, kinds, behind, gen)
		}
		h.waitTick(ctx)
	}
}
