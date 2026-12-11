// Package sandbox runs a repository's Terraform scan in a child process, so
// the parse and the evaluation of input Vulngraph does not control are bounded
// by the operating system rather than by every code path remembering to meter
// itself. A goroutine's recover cannot catch what goes wrong there — a stack
// overflow in the HCL parser, the runtime running out of memory — because
// both are fatal to the process; in the child they end only the child.
//
// The parent re-executes its own binary as `<binary> iac-eval` with
// ChildEnv set, writes the files to the child's stdin as JSON and reads the
// result from its stdout. The child limits itself before it reads anything
// (limits_*.go): CPU time with RLIMIT_CPU, memory with GOMEMLIMIT and, on
// Linux, RLIMIT_DATA, and goroutine stacks with debug.SetMaxStack. The parent
// adds a wall-clock deadline and caps the output it reads. Whatever the child
// does — crash, exceed a limit, run out of time, print too much — the scan's
// result is Truncated with the reason, so the Terraform claim is partial and
// nothing closes. The parent never parses HCL.
package sandbox

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/scanner/iac"
)

// ChildEnv marks the child process and carries its limits as JSON, so the
// child applies them before it reads any input; Subcommand is the argument it
// runs under.
const (
	ChildEnv   = "VULNGRAPH_IAC_EVAL_CHILD"
	Subcommand = "iac-eval"
)

// Limits bound one child.
type Limits struct {
	CPU time.Duration // RLIMIT_CPU
	// Memory is the child's budget: GOMEMLIMIT at about 70% of it, and on
	// Linux RLIMIT_DATA above it at hardLimit. On macOS only the soft
	// GOMEMLIMIT applies.
	Memory    int64
	Stack     int           // debug.SetMaxStack
	Wall      time.Duration // the parent's deadline
	MaxOutput int64         // bytes of result the parent reads
}

// defaultLimits bound a scan well above what real Terraform needs: a large
// repository parses and evaluates in about a second and a few hundred MiB.
// Memory comes from the installed plan (CurrentLimits).
var defaultLimits = Limits{
	CPU:       60 * time.Second,
	Memory:    devMemory,
	Stack:     64 << 20,
	Wall:      90 * time.Second,
	MaxOutput: 64 << 20,
}

// request is what the parent sends on the child's stdin.
type request struct {
	Files   map[string]string `json:"files"`
	Options iac.ScanOptions   `json:"options"`
}

// response is what the child returns: an iac.Result with its errors as text.
type response struct {
	Issues      []iac.Issue       `json:"issues"`
	ParseErrors map[string]string `json:"parse_errors"`
	Evaluated   int               `json:"evaluated"`
	Unknown     int               `json:"unknown"`
	Undecided   []iac.IssueKey    `json:"undecided"`
	Truncated   bool              `json:"truncated"`
}

// Failure is why a child produced no result.
type Failure struct{ Reason string }

func (f *Failure) Error() string { return "iac sandbox: " + f.Reason }

// selfPath is the binary to re-execute: /proc/self/exe on Linux, which names
// the running image even if the file on disk was replaced.
func selfPath() (string, error) {
	if runtime.GOOS == "linux" {
		return "/proc/self/exe", nil
	}
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("selfPath: %w", err)
	}
	return exe, nil
}

// childEnv is the child's whole environment: nothing of the parent's — no
// credential, no path, no configuration — only its limits.
func childEnv(limits Limits) []string {
	lim, _ := json.Marshal(limits) // a struct of numbers always encodes
	return []string{ChildEnv + "=" + string(lim), fmt.Sprintf("GOMEMLIMIT=%d", softLimit(limits.Memory))}
}

// softLimit is the GOMEMLIMIT a child runs with: about 70% of its memory, so
// the runtime collects well before the hard ceiling.
func softLimit(memory int64) int64 { return memory / 10 * 7 }

// hardLimit is a child's RLIMIT_DATA: its memory plus headroom for what the
// runtime's limit does not count — cgo thread stacks, scavenged pages the
// kernel still charges, the runtime's own overhead above GOMEMLIMIT.
func hardLimit(memory int64) int64 { return memory + max(256<<20, memory/4) }

// Scan runs iac.Scan over files in a child process within limits. A child
// that fails returns a *Failure, and the result to use is then
// Truncated(reason).
func Scan(ctx context.Context, files map[string]string, limits Limits, opts iac.ScanOptions) (iac.Result, error) {
	slot, ok := slots()
	if !ok {
		return iac.Result{}, &Failure{Reason: "the worker has no memory to run it in"}
	}
	select {
	case slot <- struct{}{}:
		defer func() { <-slot }()
	case <-ctx.Done():
		return iac.Result{}, &Failure{Reason: "cancelled"}
	}
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, limits.Wall)
	defer cancel()
	exe, err := selfPath()
	if err != nil {
		return iac.Result{}, &Failure{Reason: "could not start: " + err.Error()}
	}
	cmd := exec.CommandContext(ctx, exe, Subcommand)
	cmd.Env = childEnv(limits)
	in, err := json.Marshal(request{Files: files, Options: opts})
	if err != nil {
		return iac.Result{}, fmt.Errorf("Scan: %w", err)
	}
	cmd.Stdin = bytes.NewReader(in)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return iac.Result{}, fmt.Errorf("Scan: %w", err)
	}
	var stderr strings.Builder
	cmd.Stderr = &limitedWriter{w: &stderr, n: 4 << 10}
	if err := cmd.Start(); err != nil {
		return iac.Result{}, &Failure{Reason: "could not start: " + err.Error()}
	}
	out, readErr := io.ReadAll(io.LimitReader(stdout, limits.MaxOutput+1))
	if int64(len(out)) > limits.MaxOutput {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return iac.Result{}, &Failure{Reason: "its output exceeded the limit"}
	}
	waitErr := cmd.Wait()
	switch {
	case parent.Err() != nil:
		return iac.Result{}, &Failure{Reason: "cancelled"}
	case ctx.Err() != nil:
		return iac.Result{}, &Failure{Reason: "it ran past the time limit"}
	case waitErr != nil:
		return iac.Result{}, &Failure{Reason: "it stopped: " + exitReason(waitErr, stderr.String())}
	case readErr != nil:
		return iac.Result{}, &Failure{Reason: "its output could not be read"}
	}
	var resp response
	if err := json.Unmarshal(out, &resp); err != nil {
		return iac.Result{}, &Failure{Reason: "its output was not a result"}
	}
	res := iac.Result{Issues: resp.Issues, Evaluated: resp.Evaluated, Unknown: resp.Unknown, Undecided: resp.Undecided, Truncated: resp.Truncated}
	if len(resp.ParseErrors) > 0 {
		res.ParseErrors = make(map[string]error, len(resp.ParseErrors))
		for name, msg := range resp.ParseErrors {
			res.ParseErrors[name] = errors.New(msg)
		}
	}
	return res, nil
}

// exitReason names how the child ended: a signal (the CPU limit's SIGXCPU or
// SIGKILL, a kill), or the first line of a fatal error it printed.
func exitReason(err error, stderr string) string {
	var exit *exec.ExitError
	if errors.As(err, &exit) && !exit.Exited() {
		return exit.String()
	}
	if line, _, _ := strings.Cut(strings.TrimSpace(stderr), "\n"); line != "" {
		return line
	}
	return err.Error()
}

// limitedWriter keeps the first n bytes written to it.
type limitedWriter struct {
	w io.Writer
	n int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.n > 0 {
		k := min(len(p), l.n)
		_, _ = l.w.Write(p[:k])
		l.n -= k
	}
	return len(p), nil
}

// Serve is the child: it applies limits, then reads the files, scans them and
// writes the result. It returns an error the caller exits non-zero with.
func Serve(limits Limits, stdin io.Reader, stdout io.Writer) error {
	if err := applyLimits(limits); err != nil {
		return fmt.Errorf("Serve: %w", err)
	}
	var req request
	if err := json.NewDecoder(stdin).Decode(&req); err != nil {
		return fmt.Errorf("Serve: %w", err)
	}
	res := iac.ScanWith(context.Background(), req.Files, req.Options)
	resp := response{Issues: res.Issues, Evaluated: res.Evaluated, Unknown: res.Unknown, Undecided: res.Undecided, Truncated: res.Truncated}
	if len(res.ParseErrors) > 0 {
		resp.ParseErrors = make(map[string]string, len(res.ParseErrors))
		for name, err := range res.ParseErrors {
			resp.ParseErrors[name] = err.Error()
		}
	}
	if err := json.NewEncoder(stdout).Encode(resp); err != nil {
		return fmt.Errorf("Serve: %w", err)
	}
	return nil
}

// The child is any binary that links this package, re-executed with ChildEnv
// set: init turns it into the child before main (or a test binary's
// TestMain) runs, so no caller can forget to, and a re-executed test binary
// never runs its tests again.
func init() { serveIfChild() }

// serveIfChild runs Serve and exits when this process is a sandbox child.
func serveIfChild() {
	raw, ok := os.LookupEnv(ChildEnv)
	if !ok {
		return
	}
	var limits Limits
	if err := json.Unmarshal([]byte(raw), &limits); err != nil {
		fmt.Fprintln(os.Stderr, "iac sandbox: limits:", err)
		os.Exit(2)
	}
	if err := Serve(limits, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(0)
}
