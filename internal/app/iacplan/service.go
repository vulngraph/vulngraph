package iacplan

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/scanner/iac"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Auditor writes the audit row for a submission. *audit.Service implements it.
type Auditor interface {
	Record(ctx context.Context, action, targetType, targetID string, details map[string]any)
}

// Limiter is a per-key token bucket. *auth.KeyedLimiter implements it.
type Limiter interface {
	Allow(key string) (bool, time.Duration)
}

// refusal audit budget, as for package inventory: one row a minute per caller
// and reason, bursting three.
const (
	refusalAuditPerMinute = 1
	refusalAuditBurst     = 3
)

// maxConcurrentPlans bounds the plans decoded and judged at once across every
// key: one plan can hold MaxBodyBytes and decode to several times that, so a
// per-key request rate alone does not bound the serve pod's memory.
const maxConcurrentPlans = 3

// maxBufferedPlans bounds the plan bodies held in memory at once across every
// key, read but not yet judged: each is up to MaxBodyBytes, so this caps them
// at maxBufferedPlans × MaxBodyBytes whatever the request rate.
const maxBufferedPlans = 4

// maxBufferedPlansPerKey is how many of those one key may hold, so one CI job
// cannot take every buffer.
const maxBufferedPlansPerKey = 2

// Service judges submitted plans.
type Service struct {
	audit    Auditor
	keys     Limiter // per key, charged before the body is read
	refusals Limiter
	slots    chan struct{} // plans being judged
	buffers  chan struct{} // plan bodies held in memory
	mu       sync.Mutex
	perKey   map[string]int // buffers each key holds
}

// NewService wires a Service. keys is the per-key request budget, charged
// before the body is decoded.
func NewService(audit Auditor, keys Limiter) *Service {
	return &Service{audit: audit, keys: keys, refusals: auth.NewKeyedLimiter(refusalAuditPerMinute, refusalAuditBurst),
		slots: make(chan struct{}, maxConcurrentPlans), buffers: make(chan struct{}, maxBufferedPlans),
		perKey: map[string]int{}}
}

// Submit decodes the plan in body — only once the key may submit and is
// inside its budget — and runs the live checks over it. failOn, when set,
// is the severity a finding must reach for the result to say the build fails.
func (s *Service) Submit(ctx context.Context, p Principal, body io.Reader, failOn string) (Result, error) {
	res, err := s.submit(p, body, failOn)
	if err != nil {
		s.recordRefusal(ctx, p, err)
		return Result{}, err
	}
	s.record(ctx, p, res, nil)
	return res, nil
}

func (s *Service) submit(p Principal, body io.Reader, failOn string) (Result, error) {
	if !p.MaySubmit() {
		return Result{}, ErrForbidden
	}
	if ok, _ := s.keys.Allow(p.KeyID); !ok {
		return Result{}, ErrRateLimited
	}
	if failOn != "" && !ValidFailOn(failOn) {
		return Result{}, fmt.Errorf("%w: fail_on must be one of info, low, medium, high, critical", ErrInvalid)
	}
	// The body is read in full, bounded by the route's MaxBytesReader, into one
	// of maxBufferedPlans buffers, before a judge slot is taken, so a slow
	// sender cannot hold a slot. The rate token is already spent by then and a
	// busy refusal keeps it: charging after the read would let a key over its
	// budget make the server read 32 MiB per request for free.
	if !s.takeBuffer(p.KeyID) {
		return Result{}, ErrBusy
	}
	defer s.releaseBuffer(p.KeyID)
	raw, err := io.ReadAll(body)
	if err != nil {
		if errors.As(err, new(*http.MaxBytesError)) {
			return Result{}, ErrTooLarge
		}
		return Result{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		return Result{}, ErrBusy
	}
	resources, err := iac.ParsePlan(bytes.NewReader(raw))
	if err != nil {
		return Result{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	decls := iac.Translate(resources)
	posture := iac.EvaluatePosture(decls)
	res := Result{Resources: len(decls), Evaluated: posture.Evaluated, Unknown: posture.Unknown, FailOn: failOn}
	for _, is := range posture.Issues {
		res.Findings = append(res.Findings, Finding{CheckID: is.RuleID, Title: is.Title, Severity: is.Severity,
			Resource: is.Resource, AssetType: is.AssetType, Remediation: is.Fix})
		if failOn != "" && AtLeast(is.Severity, failOn) {
			res.Failed = true
		}
	}
	return res, nil
}

func (s *Service) recordRefusal(ctx context.Context, p Principal, err error) {
	reason := rejectReason(err)
	if ok, _ := s.refusals.Allow(p.caller() + "\x00" + reason); !ok {
		log.FromContext(ctx).Warn().Str("reason", reason).Str("caller", p.caller()).
			Msg("iac plan refusal not audited: audit budget for this caller and reason is spent")
		return
	}
	s.record(ctx, p, Result{}, err)
}

// record writes counts only: never a resource address, value or finding text.
func (s *Service) record(ctx context.Context, p Principal, res Result, err error) {
	d := map[string]any{"outcome": OutcomeAccepted}
	if err != nil {
		d["outcome"], d["reason"] = OutcomeRejected, rejectReason(err)
	} else {
		d["resources"] = res.Resources
		d["findings"] = len(res.Findings)
		d["evaluated"] = res.Evaluated
		d["unknown"] = res.Unknown
		d["failed"] = res.Failed
	}
	target := p.KeyID
	if target == "" {
		target = "unknown"
	}
	s.audit.Record(ctx, AuditActionSubmit, AuditTargetKey, target, d)
}

// rejectReason is the stable code audited for a refusal.
func rejectReason(err error) string {
	switch {
	case errors.Is(err, ErrForbidden):
		return "forbidden"
	case errors.Is(err, ErrRateLimited):
		return "rate_limited"
	case errors.Is(err, ErrTooLarge):
		return "too_large"
	case errors.Is(err, ErrBusy):
		return "busy"
	case errors.Is(err, ErrInvalid):
		return "invalid"
	default:
		return "error"
	}
}

// takeBuffer takes one of the shared body buffers for key, unless key already
// holds its share or none is free.
func (s *Service) takeBuffer(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.perKey[key] >= maxBufferedPlansPerKey {
		return false
	}
	select {
	case s.buffers <- struct{}{}:
		s.perKey[key]++
		return true
	default:
		return false
	}
}

func (s *Service) releaseBuffer(key string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	<-s.buffers
	if s.perKey[key]--; s.perKey[key] <= 0 {
		delete(s.perKey, key)
	}
}
