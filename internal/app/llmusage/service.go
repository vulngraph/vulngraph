package llmusage

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/vulngraph/vulngraph/internal/llm"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// recordTimeout bounds one ledger write. The write outlives the caller's
// cancellation (a user closing the chat tab does not un-spend the tokens).
const recordTimeout = 5 * time.Second

// Repo is the ledger store.
type Repo interface {
	Insert(ctx context.Context, rec Record) error
	SpendSince(ctx context.Context, since time.Time) (Spend, error)
	UserSpendSince(ctx context.Context, userID string, monthStart, dayStart time.Time) (UserSpend, error)
	Summarize(ctx context.Context, since, until time.Time) ([]Line, error)
}

// Service records model calls and enforces the monthly budget.
type Service struct {
	repo   Repo
	prices PriceTable
	budget Budget
	// models routes purposes to a model (LLM_PURPOSE_MODELS); nil routes none.
	models PurposeModels
	now    func() time.Time

	// gate serialises budget checks with the reservations they make
	// (reserve.go), so concurrent calls cannot all pass on one reading.
	gate sync.Mutex
	// readTimeout bounds each ledger read made under gate (spendReadTimeout).
	readTimeout time.Duration

	// mu guards the two in-memory additions to the ledger total.
	mu sync.Mutex
	// unrecorded is spend whose ledger write failed, for the month starting
	// at unrecordedMonth. It is added to every budget check, so a failing
	// ledger write can never make spend look smaller than it was.
	unrecordedMonth time.Time
	unrecorded      Spend
	// unrecordedByUser is the same, per user, for the per-user caps. It is
	// cleared with unrecorded at a month change; a day change resets the
	// user's day total when it next grows or is read.
	unrecordedByUser map[string]userUnrecorded
	// inflight is reserved spend of calls not yet recorded.
	inflight inflight
}

// NewService builds the ledger service. A zero Budget is unlimited.
func NewService(repo Repo, prices PriceTable, budget Budget) *Service {
	return &Service{repo: repo, prices: prices, budget: budget, now: time.Now, readTimeout: spendReadTimeout}
}

// WithPurposeModels routes the given purposes to their models in every
// client this service wraps. It returns s for chaining at wiring time.
func (s *Service) WithPurposeModels(m PurposeModels) *Service {
	s.models = m
	return s
}

// record writes one call to the ledger, charging llm.ChargeableUsage (the
// worst case when the provider reported nothing). resp is nil when the call
// failed before a response existed.
func (s *Service) record(ctx context.Context, p Purpose, userID string, provider llm.Provider, req llm.Request, resp *llm.Response, callErr error) {
	usage := llm.ChargeableUsage(req, resp)
	model := req.Model
	if resp != nil && resp.Model != "" {
		model = resp.Model
	}
	model = orUnknown(model)
	cost, defaulted := s.chargedCost(req.Model, model, usage)
	rec := Record{
		Purpose:       p,
		UserID:        userID,
		Provider:      string(provider),
		Model:         model,
		Usage:         usage,
		Failed:        callErr != nil,
		CostMicroUSD:  cost,
		DefaultPriced: defaulted,
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTimeout)
	defer cancel()
	if err := s.repo.Insert(wctx, rec); err != nil {
		s.addUnrecorded(rec)
		log.FromContext(ctx).Error().Err(err).Str("purpose", string(p)).Int64("cost_micro_usd", rec.CostMicroUSD).
			Msg("llmusage: ledger write failed — spend held in memory against the budget")
	}
}

// chargedCost prices usage at the dearer of the requested and the served
// model. The served name is what a server reports: an Azure deployment name
// or a gateway alias the price table may not list, or lists at a "*" of zero.
// Charging only that name could drop a call below the price it was reserved
// at. An empty requested model (a backend that cannot resolve one) adds no
// price, so the default is not charged on top of a known served name.
//
// defaulted reports whether the charged cost came from DefaultPrice: the
// dearer lookup was a default one. On a tie a table price accounts for it.
// A call that costs nothing (no tokens, as a call failed before any usage)
// was charged nothing at the fallback, so it is not default-priced.
func (s *Service) chargedCost(requested, served string, usage llm.Usage) (cost int64, defaulted bool) {
	price, known := s.prices.Lookup(served)
	cost, defaulted = price.CostMicroUSD(usage), !known
	if requested != "" && requested != served {
		reqPrice, reqKnown := s.prices.Lookup(requested)
		reqCost := reqPrice.CostMicroUSD(usage)
		switch {
		case reqCost > cost:
			cost, defaulted = reqCost, !reqKnown
		case reqCost == cost && reqKnown:
			defaulted = false
		}
	}
	if cost == 0 {
		defaulted = false
	}
	return cost, defaulted
}

// Summary reports a calendar month ("YYYY-MM"; empty = the current month).
func (s *Service) Summary(ctx context.Context, month string) (Summary, error) {
	since := MonthStart(s.now())
	until := since.AddDate(0, 1, 0)
	if month != "" {
		var err error
		if since, until, err = ParseMonth(month); err != nil {
			return Summary{}, fmt.Errorf("Summary: %w", err)
		}
	}
	lines, err := s.repo.Summarize(ctx, since, until)
	if err != nil {
		return Summary{}, fmt.Errorf("Summary: %w", err)
	}
	sum := Summary{Month: since.Format("2006-01"), Since: since, Until: until, Budget: s.budget, Lines: lines}
	defaulted, unknownSource, unpriced := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, l := range lines {
		sum.TotalMicroUSD += l.CostMicroUSD
		if l.Interactive {
			sum.InteractiveMicroUSD += l.CostMicroUSD
		}
		if l.DefaultPricedCalls > 0 {
			defaulted[l.Model] = true
			sum.DefaultPricedMicroUSD += l.DefaultPricedMicroUSD
		}
		if l.PriceSourceUnknownCalls > 0 {
			unknownSource[l.Model] = true
			sum.PriceSourceUnknownCalls += l.PriceSourceUnknownCalls
			sum.PriceSourceUnknownMicroUSD += l.PriceSourceUnknownMicroUSD
		}
		if _, known := s.prices.Lookup(l.Model); !known {
			unpriced[l.Model] = true
		}
	}
	sum.DefaultPriceUsedForModels = sortedKeys(defaulted)
	sum.PriceSourceUnknownForModels = sortedKeys(unknownSource)
	sum.UnpricedModels = sortedKeys(unpriced)
	if u := s.plusUnrecorded(since, Spend{}); u.TotalMicroUSD > 0 {
		sum.UnrecordedMicroUSD = u.TotalMicroUSD
	}
	return sum, nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func orUnknown(model string) string {
	if model == "" {
		return "unknown"
	}
	return model
}

// userUnrecorded is one user's unrecorded spend for the day starting at day.
type userUnrecorded struct {
	day           time.Time
	dayMicroUSD   int64
	monthMicroUSD int64
}

func (s *Service) addUnrecorded(rec Record) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	month := MonthStart(now)
	if !s.unrecordedMonth.Equal(month) {
		s.unrecordedMonth, s.unrecorded, s.unrecordedByUser = month, Spend{}, nil
	}
	s.unrecorded.TotalMicroUSD += rec.CostMicroUSD
	if rec.Purpose.Interactive() {
		s.unrecorded.InteractiveMicroUSD += rec.CostMicroUSD
	}
	if rec.UserID == "" {
		return
	}
	if s.unrecordedByUser == nil {
		s.unrecordedByUser = map[string]userUnrecorded{}
	}
	u := s.unrecordedByUser[rec.UserID]
	if day := DayStart(now); !u.day.Equal(day) {
		u.day, u.dayMicroUSD = day, 0
	}
	u.dayMicroUSD += rec.CostMicroUSD
	u.monthMicroUSD += rec.CostMicroUSD
	s.unrecordedByUser[rec.UserID] = u
}

// plusUserUnrecorded adds userID's unrecorded spend for the month and day
// containing now to spend.
func (s *Service) plusUserUnrecorded(userID string, now time.Time, spend UserSpend) UserSpend {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.unrecordedMonth.Equal(MonthStart(now)) {
		return spend
	}
	u := s.unrecordedByUser[userID]
	spend.MonthMicroUSD += u.monthMicroUSD
	if u.day.Equal(DayStart(now)) {
		spend.DayMicroUSD += u.dayMicroUSD
	}
	return spend
}

func (s *Service) plusUnrecorded(month time.Time, spend Spend) Spend {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.unrecordedMonth.Equal(month) {
		spend.TotalMicroUSD += s.unrecorded.TotalMicroUSD
		spend.InteractiveMicroUSD += s.unrecorded.InteractiveMicroUSD
	}
	return spend
}

// Client wraps next so every call reserves its worst case against the budget
// before it is made and is recorded under p after (reserve.go). A nil next stays nil: LLM features test
// for a nil client to degrade (503 or heuristics).
func (s *Service) Client(next llm.Client, p Purpose) llm.Client {
	if next == nil {
		return nil
	}
	return &meteredClient{next: next, svc: s, purpose: p}
}

type meteredClient struct {
	next    llm.Client
	svc     *Service
	purpose Purpose
}

func (m *meteredClient) Provider() llm.Provider { return m.next.Provider() }

// resolve fixes the model a call runs on before it is priced or sent: a
// caller's own pin wins, then the purpose's routed model, then the model the
// backend picks for the request's tier. Left empty (a backend that cannot say),
// the call is priced and recorded as "unknown", as before.
func (m *meteredClient) resolve(req llm.Request) llm.Request {
	if req.Model != "" {
		return req
	}
	req.Model = m.svc.models[m.purpose]
	if req.Model == "" {
		if rs, ok := m.next.(llm.ModelResolver); ok {
			req.Model = rs.ResolveModel(req)
		}
	}
	return req
}

func (m *meteredClient) Complete(ctx context.Context, req llm.Request) (resp *llm.Response, err error) {
	req = m.resolve(req)
	r, err := m.svc.Reserve(ctx, m.purpose, req)
	if err != nil {
		return nil, err
	}
	defer func() { m.settle(ctx, r, req, resp, err, recover()) }()
	return m.next.Complete(ctx, req)
}

func (m *meteredClient) Stream(ctx context.Context, req llm.Request, onText func(string)) (resp *llm.Response, err error) {
	req = m.resolve(req)
	r, err := m.svc.Reserve(ctx, m.purpose, req)
	if err != nil {
		return nil, err
	}
	defer func() { m.settle(ctx, r, req, resp, err, recover()) }()
	return m.next.Stream(ctx, req, onText)
}

// settle runs deferred, so a panic in the provider client or in a caller's
// onText still records the call (as failed, at its worst case) and releases
// its reservation — a leaked reservation would hold budget until restart.
// The panic is re-raised for the caller's own recovery.
func (m *meteredClient) settle(ctx context.Context, r *Reservation, req llm.Request, resp *llm.Response, err error, panicked any) {
	if panicked != nil {
		err = fmt.Errorf("llm call panicked: %v", panicked)
	}
	m.svc.Settle(ctx, r, m.next.Provider(), req, resp, err)
	if panicked != nil {
		panic(panicked)
	}
}
