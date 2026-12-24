package graphnative

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/graphmem"
)

// sink receives a stage's rows. push returns false when the sink wants no
// more rows; the stage feeding it then stops and calls done, which every
// stage calls exactly once after its last push.
type sink interface {
	push(row []any) bool
	done()
}

// stage is one compiled clause step. open makes its per-run state, feeding
// next.
type stage interface {
	open(r *runner, next sink) sink
}

// singlePlan is one single query: its stages and the slots its RETURN
// writes, in column order.
type singlePlan struct {
	nslots int
	stages []stage
	out    []int
}

// Plan is a bound query, safe for concurrent runs.
type Plan struct {
	cols     []string
	branches []*singlePlan
	// unionAll[i] joins branches[i+1] to the result so far.
	unionAll []bool
	sets     *propSets
	cat      *Catalog
	// params are the parameters the query reads; a run without one of them
	// fails, as the graph engine's execute does.
	params []string
	// slots counts the slots every branch binds, against MaxPlanSlots.
	slots int
}

// Columns are the result's column names.
func (p *Plan) Columns() []string { return p.cols }

// Slots is the number of slots the plan binds across its branches: its
// variables, projected items, aggregates and lambda parameters. A plan's
// retained size grows with it.
func (p *Plan) Slots() int { return p.slots }

// runner is one run's state.
type runner struct {
	ctx      context.Context
	deadline time.Time
	snap     *graphmem.Snapshot
	cat      *Catalog
	sets     *propSets
	params   map[string]any
	ticks    int
	nslots   int
	maxCells int
	cells    int
	out      [][]any
	stopped  bool
	pool     *MemPool
	held     int64        // bytes held for the rest of the run (mem.go)
	kept     map[any]bool // lists and structs keepRow charged
	result   int64        // of held, what the result rows hold
	scratch  int64        // bytes of produced values, released per row (mem.go)
	// folding marks the runner a bind-time fold evaluates with.
	folding bool
	// vis hides nodes from the run; nil shows every node.
	vis *Visibility
}

// tickEvery is how many units of work run between interruption checks.
const tickEvery = 1024

// tick counts one unit of work (a scanned node, an expanded edge, a sorted
// row) and stops the query once its context is done or its deadline passed.
func (r *runner) tick() { r.work(1) }

// work counts n units of work, as one loop iteration that does n steps.
func (r *runner) work(n int) {
	if r == nil {
		return // a constant folded at bind time
	}
	before := r.ticks
	r.ticks += n
	if r.ticks/tickEvery == before/tickEvery {
		return
	}
	r.checkInterrupt()
}

func (r *runner) checkInterrupt() {
	if r.ctx.Err() != nil || (!r.deadline.IsZero() && time.Now().After(r.deadline)) {
		fail(ClassInterrupted, interruptedMessage)
	}
}

// RunOptions bound one run.
type RunOptions struct {
	// Deadline stops the run when passed; zero means none.
	Deadline time.Time
	// MaxCells caps rows × columns held for the result; zero means no cap.
	MaxCells int
	// Pool is the working memory the run charges; nil means unbounded.
	Pool *MemPool
	// Visible restricts the run to the nodes it shows; nil shows every node.
	// It must have been built for the snapshot the run reads.
	Visible *Visibility
}

// Run executes the plan on snap. The whole result is computed before Run
// returns, as the graph engine computes it at execute time, so a runtime failure or
// an interrupt is Run's error, never a row's; converting the rows to
// result values is left to Rows.Next.
func (p *Plan) Run(ctx context.Context, snap *graphmem.Snapshot, params map[string]any, opts RunOptions) (rows *Rows, err error) {
	r := &runner{ctx: ctx, deadline: opts.Deadline, snap: snap, cat: p.cat, sets: p.sets, maxCells: opts.MaxCells, pool: opts.Pool, vis: opts.Visible}
	// The run's working memory ends here; its result rows stay charged
	// until the caller has converted or closed them.
	defer func() {
		if err != nil {
			r.release()
			return
		}
		rows.pool, rows.charge = r.pool, r.releaseWorking()
	}()
	r.params = make(map[string]any, len(params))
	for k, v := range params {
		pv, perr := paramValue(v)
		if errors.Is(perr, errTooDeep) {
			return nil, newError(ClassResourceLimit, "Runtime exception: parameter %s: %v", k, perr)
		}
		if perr != nil {
			return nil, newError(ClassRuntime, "Runtime exception: parameter %s: %v", k, perr)
		}
		r.params[k] = pv
	}
	for _, name := range p.params {
		if _, ok := r.params[name]; !ok {
			// An unbound parameter is the caller's query, not a failure.
			return nil, newError(ClassRejected, "Parameter %s not found.", name)
		}
	}
	defer func() {
		if rec := recover(); rec != nil {
			rows, err = nil, recovered(ctx, rec)
		}
	}()
	r.checkInterrupt()
	var result [][]any
	for i, br := range p.branches {
		r.out = nil
		r.stopped = false
		br.run(r)
		distinct := i > 0 && !p.unionAll[i-1]
		if distinct {
			// UNION removes duplicates across everything so far.
			merged := result[:0:0]
			seen := map[string]bool{}
			for _, row := range append(result, r.out...) {
				r.tick()
				k := r.keyOf(row)
				if !seen[k] {
					r.charge(int64(len(k)) + entryBytes)
					seen[k] = true
					merged = append(merged, row)
				}
			}
			result = merged
			continue
		}
		result = append(result, r.out...)
	}
	return &Rows{plan: p, snap: snap, rows: result}, nil
}

func (sp *singlePlan) run(r *runner) {
	r.nslots = sp.nslots
	var s sink = &collector{r: r, out: sp.out}
	for i := len(sp.stages) - 1; i >= 0; i-- {
		s = sp.stages[i].open(r, s)
	}
	s.push(make([]any, sp.nslots))
	s.done()
}

// collector copies RETURN's slots into the result.
type collector struct {
	r   *runner
	out []int
}

func (c *collector) push(row []any) bool {
	vals := make([]any, len(c.out))
	for i, s := range c.out {
		vals[i] = row[s]
	}
	c.r.tick()
	c.r.result += c.r.keepRow(vals)
	c.r.cells += len(vals)
	if c.r.maxCells > 0 && c.r.cells > c.r.maxCells {
		fail(ClassResourceLimit, bufferFullMessage)
	}
	c.r.out = append(c.r.out, vals)
	return true
}

func (c *collector) done() {}

// Rows is a computed result. Next converts one row at a time. The rows
// hold their run's pool until the last is converted or Close is called;
// a Rows is used by one goroutine at a time.
type Rows struct {
	plan   *Plan
	snap   *graphmem.Snapshot
	rows   [][]any
	next   int
	budget *Budget
	pool   *MemPool
	charge int64 // what the rows hold of pool
}

// Close returns what the rows hold to their pool; Next after it still
// converts the rows. Closing twice is a no-op.
func (rs *Rows) Close() {
	if rs.pool != nil && rs.charge != 0 {
		rs.pool.used.Add(-rs.charge)
		rs.charge = 0
	}
}

// Budget bounds the conversion of a result's values, consumed across rows
// (the graph engine binding's ResultBudget, applied to the same value shapes).
type Budget struct {
	Bytes              int
	Values             int
	MaxCellBytes       int
	MaxCollectionItems int
	MaxDepth           int
}

// SetBudget bounds every later Next.
func (rs *Rows) SetBudget(b *Budget) { rs.budget = b }

// Columns are the result's column names.
func (rs *Rows) Columns() []string { return rs.plan.cols }

// Len is the number of rows.
func (rs *Rows) Len() int { return len(rs.rows) }

// HasNext reports whether a row remains.
func (rs *Rows) HasNext() bool { return rs.next < len(rs.rows) }

// Next converts the next row. With a budget that runs out it returns
// ErrResultLimit and no values.
func (rs *Rows) Next() ([]any, error) {
	if rs.next >= len(rs.rows) {
		return nil, errors.New("graphnative: no more rows")
	}
	row := rs.rows[rs.next]
	rs.next++
	if rs.next == len(rs.rows) {
		defer rs.Close()
	}
	cv := converter{snap: rs.snap, cat: rs.plan.cat, sets: rs.plan.sets}
	for _, v := range row {
		// The conversion recurses a level a list or struct nests, which
		// construction bounds (nest.go).
		if depthOf(v) > maxValueDepth {
			return nil, ErrResultLimit
		}
	}
	if rs.budget != nil {
		if err := rs.budget.checkRow(rs.plan.cols, row, &cv); err != nil {
			return nil, err
		}
	}
	vals := make([]any, len(row))
	for i, v := range row {
		vals[i] = cv.value(v)
	}
	return vals, nil
}

// String makes a plan printable in test failures.
func (p *Plan) String() string { return fmt.Sprintf("plan%v", p.cols) }
