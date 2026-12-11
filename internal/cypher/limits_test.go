package cypher

import (
	"context"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// chain is MATCH over a pattern of hops anonymous rels.
func chain(hops int) string {
	return "MATCH ()" + strings.Repeat("-->()", hops) + " RETURN 1"
}

// refuseBound is how long refusing an oversized query may take. The quadratic
// work the caps prevent took seconds to minutes, and the allocation bounds
// pin it exactly; a wall-clock bound much tighter than this measures the CI
// runner's load, not the parser (50 ms failed on shared runners at 57-63 ms).
const refuseBound = 500 * time.Millisecond

// parseCost parses q and returns its wall time, the bytes it allocated and
// its error.
func parseCost(t *testing.T, q string) (time.Duration, uint64, error) {
	t.Helper()
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	start := time.Now()
	_, err := Parse(q)
	took := time.Since(start)
	runtime.ReadMemStats(&after)
	return took, after.TotalAlloc - before.TotalAlloc, err
}

func requireTooComplex(t *testing.T, err error, msg string) {
	t.Helper()
	var e *Error
	require.ErrorAs(t, err, &e)
	assert.Equal(t, CodeTooComplex, e.Code)
	assert.Contains(t, e.Message, msg)
}

func TestParse_SizeCapsLeaveRoomForShippedQueries(t *testing.T) {
	// The shipped maxima (parser.go) are 619 bytes, 76 AST nodes and 18
	// pattern elements; a cap within 10x of one would be a regression risk.
	assert.GreaterOrEqual(t, MaxQueryBytes, 10*619)
	assert.GreaterOrEqual(t, MaxASTNodes, 10*76)
	assert.GreaterOrEqual(t, MaxPatternElements, 10*18)
}

func TestParse_LongTextIsRefusedBeforeLexing(t *testing.T) {
	q := chain(20_000) // 20k hops: 100 KB of text
	require.Greater(t, len(q), MaxQueryBytes)
	took, alloc, err := parseCost(t, q)
	requireTooComplex(t, err, "over the limit of 65536 bytes")
	assert.Less(t, took, refuseBound*raceSlowdown)
	assert.Less(t, alloc, uint64(1<<20))
}

func TestParse_LongPatternIsRefusedAtTheElementCap(t *testing.T) {
	q := chain(9_000) // under the text cap, 35x the element cap
	require.LessOrEqual(t, len(q), MaxQueryBytes)
	took, alloc, err := parseCost(t, q)
	requireTooComplex(t, err, "more than 256 nodes and relationships")
	assert.Less(t, took, refuseBound*raceSlowdown)
	// Nearly all of it is the token slice of 63 KB of text, which the text
	// cap bounds.
	assert.Less(t, alloc, uint64(16<<20))

	_, err = Parse(chain(MaxPatternElements/2 - 1))
	require.NoError(t, err, "a pattern of 255 elements is legal")
	// Every pattern of the query counts: two parts and a subquery.
	half := strings.Repeat("-->()", 63) // 127 elements a part
	_, err = Parse("MATCH ()" + half + ", ()" + half + " WHERE EXISTS { MATCH ()-->() } RETURN 1")
	requireTooComplex(t, err, "more than 256 nodes and relationships")
}

func TestParse_LargeASTIsRefusedAtTheNodeCap(t *testing.T) {
	// "x," is two AST nodes (item and variable) in two bytes: 60k nodes.
	q := "RETURN x" + strings.Repeat(",x", 30_000)
	require.LessOrEqual(t, len(q), MaxQueryBytes)
	took, alloc, err := parseCost(t, q)
	requireTooComplex(t, err, "more than 50000 syntax nodes")
	assert.Less(t, took, refuseBound*raceSlowdown)
	// The densest text the caps allow: 60k tokens and 50k nodes, the most a
	// parse ever holds (about 21 MB).
	assert.Less(t, alloc, uint64(32<<20))

	_, err = Parse("RETURN x" + strings.Repeat(",x", 20_000))
	require.NoError(t, err, "40k nodes are legal")
}

// errAfter is a context whose Err turns to Canceled after n calls.
type errAfter struct {
	context.Context
	n int
}

func (c *errAfter) Err() error {
	if c.n <= 0 {
		return context.Canceled
	}
	c.n--
	return nil
}

func TestParseContext_StopsOnceTheContextIsDone(t *testing.T) {
	q := "RETURN x" + strings.Repeat(",x", 20_000)
	_, err := ParseContext(&errAfter{Context: context.Background()}, q)
	require.ErrorIs(t, err, context.Canceled)

	// Checked per ctxCheckEvery nodes: a small query never reads ctx.
	_, err = ParseContext(&errAfter{Context: context.Background()}, "RETURN 1")
	require.NoError(t, err)
}
