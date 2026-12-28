package collect

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

type stubCollector struct{}

func (stubCollector) Collect(context.Context, map[string]string) (Result, error) {
	return Result{}, nil
}

func TestRegistry_ForRegistered(t *testing.T) {
	r := NewRegistry()
	r.Register(connector.TypeGitHub, stubCollector{})

	got, err := r.For(connector.TypeGitHub)
	require.NoError(t, err)
	require.NotNil(t, got)
}

func TestRegistry_ForUnregistered(t *testing.T) {
	r := NewRegistry()
	_, err := r.For(connector.TypeAWS)
	require.ErrorContains(t, err, `no collector registered for type "aws"`)
}

// MarkComplete is the only writer of CompletedEnumerations, so it is also the
// only place a malformed completeness claim can be rejected. Each of these is a
// claim that cannot be attributed to anything, and an unattributable claim must
// not read as coverage — a future enforce mode would take it as licence to
// delete whatever it could not place.
func TestMarkComplete_RejectsUnattributableClaims(t *testing.T) {
	for _, tc := range []struct {
		name  string
		scope string
		types []string
		n     int
	}{
		{"no scope", "", []string{"ec2_instance"}, 3},
		{"no types", "eu-west-1/ec2:instances", nil, 3},
		{"empty type", "eu-west-1/ec2:instances", []string{"ec2_instance", ""}, 3},
		{"negative count", "eu-west-1/ec2:instances", []string{"ec2_instance"}, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var r Result
			r.MarkComplete(tc.scope, tc.types, tc.n)
			require.Empty(t, r.CompletedEnumerations)
		})
	}
}

// Zero is a real, useful reading: a scope that enumerated everything and found
// nothing is exactly the case where every stored asset under it is a deletion
// candidate, so it must not be confused with "did not report".
func TestMarkComplete_ZeroCountIsARealEnumeration(t *testing.T) {
	var r Result
	r.MarkComplete("eu-west-1/ec2:instances", []string{"ec2_instance"}, 0)
	require.Equal(t, []ScopeEnumeration{
		{Scope: "eu-west-1/ec2:instances", Types: []string{"ec2_instance"}, Count: 0},
	}, r.CompletedEnumerations)
}

// Partial and CompletedEnumerations describe different granularities and must
// coexist: the whole point is that one failed family no longer erases what the
// other twenty scopes proved.
func TestMarkComplete_CoexistsWithPartial(t *testing.T) {
	r := Result{Partial: true}
	r.MarkComplete("eu-west-1/ec2:instances", []string{"ec2_instance"}, 7)
	require.True(t, r.Partial)
	require.Len(t, r.CompletedEnumerations, 1)
}

// batchStreamer emits its batches in order, stopping at emit's first error,
// then returns res and err.
type batchStreamer struct {
	batches [][]finding.Finding
	res     Result
	err     error
	emitted int
}

func (s *batchStreamer) Collect(ctx context.Context, cfg map[string]string) (Result, error) {
	return CollectAll(ctx, s, cfg)
}

func (s *batchStreamer) CollectStream(_ context.Context, _ map[string]string, emit func([]finding.Finding) error) (Result, error) {
	for _, batch := range s.batches {
		s.emitted++
		if err := emit(batch); err != nil {
			return Result{}, err
		}
	}
	return s.res, s.err
}

// Collect built from CollectStream returns every streamed finding, in order,
// beside the rest of the Result.
func TestCollectAll_GathersEveryStreamedBatch(t *testing.T) {
	s := &batchStreamer{
		batches: [][]finding.Finding{{{ID: "a"}, {ID: "b"}}, nil, {{ID: "c"}}},
		res:     Result{Assets: []asset.Asset{{ID: "asset"}}, Partial: true},
	}
	var streamed []finding.Finding
	_, err := s.CollectStream(t.Context(), nil, func(batch []finding.Finding) error {
		streamed = append(streamed, batch...)
		return nil
	})
	require.NoError(t, err)

	res, err := s.Collect(t.Context(), nil)
	require.NoError(t, err)
	require.Equal(t, []finding.Finding{{ID: "a"}, {ID: "b"}, {ID: "c"}}, res.Findings)
	require.Equal(t, streamed, res.Findings, "both paths produce the same findings")
	require.Equal(t, s.res.Assets, res.Assets)
	require.True(t, res.Partial)
}

// The gathered findings are copies: the worker zeroes a batch it was handed,
// and CollectAll's caller must not see that through a shared backing array.
func TestCollectAll_DoesNotAliasABatch(t *testing.T) {
	batch := []finding.Finding{{ID: "a"}}
	res, err := CollectAll(t.Context(), &batchStreamer{batches: [][]finding.Finding{batch}}, nil)
	require.NoError(t, err)
	clear(batch)
	require.Equal(t, "a", res.Findings[0].ID)
}

func TestCollectAll_ReturnsTheCollectorsError(t *testing.T) {
	denied := errors.New("AccessDenied")
	res, err := CollectAll(t.Context(), &batchStreamer{batches: [][]finding.Finding{{{ID: "a"}}}, err: denied}, nil)
	require.ErrorIs(t, err, denied)
	require.Len(t, res.Findings, 1)
}

// A streaming collector written to the contract stops at emit's error and
// returns it.
func TestFindingStreamer_EmitErrorStopsTheCollection(t *testing.T) {
	full := errors.New("storage unavailable")
	s := &batchStreamer{batches: [][]finding.Finding{{{ID: "a"}}, {{ID: "b"}}, {{ID: "c"}}}}
	calls := 0
	_, err := s.CollectStream(t.Context(), nil, func([]finding.Finding) error {
		if calls++; calls == 2 {
			return full
		}
		return nil
	})
	require.ErrorIs(t, err, full)
	require.Equal(t, 2, s.emitted, "no batch is emitted after the failure")
}

func TestScopeReads_RoundTrip(t *testing.T) {
	reads := map[string]time.Time{
		"us-east-1":       time.Unix(1700000000, 123),
		"global services": time.Unix(1600000000, 0),
	}
	enc := EncodeScopeReads(reads)
	require.Equal(t, "global services=1600000000000000000,us-east-1=1700000000000000123", enc, "sorted, so the cfg is stable")
	got := DecodeScopeReads(enc)
	require.Len(t, got, 2)
	for scope, at := range reads {
		require.True(t, got[scope].Equal(at), scope)
	}

	require.Empty(t, DecodeScopeReads(""))
	require.Equal(t, map[string]time.Time{"b": time.Unix(0, 5)}, DecodeScopeReads("a,b=5,c=x"),
		"a malformed pair is left out, so that scope reads as never read and goes first")
}

func TestDropCompleteIn_ExactAndPrefix(t *testing.T) {
	var r Result
	r.MarkComplete("us-east-1/ec2:instances", []string{"ec2_instance"}, 3)
	r.MarkComplete("us-east-1/guardduty:findings", []string{"threat"}, 2)
	r.MarkComplete("eu-west-1/ec2:instances", []string{"ec2_instance"}, 1)

	// Exact "<scope>/<family>" drops only that family; sibling families in the
	// same region stay intact.
	r.DropCompleteIn([]string{"us-east-1/guardduty:findings"})
	require.Equal(t, []ScopeEnumeration{
		{Scope: "us-east-1/ec2:instances", Types: []string{"ec2_instance"}, Count: 3},
		{Scope: "eu-west-1/ec2:instances", Types: []string{"ec2_instance"}, Count: 1},
	}, r.CompletedEnumerations)

	// Prefix "<scope>" still drops every family under "<scope>/".
	r.DropCompleteIn([]string{"us-east-1"})
	require.Equal(t, []ScopeEnumeration{
		{Scope: "eu-west-1/ec2:instances", Types: []string{"ec2_instance"}, Count: 1},
	}, r.CompletedEnumerations)
}
