package asset

import (
	"errors"
)

// BlastStaleError is ErrBlastStale with why no sweep stands behind the walk.
// Its message is the reason a caller shows a person.
type BlastStaleError struct{ Why string }

func (e *BlastStaleError) Error() string {
	return "blast radius is unmeasured: " + e.Why
}

func (e *BlastStaleError) Unwrap() error { return ErrBlastStale }

// Why a walk is stale (BlastStaleError.Why).
const (
	StaleNoSweep     = "no full correlation sweep has completed within the edge freshness window, so the edges a walk follows have aged out"
	StaleMarkerError = "the correlation sweep marker could not be read"
	StaleNewAsset    = "the asset was first seen after the newest full correlation sweep, which has not evaluated it yet"
)

// SweepOutage reports whether err is a stale walk for want of any current
// correlation sweep (none within the freshness window, or the marker
// unreadable), as opposed to one asset the newest sweep has not reached yet.
// The first clears only when correlation recovers, the second at the next
// sweep.
func SweepOutage(err error) bool {
	var se *BlastStaleError
	return errors.As(err, &se) && se.Why != StaleNewAsset
}

// BlastStaleReason returns the person-facing reason carried by a stale-walk
// error, or "" when err is not one.
func BlastStaleReason(err error) string {
	var se *BlastStaleError
	if errors.As(err, &se) {
		return se.Error()
	}
	return ""
}

// BlastUnmeasuredReason is the person-facing reason a walk measured nothing,
// whether no walk can leave the seed or no current sweep stands behind it, or
// "" when err is neither.
func BlastUnmeasuredReason(err error) string {
	if r := BlastUnwalkableReason(err); r != "" {
		return r
	}
	return BlastStaleReason(err)
}
