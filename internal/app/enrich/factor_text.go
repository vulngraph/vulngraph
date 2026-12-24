package enrich

import (
	"regexp"
	"strings"
)

// A factor's detail is stored when the finding is scored and read back until
// the next scoring, so wording a later release corrected lingers on every
// finding scored before it. currentFactorText rewrites the stored forms the
// current code no longer writes into what it writes now; anything else passes
// through unchanged.

// legacyUnmeasuredVerdict is the verdict an unwalkable blast reason carried
// before the reason became only the why: "unmeasured: <why>; blast radius is
// unmeasured" said the verdict twice.
const legacyUnmeasuredVerdict = "; blast radius is unmeasured"

// legacySignalFloor is the signal floor's old detail, which claimed the
// resource had no graph edges while the page showed a live walk from it.
var legacySignalFloor = regexp.MustCompile(`^context-blind finding \(([a-z0-9_]+)\) floored to the ([a-z]+) band — no graph edges for scoring to attach to$`)

// currentFactorText returns factors with stored legacy wording rewritten.
func currentFactorText(factors []Factor) []Factor {
	for i := range factors {
		factors[i].Detail = currentFactorDetail(factors[i])
	}
	return factors
}

func currentFactorDetail(f Factor) string {
	switch f.Source {
	case sourceBlastRadius:
		if strings.HasPrefix(f.Detail, "unmeasured: ") {
			return strings.TrimSuffix(f.Detail, legacyUnmeasuredVerdict)
		}
	case sourceSignalFloor:
		if m := legacySignalFloor.FindStringSubmatch(f.Detail); m != nil {
			return signalFloorDetail(m[1], m[2])
		}
	}
	return f.Detail
}
