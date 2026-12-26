package enrich

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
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

// legacyUnwalkable is an unwalkable seed's old reason, "the graph does not
// walk <type> (<why>)", which named the type id and graph internals.
var legacyUnwalkable = regexp.MustCompile(`the graph does not walk (an account root user|[a-z0-9_]+) \((?:[^()]|\([^()]*\))*\)`)

// legacyInventoryGap is the workload-inventory gap's old parenthesis, which
// counted runtimes by type id ("18 eks_cluster, 8 lambda_function").
var legacyInventoryGap = regexp.MustCompile(`no workload inventory \(([0-9]+ [a-z0-9_]+(?:, [0-9]+ [a-z0-9_]+)*)\)`)

var legacyRuntimeCount = regexp.MustCompile(`([0-9]+) ([a-z0-9_]+)`)

// blastZeroFloorDetail is the blast factor of a walk that reached nothing but
// counts only a floor (why): unmeasured, as the page's blast radius says.
func blastZeroFloorDetail(why string) string {
	return "unmeasured: nothing modelled is reachable from it, but that is a lower bound: " + why
}

// legacyZeroFloor is the zero floor's old detail, "at least 0 (<why>)
// reachable assets", which read as a measured zero.
var legacyZeroFloor = regexp.MustCompile(`^at least 0 \((.*)\) reachable assets$`)

func currentFactorDetail(f Factor) string {
	d := currentPlainWords(f.Detail)
	switch f.Source {
	case sourceBlastRadius:
		if strings.HasPrefix(d, "unmeasured: ") {
			return strings.TrimSuffix(d, legacyUnmeasuredVerdict)
		}
		if m := legacyZeroFloor.FindStringSubmatch(d); m != nil {
			return blastZeroFloorDetail(m[1])
		}
	case sourceSignalFloor:
		if m := legacySignalFloor.FindStringSubmatch(d); m != nil {
			return signalFloorDetail(m[1], m[2])
		}
	}
	return d
}

// currentPlainWords rewrites the old unwalkable-seed reason and the old
// inventory-gap counts into the words the current code writes, whichever
// factor carries them, so a factor stored before the change reads the same
// as one stored after, whatever the deploy order.
func currentPlainWords(d string) string {
	d = legacyUnwalkable.ReplaceAllStringFunc(d, func(old string) string {
		m := legacyUnwalkable.FindStringSubmatch(old)
		switch {
		case m[1] == "an account root user":
			return graphschema.RootUserReachReason
		case strings.Contains(old, "ends at a sentinel"):
			return asset.BlastOnlySentinelsWhy
		}
		if why := graphschema.BlastUnwalkedReason(m[1]); why != "" {
			return why
		}
		return old
	})
	return legacyInventoryGap.ReplaceAllStringFunc(d, func(old string) string {
		return legacyRuntimeCount.ReplaceAllStringFunc(old, func(part string) string {
			m := legacyRuntimeCount.FindStringSubmatch(part)
			n, err := strconv.Atoi(m[1])
			if err != nil {
				return part
			}
			return m[1] + " " + asset.RuntimeNoun(m[2], n)
		})
	})
}
