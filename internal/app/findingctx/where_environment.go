package findingctx

import (
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// environmentLine says the finding's environment and where it came from, or,
// when it is unknown, exactly what was checked. A package or an image is
// placed by the workloads that run it (enrich's runner routing); anything else
// by its own row (asset.ClassifyEnvironment).
func environmentLine(fc FindingContext) WhereLine {
	f := fc.Finding
	c := fc.Provenance.Env
	runsElsewhere := whereKind(f) == WhereKindPackage || whereKind(f) == WhereKindImage
	// A package's or image's own row (c) says where it is stored, not where it
	// runs: only routing's answer from its runners places it, so its own
	// classification never stands in for that answer.
	if env := f.Environment; env != "" && env != string(asset.EnvUnknown) {
		switch {
		case runsElsewhere:
			return line(WhereKnown, env+" (where the workloads and hosts that run it run)")
		case c.Env == asset.Environment(env) && c.Source != "":
			return line(WhereKnown, env+" ("+envSourceWords(c.Source)+")")
		}
		return line(WhereKnown, env)
	}
	if c.Env.Known() && !runsElsewhere {
		return line(WhereKnown, string(c.Env)+" ("+envSourceWords(c.Source)+")")
	}
	if c.Source == asset.EnvSourceConflictDeclaredProd && !runsElsewhere {
		return unknown("its connector declares it prod but its own tags or namespace name another stage, so neither is trusted")
	}
	if tier, ok := strings.CutPrefix(c.Source, "conflict:"); ok && !runsElsewhere {
		return unknown("the resource's " + tier + "s name different environments, so neither is trusted")
	}
	if f.Environment == "" {
		return unknown("not placed yet: enrichment has not classified this finding, or a read it needed failed")
	}
	if runsElsewhere {
		return unknown("no workload, host or image that runs it has a known environment (from its tags, " +
			"Kubernetes namespace or a connector declaration), or one that runs it is unclassified or was not read")
	}
	return unknown("checked " + asset.EnvCheckedEvidence + "; none names one")
}

// envSourceWords is ClassifyEnvironment's Source in words.
func envSourceWords(source string) string {
	switch {
	case source == asset.EnvSourceConnector:
		return "declared on its connector"
	case source == asset.EnvSourceConnectorAccount:
		return "declared for its account on the connector"
	case source == "namespace":
		return "from its Kubernetes namespace"
	case source == "account_id":
		return "from its account id"
	case strings.HasPrefix(source, "tag:"):
		return "from its " + strings.TrimPrefix(source, "tag:") + " tag"
	case strings.HasPrefix(source, "metadata:"):
		return "from its " + strings.TrimPrefix(source, "metadata:") + " metadata"
	case source == "":
		return "source not recorded"
	}
	return "classified from " + source
}
