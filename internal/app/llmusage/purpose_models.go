package llmusage

import (
	"fmt"
	"slices"
	"strings"
)

// PurposeModels maps a routable purpose to the model its calls run on.
type PurposeModels map[Purpose]string

// routablePurposes may be pointed at another model. Reason, adjudicate and
// drift_analysis are pinned by their own settings and gated by eval golden sets
// (reason and adjudicate: ADR 038; drift_analysis: drift_eval_test.go), so a model
// swap there goes through REASON_MODEL / ADJUDICATOR_MODEL /
// DRIFT_ANALYSIS_MODEL and an eval run, not through this map.
var routablePurposes = []Purpose{PurposeChat, PurposeNLQuery, PurposeRefine, PurposeCTTriage}

var pinnedPurposes = []Purpose{PurposeReason, PurposeAdjudicate, PurposeDriftAnalysis}

// ParsePurposeModels reads LLM_PURPOSE_MODELS: comma-separated purpose=model
// pairs, e.g. "chat=claude-sonnet-4-5,nl_query=claude-haiku-4-5". Empty is
// valid and routes nothing. An unknown or pinned purpose, an empty model or a
// repeated purpose is an error, so a typo cannot silently route nothing.
func ParsePurposeModels(raw string) (PurposeModels, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	out := PurposeModels{}
	for _, pair := range strings.Split(raw, ",") {
		name, model, ok := strings.Cut(pair, "=")
		name, model = strings.TrimSpace(name), strings.TrimSpace(model)
		if !ok || name == "" {
			return nil, fmt.Errorf("ParsePurposeModels: LLM_PURPOSE_MODELS entry %q is not purpose=model", strings.TrimSpace(pair))
		}
		p := Purpose(name)
		if slices.Contains(pinnedPurposes, p) {
			return nil, fmt.Errorf("ParsePurposeModels: LLM_PURPOSE_MODELS cannot route %q: its model is pinned by its own setting and eval run", name)
		}
		if !slices.Contains(routablePurposes, p) {
			return nil, fmt.Errorf("ParsePurposeModels: LLM_PURPOSE_MODELS names unknown purpose %q (routable: %s)", name, joinPurposes(routablePurposes))
		}
		if model == "" {
			return nil, fmt.Errorf("ParsePurposeModels: LLM_PURPOSE_MODELS[%s] has an empty model", name)
		}
		if _, dup := out[p]; dup {
			return nil, fmt.Errorf("ParsePurposeModels: LLM_PURPOSE_MODELS names %q twice", name)
		}
		out[p] = model
	}
	return out, nil
}

func joinPurposes(list []Purpose) string {
	names := make([]string, len(list))
	for i, p := range list {
		names[i] = string(p)
	}
	return strings.Join(names, ", ")
}
