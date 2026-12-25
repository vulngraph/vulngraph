package respond

import "encoding/json"

// auditFor is the decision's audit row: its details carry what the Decisions
// page, the refine prompt and the trail read back.
func auditFor(d Decision) AuditEvent {
	details, _ := json.Marshal(map[string]any{
		"action_class":                    string(d.Plan.ActionClass),
		"summary":                         d.Plan.Summary,
		"rationale":                       d.Plan.Rationale,
		"confidence_band":                 d.ConfidenceBand,
		"confidence_score":                d.ConfidenceScore,
		"effective_n":                     d.EffectiveN,
		"sample_count":                    d.SampleCount,
		"blast_radius":                    d.BlastRadius,
		"blast_radius_known":              d.BlastRadiusKnown,
		"blast_radius_lower_bound":        d.BlastRadiusLowerBound,
		"blast_radius_lower_bound_reason": d.BlastRadiusLowerBoundReason,
		"cove_concerns":                   d.CoVeConcerns,
		"plan_notes":                      d.PlanNotes,
		"escalation_reason":               d.EscalationReason,
		"safety_band":                     d.SafetyBand,
		"fix_location":                    d.FixLocation.fixLocationJSON(),
		"outcome":                         string(d.Outcome),
		"evidence":                        d.Evidence,
	})
	return AuditEvent{
		TS:         d.DecidedAt,
		Actor:      "agent",
		Action:     "decision",
		TargetType: "finding",
		TargetID:   d.FindingID,
		Details:    string(details),
	}
}
