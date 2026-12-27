package finding

import "github.com/vulngraph/vulngraph/internal/graphschema"

// DependentsKnown reports whether the stored Dependents is a measurement,
// with the rule the finding context's impact applies (respond.assessImpact):
// enrichment read the dependents in full (it assigns a safety class only
// then: a failed read or a collector that could not read who relies on the
// resource leaves the class blank), and the graph models what depends on a
// resource of this type, or models part of it and found some. Otherwise 0 is
// unmeasured, never "nothing depends on it".
func (f Finding) DependentsKnown() bool {
	if f.SafetyClass == "" {
		return false
	}
	return graphschema.DependentsModelled(f.ResourceType) || graphschema.DependentsFloor(f.ResourceType) && f.Dependents > 0
}

// KnownDependents is Dependents when it is a measurement, nil otherwise, so
// the wire never serves an unmeasured count as a number.
func (f Finding) KnownDependents() *uint16 {
	if !f.DependentsKnown() {
		return nil
	}
	n := f.Dependents
	return &n
}

// DependentsLowerBound reports a known Dependents that is a floor ("at least
// N"): the type's dependents are only partly modelled.
func (f Finding) DependentsLowerBound() bool {
	return f.DependentsKnown() && graphschema.DependentsFloor(f.ResourceType)
}
