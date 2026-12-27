package finding

// What a stored Dependents count measured (Finding.DependentsRead): enrich
// stores asset.MeasureDependents' verdict, the rule the finding context's
// impact applies, so a list row and the context agree on every input. ""
// (never measured, or enriched before this was stored) is unknown.
const (
	DependentsReadExact = "exact"
	DependentsReadFloor = "floor"
)

// DependentsReadOf is the stored form of a dependents verdict.
func DependentsReadOf(known, floor bool) string {
	switch {
	case !known:
		return ""
	case floor:
		return DependentsReadFloor
	}
	return DependentsReadExact
}

// DependentsKnown reports whether the stored Dependents is a measurement.
// Otherwise 0 is unmeasured, never "nothing depends on it".
func (f Finding) DependentsKnown() bool {
	return f.DependentsRead == DependentsReadExact || f.DependentsRead == DependentsReadFloor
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
// N"): the type's dependents are only partly modelled, or the read was cut.
func (f Finding) DependentsLowerBound() bool {
	return f.DependentsRead == DependentsReadFloor
}
