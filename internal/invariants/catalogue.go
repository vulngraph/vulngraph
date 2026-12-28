package invariants

import (
	"bytes"
	_ "embed"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// The checked-in catalogues. They are embedded so the integration suite and
// the static checks read the same bytes.
var (
	//go:embed knownness.yaml
	knownnessYAML []byte
	//go:embed parity.yaml
	parityYAML []byte
	//go:embed caps.yaml
	capsYAML []byte
	//go:embed exempt.yaml
	exemptYAML []byte
)

// Knownness classes.
const (
	ClassExact   = "exact"
	ClassFlagged = "flagged"
	ClassExempt  = "exempt"
)

// Companion modes: what the companion field says about the value.
const (
	ModeKnown         = "known"          // a bool: true means measured
	ModeLowerBound    = "lower_bound"    // a bool: true means the value is a floor
	ModeComplete      = "complete"       // a bool: true means every input was read
	ModeUnknownReason = "unknown_reason" // a string: non-empty means not measured
	// ModeEnumKnown is a string: measured when it is one of KnownValues.
	ModeEnumKnown = "enum_known"
	// ModeInvertedBool is a bool: true means not measured (risk_unknown).
	// Unlike lower_bound it never says the value is a floor.
	ModeInvertedBool = "inverted_bool"
	// ModeNonemptyMeansKnown is a string: measured when non-empty. An absent
	// companion is an empty one, so it reads not measured.
	ModeNonemptyMeansKnown = "nonempty_means_known"
	// ModeCountZeroMeansKnown is a number: measured when 0 (findings_unknown
	// counts the inputs that could not be read).
	ModeCountZeroMeansKnown = "count_zero_means_known"
)

// Modes are the primary companion modes; FloorModes the ones a floor
// companion may take.
var (
	Modes = []string{ModeKnown, ModeLowerBound, ModeComplete, ModeUnknownReason,
		ModeEnumKnown, ModeInvertedBool, ModeNonemptyMeansKnown, ModeCountZeroMeansKnown}
	FloorModes = []string{ModeLowerBound, ModeComplete}
)

// Class is how one value path reads when its inputs are degraded.
type Class struct {
	Class string `yaml:"class"`
	// Companion is the path of the field that says whether the value was
	// measured, relative to the response root, with [*] for array items.
	Companion string `yaml:"companion,omitempty"`
	Mode      string `yaml:"mode,omitempty"`
	// KnownValues, with mode enum_known, are the companion's values that mean
	// measured.
	KnownValues []string `yaml:"known_values,omitempty"`
	// CompanionAbsentUnknown is for omitempty known flags whose absent value is false.
	CompanionAbsentUnknown bool `yaml:"companion_absent_unknown,omitempty"`
	// Floor is a second companion that says the value is a floor, for a
	// value with both a known flag (K1, K3) and a lower-bound one (K2).
	// FloorMode is lower_bound (true means a floor, the default) or complete
	// (false means a floor).
	Floor     string `yaml:"floor,omitempty"`
	FloorMode string `yaml:"floor_mode,omitempty"`
	// NullIsUnknown: a null value is the surface saying "not measured", so
	// K1 passes on it and K3 fails on it. Without it a null reads as zero.
	NullIsUnknown bool `yaml:"null_is_unknown,omitempty"`
	// Dimension is the degraded input the companion speaks for (inventory,
	// advisory, graph, scan, decisions).
	Dimension string `yaml:"dimension,omitempty"`
	Reason    string `yaml:"reason,omitempty"`
	// Proposed marks a class the heuristic proposed and no reviewer has
	// confirmed yet. It is checked like a confirmed one.
	Proposed bool `yaml:"proposed,omitempty"`
}

// Knownness maps a surface ("GET /api/queue", "mcp get_review_queue") to its
// value paths' classes.
type Knownness struct {
	Version  int                         `yaml:"version"`
	Surfaces map[string]map[string]Class `yaml:"surfaces"`
}

// Call names one read: "GET /api/queue?limit=5" or "mcp get_review_queue".
type Call struct {
	Call string         `yaml:"call"`
	Args map[string]any `yaml:"args,omitempty"`
	Path string         `yaml:"path"`
}

// Parity relations.
const (
	RelEq                 = "eq"
	RelSetEq              = "set_eq"
	RelSubset             = "subset"
	RelEqUnlessLowerBound = "eq_unless_lower_bound"
	RelRelational         = "relational"
	CallerAll             = "all"
	CallerSession         = "session"
	CallerKey             = "api_key"
	CallerAccountKey      = "account_key"
	// CallerUnlimited is the session and the unlimited key: the callers that
	// see the whole estate, so must agree with REST exactly.
	CallerUnlimited  = "unlimited"
	SurfaceMCPPrefix = "mcp "
	SurfaceGETPrefix = "GET "
)

// DefaultParityIgnore are left out of every generated row's comparison: they
// describe the transport's paging, not the answer.
var DefaultParityIgnore = []string{"response_truncated", "next_cursor", "listed"}

// ParityRow is one pair of reads that must agree, or one relational check
// implemented by name in the integration suite.
type ParityRow struct {
	ID     string `yaml:"id"`
	A      Call   `yaml:"a,omitempty"`
	B      Call   `yaml:"b,omitempty"`
	Rel    string `yaml:"rel"`
	SetKey string `yaml:"key,omitempty"`
	Caller string `yaml:"caller"`
	// Ignore are keys left out of a deep comparison wherever they appear.
	Ignore []string `yaml:"ignore,omitempty"`
	// Generated rows come from a tool description's "as GET /api/X".
	Generated bool `yaml:"generated,omitempty"`
	// ArgGaps are the route's query parameters the tool does not take.
	ArgGaps []string `yaml:"arg_gaps,omitempty"`
	Check   string   `yaml:"check,omitempty"`
	Note    string   `yaml:"note,omitempty"`
}

// Parity is parity.yaml.
type Parity struct {
	Version int         `yaml:"version"`
	Rows    []ParityRow `yaml:"rows"`
}

// CapSurface is one read that must announce the cap.
type CapSurface struct {
	Call Call `yaml:"call"`
	// Flag is the path of the value that says the cap was reached: a bool
	// that must be true over the cap and false at it, or, with Over, a value
	// that must equal Over over the cap and differ from it at the cap.
	Flag string `yaml:"flag"`
	Over string `yaml:"over,omitempty"`
	// Listed, with Count, is the list the cap cuts: over the cap it must hold
	// fewer entries than Count says exist, and at it as many. It stands in for
	// Flag where the count beside the list is the surface's signal.
	Listed string `yaml:"listed,omitempty"`
	// Reason is the path of the text that explains the flag. Over the cap it
	// must say the value is a floor, not that it could not be read.
	Reason string `yaml:"reason,omitempty"`
	// LowerBound is the path of the bool that says the count is a floor;
	// Count the count it qualifies. Optional.
	LowerBound string `yaml:"lower_bound,omitempty"`
	Count      string `yaml:"count,omitempty"`
}

// Cap is one bound the suite seeds at and over.
type Cap struct {
	ID string `yaml:"id"`
	// Source is "<file> <identifier>"; the static check reads the value there.
	Source string `yaml:"source"`
	Value  int    `yaml:"value"`
	// Kind: "cap" (C1 over, C2 at) or "complete_above" (the subject is seeded
	// over Value and must read complete: no cap applies below the source's).
	Kind     string       `yaml:"kind"`
	Over     string       `yaml:"over_subject"`
	At       string       `yaml:"at_subject,omitempty"`
	Surfaces []CapSurface `yaml:"surfaces"`
	Note     string       `yaml:"note,omitempty"`
}

// Caps is caps.yaml.
type Caps struct {
	Version int   `yaml:"version"`
	Caps    []Cap `yaml:"caps"`
}

// Exemption excuses one check id. ExpectedFail names the open fix it waits
// for ("audit9-b"): the check still runs and must still fail, so a fix that
// lands flips it rather than hiding behind the exemption.
type Exemption struct {
	ID           string `yaml:"id"`
	Reason       string `yaml:"reason"`
	ExpiresAt    string `yaml:"expires_at"`
	ExpectedFail string `yaml:"expected_fail,omitempty"`
}

// Exempt is exempt.yaml.
type Exempt struct {
	Version    int         `yaml:"version"`
	Exemptions []Exemption `yaml:"exemptions"`
}

// Catalogue is every checked-in catalogue, loaded.
type Catalogue struct {
	Knownness Knownness
	Parity    Parity
	Caps      Caps
	Exempt    Exempt
}

// Load decodes the embedded catalogues, refusing unknown fields.
func Load() (Catalogue, error) {
	var c Catalogue
	for _, f := range []struct {
		name string
		data []byte
		into any
	}{
		{"knownness.yaml", knownnessYAML, &c.Knownness},
		{"parity.yaml", parityYAML, &c.Parity},
		{"caps.yaml", capsYAML, &c.Caps},
		{"exempt.yaml", exemptYAML, &c.Exempt},
	} {
		dec := yaml.NewDecoder(bytes.NewReader(f.data))
		dec.KnownFields(true)
		if err := dec.Decode(f.into); err != nil {
			return Catalogue{}, fmt.Errorf("Load %s: %w", f.name, err)
		}
	}
	return c, nil
}

// Exemption returns the exemption for a check id.
func (c Catalogue) Exemption(id string) (Exemption, bool) {
	for _, e := range c.Exempt.Exemptions {
		if e.ID == id {
			return e, true
		}
	}
	return Exemption{}, false
}

// StaticCheck reports whether a check id belongs to a check go test ./...
// runs (the conformance kit, the Cypher coverage sweep, cap discovery)
// rather than the integration suite, which then does not expect to run it.
func StaticCheck(id string) bool {
	kind, _, _ := strings.Cut(id, ":")
	return kind == "CK" || kind == "Q" || kind == "C0"
}

// expectedFailName is the fix an expected failure waits for: an audit item
// (audit9-b) or, for a failure the suite found that no fix covers yet, a
// new-<slug> naming it until it is filed.
var expectedFailName = regexp.MustCompile(`^(audit\d+-[a-z]+|new-[a-z0-9-]+)$`)

// ValidateExemptions refuses an exemption without a reason or an expiry, or
// one that has expired.
func (c Catalogue) ValidateExemptions(now time.Time) []string {
	var errs []string
	seen := map[string]bool{}
	for _, e := range c.Exempt.Exemptions {
		if seen[e.ID] {
			errs = append(errs, "duplicate exemption "+e.ID)
		}
		seen[e.ID] = true
		if strings.TrimSpace(e.Reason) == "" {
			errs = append(errs, e.ID+": exemption has no reason")
		}
		exp, err := time.Parse(time.DateOnly, e.ExpiresAt)
		if err != nil {
			errs = append(errs, e.ID+": expires_at is not YYYY-MM-DD")
		} else if now.After(exp) {
			errs = append(errs, e.ID+": exemption expired "+e.ExpiresAt)
		}
		if e.ExpectedFail != "" && !expectedFailName.MatchString(e.ExpectedFail) {
			errs = append(errs, e.ID+": expected_fail "+e.ExpectedFail+" is not audit<n>-<x> or new-<slug>")
		}
	}
	return errs
}

// ValidateClass refuses an incomplete class.
func ValidateClass(surface, path string, c Class) []string {
	at := surface + " " + path
	switch c.Class {
	case ClassExact:
		if c.Companion != "" || c.Floor != "" || c.CompanionAbsentUnknown {
			return []string{at + ": exact with a companion; classify it flagged"}
		}
		return nil
	case ClassExempt:
		if c.Reason == "" {
			return []string{at + ": exempt without a reason"}
		}
		return nil
	case ClassFlagged:
		var errs []string
		if c.Companion == "" || c.Dimension == "" {
			errs = append(errs, at+": flagged without a companion and a dimension")
		}
		if !slices.Contains(Modes, c.Mode) {
			errs = append(errs, at+": flagged mode "+c.Mode+" is not one of "+strings.Join(Modes, "|"))
		}
		if (c.Mode == ModeEnumKnown) != (len(c.KnownValues) > 0) {
			errs = append(errs, at+": known_values goes with mode enum_known, and only with it")
		}
		if c.FloorMode != "" && (c.Floor == "" || !slices.Contains(FloorModes, c.FloorMode)) {
			errs = append(errs, at+": floor_mode "+c.FloorMode+" needs a floor and is one of "+strings.Join(FloorModes, "|"))
		}
		if c.Floor != "" && c.Mode == ModeLowerBound {
			errs = append(errs, at+": a lower_bound companion already says floor; a second floor is redundant")
		}
		return errs
	}
	return []string{at + ": class " + c.Class + " is not exact|flagged|exempt"}
}
