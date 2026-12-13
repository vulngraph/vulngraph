// Package goatcoverage records, scenario by scenario, how far graph's checks
// cover the intentionally vulnerable cloud scenarios of a public test corpus
// (CNAPPgoat). It is a maintainer-declared mapping, like the benchmark
// matrices: it says which registry checks, or which non-check engine, are
// judged to flag the flaw a scenario plants, and what is missing where they
// are not. Nothing here deploys a scenario; the declarations still need a live
// run to be proven.
//
// The file holds scenario IDs and short paraphrased reasons only.
package goatcoverage

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"path"
	"strings"

	"gopkg.in/yaml.v3"
)

//go:embed cnappgoat.yaml
var cnappgoatYAML []byte

//go:embed cloudgoat.yaml
var cloudgoatYAML []byte

//go:embed stratus.yaml
var stratusYAML []byte

// Corpus names accepted by LoadNamed.
const (
	CNAPPgoat = "cnappgoat"
	CloudGoat = "cloudgoat"
	Stratus   = "stratus"
)

// Names lists the corpora in a stable order.
func Names() []string { return []string{CNAPPgoat, CloudGoat, Stratus} }

// Status is how far graph flags the flaw one scenario plants.
type Status string

const (
	// StatusCovered: a check, or an engine named in Engine, flags the flaw.
	StatusCovered Status = "covered"
	// StatusPartial: part of the flaw is flagged; Reason says what is not.
	StatusPartial Status = "partial"
	// StatusMissing: nothing flags the flaw; Reason names the data or check
	// that is absent.
	StatusMissing Status = "missing"
)

// Rule maps every scenario whose ID matches Match.
type Rule struct {
	// Match is a path.Match pattern over the scenario ID
	// (<module>-<platform>-<name>, for example cspm-aws-ec2-imds-v1-enabled).
	Match    string   `yaml:"match"`
	Status   Status   `yaml:"status"`
	CheckIDs []string `yaml:"check_ids,omitempty"`
	// Engine names the part of graph that flags the flaw when it is not a
	// posture check (for example the CIEM technique engine).
	Engine string `yaml:"engine,omitempty"`
	Reason string `yaml:"reason,omitempty"`
}

// Corpus is the mapping for one scenario corpus.
type Corpus struct {
	Name   string `yaml:"corpus"`
	Source string `yaml:"source"`
	Rules  []Rule `yaml:"rules"`
}

// Load parses the embedded CNAPPgoat mapping strictly: an unknown key is an
// error, so a misspelt field cannot read as a gap.
func Load() (Corpus, error) { return LoadNamed(CNAPPgoat) }

// LoadNamed parses one embedded corpus mapping strictly.
func LoadNamed(name string) (Corpus, error) {
	var src []byte
	switch name {
	case CNAPPgoat:
		src = cnappgoatYAML
	case CloudGoat:
		src = cloudgoatYAML
	case Stratus:
		src = stratusYAML
	default:
		return Corpus{}, fmt.Errorf("LoadNamed: unknown corpus %q", name)
	}
	dec := yaml.NewDecoder(bytes.NewReader(src))
	dec.KnownFields(true)
	var c Corpus
	if err := dec.Decode(&c); err != nil {
		return Corpus{}, fmt.Errorf("LoadNamed %s: %w", name, err)
	}
	return c, nil
}

// Match returns the first rule whose pattern matches the scenario ID.
func (c Corpus) Match(scenarioID string) (Rule, bool) {
	for _, r := range c.Rules {
		if ok, err := path.Match(r.Match, scenarioID); err == nil && ok {
			return r, true
		}
	}
	return Rule{}, false
}

// Validate reports every structural problem in c.
func Validate(c Corpus) error {
	var errs []error
	if strings.TrimSpace(c.Name) == "" || strings.TrimSpace(c.Source) == "" {
		errs = append(errs, errors.New("header corpus and source must be set"))
	}
	if len(c.Rules) == 0 {
		errs = append(errs, errors.New("no rules"))
	}
	seen := map[string]bool{}
	for _, r := range c.Rules {
		if _, err := path.Match(r.Match, ""); err != nil {
			errs = append(errs, fmt.Errorf("rule %q: bad pattern: %w", r.Match, err))
		}
		if seen[r.Match] {
			errs = append(errs, fmt.Errorf("rule %q: duplicate pattern", r.Match))
		}
		seen[r.Match] = true
		errs = append(errs, validateRule(r)...)
	}
	return errors.Join(errs...)
}

func validateRule(r Rule) []error {
	var errs []error
	hasReason := strings.TrimSpace(r.Reason) != ""
	hasWhat := len(r.CheckIDs) > 0 || strings.TrimSpace(r.Engine) != ""
	switch r.Status {
	case StatusCovered:
		if !hasWhat {
			errs = append(errs, fmt.Errorf("rule %q: covered needs check_ids or an engine", r.Match))
		}
	case StatusPartial:
		if !hasWhat {
			errs = append(errs, fmt.Errorf("rule %q: partial needs check_ids or an engine", r.Match))
		}
		if !hasReason {
			errs = append(errs, fmt.Errorf("rule %q: partial needs a reason saying what is missing", r.Match))
		}
	case StatusMissing:
		if hasWhat {
			errs = append(errs, fmt.Errorf("rule %q: missing cannot list check_ids or an engine (use partial)", r.Match))
		}
		if !hasReason {
			errs = append(errs, fmt.Errorf("rule %q: missing needs a reason", r.Match))
		}
	default:
		errs = append(errs, fmt.Errorf("rule %q: unknown status %q", r.Match, r.Status))
	}
	return errs
}
