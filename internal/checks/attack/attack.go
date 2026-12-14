// Package attack labels registry checks and engines with the MITRE ATT&CK
// technique each one flags the exposure for. It is a maintainer-declared
// mapping, like the goat coverage matrices: a label says "this finding is a
// condition the technique relies on", never "this detects the technique". No
// audit-log event is read, so nothing here is a detection of an attack in
// progress. Unlabelled checks are not judged irrelevant, only not yet labelled.
package attack

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

//go:embed mapping.yaml
var mappingYAML []byte

// Technique is one ATT&CK technique or sub-technique and what flags its exposure.
type Technique struct {
	ID      string   `yaml:"id"`
	Name    string   `yaml:"name"`
	Tactics []string `yaml:"tactics"`
	// Checks are registry check ids; Engines name the non-check sources.
	Checks  []string `yaml:"checks,omitempty"`
	Engines []string `yaml:"engines,omitempty"`
}

// Mapping is the declared label set. Version is the ATT&CK release the ids and
// names were read from.
type Mapping struct {
	Version    string      `yaml:"version"`
	Techniques []Technique `yaml:"techniques"`
}

// Load parses the embedded mapping, rejecting unknown fields.
func Load() (Mapping, error) {
	var m Mapping
	dec := yaml.NewDecoder(bytes.NewReader(mappingYAML))
	dec.KnownFields(true)
	if err := dec.Decode(&m); err != nil {
		return Mapping{}, fmt.Errorf("Load: %w", err)
	}
	return m, nil
}

var techniqueID = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)

// Validate checks the shape of a mapping: well-formed unique ids, a name and
// tactic on each, and at least one check or engine so no label is empty.
func Validate(m Mapping) error {
	var errs []error
	if strings.TrimSpace(m.Version) == "" {
		errs = append(errs, errors.New("version is required"))
	}
	seen := map[string]bool{}
	for _, t := range m.Techniques {
		switch {
		case !techniqueID.MatchString(t.ID):
			errs = append(errs, fmt.Errorf("technique %q: not an ATT&CK id", t.ID))
		case seen[t.ID]:
			errs = append(errs, fmt.Errorf("technique %s listed twice", t.ID))
		}
		seen[t.ID] = true
		if strings.TrimSpace(t.Name) == "" || len(t.Tactics) == 0 {
			errs = append(errs, fmt.Errorf("technique %s needs a name and at least one tactic", t.ID))
		}
		if len(t.Checks)+len(t.Engines) == 0 {
			errs = append(errs, fmt.Errorf("technique %s names no check or engine", t.ID))
		}
		dup := map[string]bool{}
		for _, c := range t.Checks {
			if dup[c] {
				errs = append(errs, fmt.Errorf("technique %s lists check %s twice", t.ID, c))
			}
			dup[c] = true
		}
	}
	return errors.Join(errs...)
}

// TechniquesFor returns the ids of the techniques a check is labelled with, in
// mapping order.
func (m Mapping) TechniquesFor(checkID string) []string {
	var out []string
	for _, t := range m.Techniques {
		for _, c := range t.Checks {
			if c == checkID {
				out = append(out, t.ID)
				break
			}
		}
	}
	return out
}

// Tactics returns the distinct tactics the mapping touches, sorted.
func (m Mapping) Tactics() []string {
	set := map[string]bool{}
	for _, t := range m.Techniques {
		for _, x := range t.Tactics {
			set[x] = true
		}
	}
	out := make([]string, 0, len(set))
	for x := range set {
		out = append(out, x)
	}
	sort.Strings(out)
	return out
}
