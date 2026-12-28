package estate

import (
	"bytes"
	_ "embed"
	"fmt"
	"slices"

	"gopkg.in/yaml.v3"
)

//go:embed manifest.yaml
var manifestYAML []byte

// Subject is one manifest entry.
type Subject struct {
	ID            string   `yaml:"id"`
	Asset         string   `yaml:"asset"`
	Kind          string   `yaml:"kind"`
	Degraded      []string `yaml:"degraded,omitempty"`
	LowerBound    []string `yaml:"lower_bound,omitempty"`
	UnknownFields []string `yaml:"unknown_fields,omitempty"`
	Twin          string   `yaml:"twin,omitempty"`
	TwinReason    string   `yaml:"twin_reason,omitempty"`
	Oracle        []string `yaml:"oracle,omitempty"`
}

// Manifest is manifest.yaml.
type Manifest struct {
	Version  int       `yaml:"version"`
	Subjects []Subject `yaml:"subjects"`
}

// LoadManifest decodes the embedded manifest, refusing unknown fields.
func LoadManifest() (Manifest, error) {
	var m Manifest
	dec := yaml.NewDecoder(bytes.NewReader(manifestYAML))
	dec.KnownFields(true)
	if err := dec.Decode(&m); err != nil {
		return Manifest{}, fmt.Errorf("LoadManifest: %w", err)
	}
	return m, nil
}

// Subject returns the subject with the id.
func (m Manifest) Subject(id string) (Subject, bool) {
	for _, s := range m.Subjects {
		if s.ID == id {
			return s, true
		}
	}
	return Subject{}, false
}

// ByAsset returns the subjects about an asset id.
func (m Manifest) ByAsset(assetID string) []Subject {
	var out []Subject
	for _, s := range m.Subjects {
		if s.Asset == assetID {
			out = append(out, s)
		}
	}
	return out
}

// IsDegraded reports whether the subject's input dim is missing or partial.
func (s Subject) IsDegraded(dim string) bool { return slices.Contains(s.Degraded, dim) }

// IsLowerBound reports whether the subject's counts over dim are floors.
func (s Subject) IsLowerBound(dim string) bool { return slices.Contains(s.LowerBound, dim) }

// Clean reports whether the subject is a clean one: nothing degraded, no
// count a floor.
func (s Subject) Clean() bool { return len(s.Degraded) == 0 && len(s.LowerBound) == 0 }
