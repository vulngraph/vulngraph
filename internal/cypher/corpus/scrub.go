package corpus

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/vulngraph/vulngraph/internal/cypher"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// Scrubber replaces string literals that look like identifiers or email
// addresses with placeholders, so saved queries can join the shared corpus
// without carrying a deployment's resource ids, account numbers or people.
// The same value gets the same placeholder across every query one Scrubber
// sees, so a query that joins on an id still joins after scrubbing.
type Scrubber struct {
	ids, emails map[string]string
}

// NewScrubber returns an empty Scrubber.
func NewScrubber() *Scrubber {
	return &Scrubber{ids: map[string]string{}, emails: map[string]string{}}
}

// vocabulary is the schema's own words: labels, rel tables, edge and asset
// types and enum values. They name nothing in a deployment and stay.
var vocabulary = func() map[string]bool {
	v := map[string]bool{}
	for _, l := range graphschema.NodeLabels {
		v[l.Name] = true
		for _, t := range l.AssetTypes {
			v[t] = true
		}
		for _, p := range l.Props {
			for _, e := range p.Values {
				v[e] = true
			}
		}
	}
	for _, r := range graphschema.Rels {
		v[r.Name] = true
		for _, p := range r.Props {
			for _, e := range p.Values {
				v[e] = true
			}
		}
	}
	for _, et := range graphschema.EdgeTypes {
		v[et.Type] = true
	}
	return v
}()

// plainWord is a literal that cannot identify anything on its own: a short
// word without digits or separators, such as a provider or a confidence
// level, or a snake_case type name such as ec2_instance.
var plainWord = regexp.MustCompile(`^([A-Za-z ]{0,40}|[a-z][a-z0-9]*(_[a-z0-9]+)+)$`)

// Scrub returns q with its identifying string literals replaced. It fails
// when q does not lex, so a query that is not Cypher is never exported
// half-scrubbed.
func (s *Scrubber) Scrub(q string) (string, error) {
	lits, err := cypher.StringLiterals(q)
	if err != nil {
		return "", fmt.Errorf("corpus.Scrub: %w", err)
	}
	var b strings.Builder
	last := 0
	for _, l := range lits {
		b.WriteString(q[last:l.Start])
		b.WriteString(s.replace(l, q[l.Start:l.End]))
		last = l.End
	}
	b.WriteString(q[last:])
	return b.String(), nil
}

func (s *Scrubber) replace(l cypher.Literal, text string) string {
	switch {
	case strings.Contains(l.Value, "@"):
		return "'" + placeholder(s.emails, l.Value, "user-%d@example.invalid") + "'"
	case vocabulary[l.Value] || plainWord.MatchString(l.Value):
		return text
	}
	return "'" + placeholder(s.ids, l.Value, "id-%d") + "'"
}

func placeholder(seen map[string]string, v, format string) string {
	p, ok := seen[v]
	if !ok {
		p = fmt.Sprintf(format, len(seen)+1)
		seen[v] = p
	}
	return p
}
