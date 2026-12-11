package reason

import (
	"fmt"
	"strings"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// NodeLabelBlock renders the queryable node labels for an LLM prompt from the
// graphschema registry.
func NodeLabelBlock() string {
	var b strings.Builder
	b.WriteString("Node labels (the ONLY queryable ones — do not invent others):\n")
	for _, l := range graphschema.QueryableNodeLabels() {
		n, _ := graphschema.NodeLabelByName(l)
		doc := n.Doc
		if n.Reserved {
			doc += ". RESERVED label: MUST be written backtick-escaped as " + graphschema.CypherLabel(l)
		}
		fmt.Fprintf(&b, "- %s: %s\n", l, doc)
	}
	return b.String()
}

// RelSchemaBlock renders the traversable-edge schema section from the
// registry, so a prompt can never advertise an unloaded rel (a rel that exists
// in the DDL but is not loaded returns zero rows silently).
func RelSchemaBlock() string {
	var dead []string
	for _, r := range graphschema.Rels {
		if !r.Loaded {
			dead = append(dead, r.Name)
		}
	}
	var b strings.Builder
	b.WriteString("SCHEMA — Relationship tables (FROM → TO). These are the ONLY traversable edges; do\n")
	fmt.Fprintf(&b, "not invent others (%s exist in the model but are NOT queryable):\n", strings.Join(dead, "/"))
	for _, r := range graphschema.LoadedRels() {
		fmt.Fprintf(&b, "  %-22s %s → %s  %s\n", r.Name, r.From, r.To, r.Doc)
	}
	return b.String()
}
