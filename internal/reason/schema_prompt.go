package reason

import (
	"fmt"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// NodeLabelBlock renders the queryable node labels and their properties for an
// LLM prompt from the graphschema registry. A property shared verbatim with a
// label already rendered is listed by name and type only, which keeps the
// repeated signal columns from tripling the block.
func NodeLabelBlock() string {
	queryable := graphschema.QueryableNodeLabels()
	var hidden []string
	for _, n := range graphschema.NodeLabels {
		if !slices.Contains(queryable, n.Name) {
			hidden = append(hidden, n.Name)
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Node labels (the ONLY queryable ones — do not invent others; %s exist in the model but are NOT queryable).\n", strings.Join(hidden, "/"))
	b.WriteString("Each label lists its properties as name TYPE: meaning; \"as above\" lists properties that mean what they mean on a label above.\n")
	described := map[string]bool{}
	for _, l := range queryable {
		n, _ := graphschema.NodeLabelByName(l)
		doc := n.Doc
		if n.Reserved {
			doc += ". RESERVED label: MUST be written backtick-escaped as " + graphschema.CypherLabel(l)
		}
		fmt.Fprintf(&b, "- %s: %s\n", l, doc)
		var same []string
		for _, p := range n.Props {
			key := p.Name + "\x00" + p.Doc
			if described[key] {
				same = append(same, p.Name+" "+promptType(p.Type))
				continue
			}
			described[key] = true
			fmt.Fprintf(&b, "    %s %s: %s", p.Name, promptType(p.Type), p.Doc)
			if p.Type == graphschema.PropString && len(p.Values) > 0 {
				fmt.Fprintf(&b, " [values: %s]", strings.Join(p.Values, ", "))
			}
			b.WriteString("\n")
		}
		if len(same) > 0 {
			fmt.Fprintf(&b, "    as above: %s\n", strings.Join(same, ", "))
		}
	}
	return b.String()
}

// promptType is how a property's type reads in a prompt: flags say they are
// 0/1 integers, because the model otherwise writes `= true`.
func promptType(t graphschema.PropType) string {
	if t == graphschema.PropFlag {
		return "INT32 0/1"
	}
	return t.DDLType()
}

// FlagRule is the prompt rule for comparing flag properties, naming every flag
// the registry declares on a queryable label.
func FlagRule() string {
	return "Flag fields (" + strings.Join(graphschema.QueryableFlagProps(), ", ") + ") are INT32 — use = 1 not = true"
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
