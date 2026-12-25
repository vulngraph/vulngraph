package graphstore

import "github.com/vulngraph/vulngraph/internal/graphschema"

// NamedQueryExampleCategory groups the named queries among AgentExamples.
const NamedQueryExampleCategory = "Named queries"

// AgentExamples is every worked Cypher query an agent may copy: the
// graphschema catalogue, then the named queries that run as Cypher. Inventory
// named queries are left out: they are served from ClickHouse, and their Query
// only documents the pattern. So are the Go walks (blast_radius,
// full_blast_radius_3hop): their text seeds only Asset, so run as Cypher on a
// role, repository or workload it answers empty, read as "touches nothing".
func AgentExamples() []graphschema.Example {
	out := graphschema.CypherExamples()
	for _, q := range NamedQueries {
		if q.Inventory || q.GoWalk {
			continue
		}
		out = append(out, graphschema.Example{
			ID:          q.Name,
			Title:       q.Name,
			Description: q.Description,
			Category:    NamedQueryExampleCategory,
			Cypher:      q.Query,
			Params:      q.Params,
			Source:      graphschema.ExampleSourceNamedQuery,
		})
	}
	return out
}
