package main

import (
	"fmt"
	"slices"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/correlate"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// question is one guided question: a catalogue example and where its
// pattern matches the demo graph. Nothing in the browser runs the Cypher.
type question struct {
	ID          string     `json:"id"`
	Title       string     `json:"title"`
	Description string     `json:"description"`
	Cypher      string     `json:"cypher"`
	Matches     [][]string `json:"matches"` // node ids along each match
	Edges       []int      `json:"edges"`   // indices into the document's edges
}

// step is one node of a linear pattern and the hop that reaches it from the
// previous node. The first step has no hop.
type step struct {
	rels    []string // rel tables the hop may use
	reverse bool     // the edge runs from this node to the previous one
	label   string   // required node label, if any
	typ     string   // required asset type, if any
	id      string   // required node id, if any
	exposed bool     // requires exposed = 1 (a confirmed-tier exposure)
}

// pattern restates one examples.json query as a path.
// TestQuestionPatternsMatchTheirCypher pins every hop, label, direction and
// filter to the example's Cypher.
type pattern struct {
	example  string
	steps    []step
	distinct [2]int // two step positions that must be different nodes, when set
}

var internet = step{rels: []string{"ExposedToInternet"}, label: graphschema.NodeAsset, id: correlate.InternetNodeID}

var patterns = []pattern{
	{example: "github-workflow-cloud-escalation", steps: []step{
		{label: graphschema.NodeRepo},
		{rels: []string{"GitHubWorkflow"}, label: graphschema.NodeAsset, typ: "github_workflow"},
		{rels: []string{"FederatedAccessAsset"}, label: graphschema.NodeIamRole},
		{rels: []string{"CanEscalateTo", "CanAssume"}, label: graphschema.NodeIamRole},
	}},
	{example: "github-workflow-cloud-secrets", steps: []step{
		{label: graphschema.NodeRepo},
		{rels: []string{"GitHubWorkflow"}, label: graphschema.NodeAsset, typ: "github_workflow"},
		{rels: []string{"FederatedAccessAsset"}, label: graphschema.NodeIamRole},
		{rels: []string{"AccessesSecret"}, label: graphschema.NodeAsset},
	}},
	{example: "github-token-deployed-service", distinct: [2]int{0, 4}, steps: []step{
		{label: graphschema.NodeRepo},
		{rels: []string{"GitHubWorkflow"}, label: graphschema.NodeAsset},
		{rels: []string{"GitHubWorkflowToken"}, label: graphschema.NodeAsset},
		{rels: []string{"GitHubTokenGrant"}, label: graphschema.NodeAsset},
		{rels: []string{"GitHubGrantRepository"}, label: graphschema.NodeRepo},
		{rels: []string{"DeploysToService"}, label: graphschema.NodeAsset},
		{rels: []string{"ExecutesAs", "HasRole"}, label: graphschema.NodeIamRole},
	}},
	{example: "repos-deploying-to-exposed-services", steps: []step{
		{label: graphschema.NodeRepo},
		{rels: []string{"DeploysToService"}, label: graphschema.NodeAsset, exposed: true},
		internet,
	}},
	{example: "exposed-workload-to-secret", steps: []step{
		{label: graphschema.NodeAsset, id: correlate.InternetNodeID},
		{rels: []string{"ExposedToInternet"}, reverse: true, label: graphschema.NodeAsset, exposed: true},
		{rels: []string{"ExecutesAs", "HasRole"}, label: graphschema.NodeIamRole},
		{rels: []string{"AccessesSecret"}, label: graphschema.NodeAsset},
	}},
	{example: "ciem-escalation", steps: []step{
		{label: graphschema.NodeIamRole},
		{rels: []string{"CanEscalateTo"}, label: graphschema.NodeIamRole},
	}},
}

// answer matches every pattern against the graph. A question that matches
// nothing is an error: the demo would offer a button that highlights nothing.
func answer(nodes []node, edges []edge) ([]question, error) {
	examples := map[string]graphschema.Example{}
	for _, ex := range graphschema.CypherExamples() {
		examples[ex.ID] = ex
	}
	byID := map[string]node{}
	for _, n := range nodes {
		byID[n.ID] = n
	}
	var out []question
	for _, p := range patterns {
		ex, ok := examples[p.example]
		if !ok {
			return nil, fmt.Errorf("answer: %s is not in examples.json", p.example)
		}
		q := question{ID: ex.ID, Title: ex.Title, Description: ex.Description, Cypher: ex.Cypher}
		used := map[int]bool{}
		for _, path := range p.match(byID, edges) {
			ids := []string{}
			for i, e := range path {
				if i == 0 {
					ids = append(ids, p.start(edges[e]))
				}
				ids = append(ids, p.next(i+1, edges[e]))
				used[e] = true
			}
			q.Matches = append(q.Matches, ids)
		}
		if len(q.Matches) == 0 {
			return nil, fmt.Errorf("answer: %s matches nothing in the demo graph", p.example)
		}
		for e := range used {
			q.Edges = append(q.Edges, e)
		}
		slices.Sort(q.Edges)
		out = append(out, q)
	}
	return out, nil
}

// match returns every path through the pattern, each as edge indices.
func (p pattern) match(nodes map[string]node, edges []edge) [][]int {
	var out [][]int
	var walk func(at string, pos int, path []int)
	walk = func(at string, pos int, path []int) {
		if pos == len(p.steps) {
			if p.distinct == [2]int{} || p.nodeAt(p.distinct[0], path, edges) != p.nodeAt(p.distinct[1], path, edges) {
				out = append(out, slices.Clone(path))
			}
			return
		}
		s := p.steps[pos]
		for i, e := range edges {
			from, to := e.Src, e.Dst
			if s.reverse {
				from, to = to, from
			}
			if from == at && slices.Contains(s.rels, e.Rel) && s.accepts(nodes[to]) {
				walk(to, pos+1, append(path, i))
			}
		}
	}
	for _, id := range sortedKeys(nodes) {
		if p.steps[0].accepts(nodes[id]) {
			walk(id, 1, nil)
		}
	}
	return out
}

func (s step) accepts(n node) bool {
	return n.ID != "" && (s.label == "" || s.label == n.Label) && (s.typ == "" || s.typ == n.Type) &&
		(s.id == "" || s.id == n.ID) && (!s.exposed || n.Exposure == asset.PublicAccessConfirmed)
}

// start is the node the first hop leaves from; next is the node hop pos reaches.
func (p pattern) start(e edge) string {
	if p.steps[1].reverse {
		return e.Dst
	}
	return e.Src
}

func (p pattern) next(pos int, e edge) string {
	if p.steps[pos].reverse {
		return e.Src
	}
	return e.Dst
}

func (p pattern) nodeAt(pos int, path []int, edges []edge) string {
	if pos == 0 {
		return p.start(edges[path[0]])
	}
	return p.next(pos, edges[path[pos-1]])
}
