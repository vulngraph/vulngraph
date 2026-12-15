// Package contextfile reads a repo's .vulngraph/context.yaml into the claims it
// declares. It is a leaf: it knows the YAML schema and the bounds on a file, and
// leaves what a valid claim is to the Validator its caller passes in, so the code
// that reads repos does not depend on the note domain.
package contextfile

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// What a context file may hold, and how much of it is read.
const (
	// Path is where a repo declares what it says about itself, on its default branch.
	Path = ".vulngraph/context.yaml"
	// MaxBytes bounds the file; a larger one is dropped, never cut.
	MaxBytes = 64 << 10
	// MaxClaims bounds the claims one file derives; the rest are skipped and counted.
	MaxClaims = 50
	// MaxDeploys bounds the accounts one file may say it deploys: each is a lead
	// in the review queue, so a file cannot fill it.
	MaxDeploys = 5
	version    = 1
	// MaxNodes and MaxDepth bound a YAML tree before anything is decoded from it.
	MaxNodes = 4000
	MaxDepth = 6
)

// Claim is one claim a file derives, validated by the caller's Validator. Its
// subject is the file's own repo, or an account the repo says it deploys.
type Claim struct {
	Relation    string          `json:"relation"`
	SubjectKind string          `json:"subject_kind"`
	SubjectID   string          `json:"subject_id"`
	Value       json.RawMessage `json:"value"`
	Audience    []string        `json:"audience,omitempty"`
}

// Result is what one file derived. Reason is set when the whole file was
// refused (too large, not YAML, an alias, another version), and then Claims is empty.
type Result struct {
	Claims []Claim
	// Skipped counts entries that failed validation or passed a bound, and
	// repeated keys; a refused file counts as one.
	Skipped int
	// Ignored counts keys the schema does not know.
	Ignored int
	Reason  string
}

// Validator says what a valid claim and audience are. Claim returns the claim in
// canonical form; Audience returns the audience in canonical form.
type Validator struct {
	Claim    func(relation, subjectKind, subjectID string, value json.RawMessage, audience []string) (Claim, error)
	Audience func(in []string) ([]string, error)
}

type tracker struct {
	System string `json:"system" yaml:"system"`
	Key    string `json:"key" yaml:"key"`
}

type deploy struct {
	Account string `yaml:"account"`
	Path    string `yaml:"path"`
}

var topKeys = []string{"version", "audience", "reviewers", "runbook", "tracker", "escalation", "rules", "deploys"}

var repoName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9_.-]+$`)

// Parse derives the claims repo (owner/name) declares in its context file. A file
// speaks for its own repo only: a deploys entry declares that this repo deploys an
// account, never that another repo does. An entry that does not validate is
// skipped and counted; a file that cannot be trusted as a whole is refused with a Reason.
func Parse(repo, text string, v Validator) Result {
	repo = strings.ToLower(strings.TrimSpace(repo))
	root, reason := parseTree(text)
	if reason != "" {
		return Result{Skipped: 1, Reason: reason}
	}
	if !repoName.MatchString(repo) {
		return Result{Skipped: 1, Reason: "the repo name is not owner/name"}
	}
	fields := map[string]*yaml.Node{}
	res := Result{}
	top := root.Content[0]
	for i := 0; i+1 < len(top.Content); i += 2 {
		key := top.Content[i].Value
		switch {
		case !slices.Contains(topKeys, key):
			res.Ignored++
		case fields[key] != nil:
			res.Skipped++ // a repeated key: the first stands, so what is read does not depend on the parser's order
		default:
			fields[key] = top.Content[i+1]
		}
	}
	var ver int
	if n := fields["version"]; n == nil || n.Decode(&ver) != nil || ver != version {
		return Result{Skipped: 1, Reason: "version must be 1"}
	}
	b := builder{repo: repo, res: &res, v: v}
	b.audience(fields["audience"])
	b.reviewers(fields["reviewers"])
	b.runbook(fields["runbook"])
	b.tracker(fields["tracker"])
	b.escalation(fields["escalation"])
	b.rules(fields["rules"])
	b.deploys(fields["deploys"])
	return res
}

// parseTree reads text as one YAML document and returns its root, or why it was
// refused. Anchors and aliases are refused outright (an alias is how a small file
// expands into a huge one), as is a tree that is too large or deep.
func parseTree(text string) (*yaml.Node, string) {
	switch {
	case len(text) > MaxBytes:
		return nil, fmt.Sprintf("the file is larger than %d bytes", MaxBytes)
	case !utf8.ValidString(text) || strings.ContainsRune(text, 0):
		return nil, "the file is not valid UTF-8 text"
	}
	dec := yaml.NewDecoder(strings.NewReader(text))
	var root yaml.Node
	if err := dec.Decode(&root); err != nil {
		return nil, "the file is not valid YAML"
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return nil, "the file holds more than one YAML document"
	}
	if root.Kind != yaml.DocumentNode || len(root.Content) != 1 || root.Content[0].Kind != yaml.MappingNode {
		return nil, "the file is not a YAML mapping"
	}
	nodes := 0
	if reason := CheckTree(&root, 0, &nodes, MaxNodes, MaxDepth); reason != "" {
		return nil, reason
	}
	return &root, ""
}

// CheckTree refuses a YAML tree with an anchor or alias, more than maxNodes
// values or more than maxDepth levels.
func CheckTree(n *yaml.Node, depth int, nodes *int, maxNodes, maxDepth int) string {
	*nodes++
	switch {
	case n.Kind == yaml.AliasNode || n.Anchor != "":
		return "anchors and aliases are not allowed"
	case *nodes > maxNodes:
		return "the file holds too many values"
	case depth > maxDepth:
		return "the file is nested too deeply"
	}
	for _, c := range n.Content {
		if reason := CheckTree(c, depth+1, nodes, maxNodes, maxDepth); reason != "" {
			return reason
		}
	}
	return ""
}

// StructureTokens counts the bytes that start a YAML value in block or flow
// style. A document cannot hold more values than this, so a caller can refuse a
// hostile one before the parser allocates a node for each.
func StructureTokens(data []byte) int {
	n := 0
	for _, c := range data {
		switch c {
		case '-', ',', ':', '[', '{', '&', '*':
			n++
		}
	}
	return n
}

// builder collects the claims of one file.
type builder struct {
	repo         string
	res          *Result
	v            Validator
	fileAudience []string
}

// add validates a claim exactly as a person's is, and keeps it within the file's bound.
func (b *builder) add(relation, kind, id string, value any) {
	raw, err := json.Marshal(value)
	if err != nil {
		b.res.Skipped++
		return
	}
	c, err := b.v.Claim(relation, kind, id, raw, b.fileAudience)
	switch {
	case err != nil:
		b.res.Skipped++
	case len(b.res.Claims) >= MaxClaims:
		b.res.Skipped++
	default:
		b.res.Claims = append(b.res.Claims, c)
	}
}

func (b *builder) addRepo(relation string, value any) { b.add(relation, "repo", b.repo, value) }

// decode reads n into out, counting a value of the wrong shape as one skipped entry.
func (b *builder) decode(n *yaml.Node, out any) bool {
	if n.Decode(out) != nil {
		b.res.Skipped++
		return false
	}
	return true
}

// audience reads the file's audience. One that does not validate leaves it empty:
// the claims are then seen by unlimited callers only. With * the other entries mean
// nothing, and each is counted as skipped.
func (b *builder) audience(n *yaml.Node) {
	if n == nil {
		return
	}
	var in []string
	if !b.decode(n, &in) {
		return
	}
	if slices.Contains(in, "*") && len(in) > 1 {
		b.res.Skipped += len(in) - 1
	}
	out, err := b.v.Audience(in)
	if err != nil {
		b.res.Skipped++
		return
	}
	b.fileAudience = out
}

func (b *builder) reviewers(n *yaml.Node) {
	var teams []string
	if n != nil && b.decode(n, &teams) {
		b.addRepo("reviewers", map[string]any{"teams": teams})
	}
}

func (b *builder) runbook(n *yaml.Node) {
	var url string
	if n != nil && b.decode(n, &url) {
		b.addRepo("runbook", map[string]any{"url": url})
	}
}

func (b *builder) tracker(n *yaml.Node) {
	var t tracker
	if n == nil || !b.decode(n, &t) {
		return
	}
	b.res.Ignored += unknownKeys(n, "system", "key")
	b.addRepo("tracker", t)
}

func (b *builder) escalation(n *yaml.Node) {
	var channel string
	if n != nil && b.decode(n, &channel) {
		b.addRepo("escalation", map[string]any{"channel": channel})
	}
}

func (b *builder) rules(n *yaml.Node) {
	var rules []string
	if n == nil || !b.decode(n, &rules) {
		return
	}
	for _, r := range rules {
		b.addRepo("ground_rule", map[string]any{"text": r})
	}
}

// deploys reads the accounts this repo says it deploys, at most MaxDeploys. Each is
// a claim about an account, which only a person or the graph's own evidence can confirm.
func (b *builder) deploys(n *yaml.Node) {
	if n == nil {
		return
	}
	if n.Kind != yaml.SequenceNode {
		b.res.Skipped++
		return
	}
	for i, item := range n.Content {
		if i >= MaxDeploys {
			b.res.Skipped++
			continue
		}
		var d deploy
		if !b.decode(item, &d) {
			continue
		}
		b.res.Ignored += unknownKeys(item, "account", "path")
		value := map[string]any{"repo": b.repo}
		if p := strings.TrimSpace(d.Path); p != "" {
			value["path"] = p
		}
		b.add("deploys_from", "account", strings.TrimSpace(d.Account), value)
	}
}

// unknownKeys counts the keys of a mapping node that are not in known.
func unknownKeys(n *yaml.Node, known ...string) int {
	if n.Kind != yaml.MappingNode {
		return 0
	}
	count := 0
	for i := 0; i+1 < len(n.Content); i += 2 {
		if !slices.Contains(known, n.Content[i].Value) {
			count++
		}
	}
	return count
}
