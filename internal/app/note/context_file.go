package note

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// What a repo's .vulngraph/context.yaml may hold, and how much of it is read.
const (
	// ContextFilePath is where a repo declares what it says about itself, on its default branch.
	ContextFilePath = ".vulngraph/context.yaml"
	// MaxContextFileBytes bounds the file; a larger one is dropped, never cut.
	MaxContextFileBytes = 64 << 10
	// MaxContextClaims bounds the claims one file derives; the rest are skipped and counted.
	MaxContextClaims = 50
	contextVersion   = 1
	// maxContextNodes and maxContextDepth bound the YAML tree before anything is decoded from it.
	maxContextNodes = 4000
	maxContextDepth = 6
)

// ContextClaim is one claim a context file derives, validated as a person's claim
// is. Its subject is the file's own repo, or an account the repo says it deploys.
type ContextClaim struct {
	Relation    string          `json:"relation"`
	SubjectKind string          `json:"subject_kind"`
	SubjectID   string          `json:"subject_id"`
	Value       json.RawMessage `json:"value"`
	Audience    []string        `json:"audience,omitempty"`
}

// ContextResult is what one file derived. Reason is set when the whole file was
// refused (too large, not YAML, an alias, another version), and then Claims is empty.
type ContextResult struct {
	Claims []ContextClaim
	// Skipped counts entries that failed validation or passed the claim bound; a refused file counts as one.
	Skipped int
	// Ignored counts keys the schema does not know.
	Ignored int
	Reason  string
}

type contextTracker struct {
	System string `yaml:"system"`
	Key    string `yaml:"key"`
}

type contextDeploy struct {
	Account string `yaml:"account"`
	Path    string `yaml:"path"`
}

// topKeys are the keys a context file may hold.
var topKeys = map[string]bool{
	"version": true, "audience": true, "reviewers": true, "runbook": true,
	"tracker": true, "escalation": true, "rules": true, "deploys": true,
}

// ParseContextFile derives the claims repo (owner/name) declares in its context
// file. A file speaks for its own repo only: a deploys entry declares that this
// repo deploys an account, never that another repo does. An entry that does not
// validate is skipped and counted; a file that cannot be trusted as a whole is
// refused with a Reason.
func ParseContextFile(repo, text string) ContextResult {
	repo = strings.ToLower(strings.TrimSpace(repo))
	root, reason := parseContextTree(text)
	if reason != "" {
		return ContextResult{Skipped: 1, Reason: reason}
	}
	if !validRepoName(repo) {
		return ContextResult{Skipped: 1, Reason: "the repo name is not owner/name"}
	}
	fields := map[string]*yaml.Node{}
	res := ContextResult{}
	top := root.Content[0]
	for i := 0; i+1 < len(top.Content); i += 2 {
		key := top.Content[i].Value
		if !topKeys[key] {
			res.Ignored++
			continue
		}
		fields[key] = top.Content[i+1]
	}
	var version int
	if n := fields["version"]; n == nil || n.Decode(&version) != nil || version != contextVersion {
		return ContextResult{Skipped: 1, Reason: "version must be 1"}
	}
	b := contextBuilder{repo: repo, res: &res}
	b.audience(fields["audience"])
	b.reviewers(fields["reviewers"])
	b.runbook(fields["runbook"])
	b.tracker(fields["tracker"])
	b.escalation(fields["escalation"])
	b.rules(fields["rules"])
	b.deploys(fields["deploys"])
	return res
}

// parseContextTree reads text as one YAML document and returns its root, or why
// it was refused. Anchors and aliases are refused outright (an alias is how a
// small file expands into a huge one), as is a tree that is too large or deep.
func parseContextTree(text string) (*yaml.Node, string) {
	switch {
	case len(text) > MaxContextFileBytes:
		return nil, fmt.Sprintf("the file is larger than %d bytes", MaxContextFileBytes)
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
	if reason := checkTree(&root, 0, &nodes, maxContextNodes, maxContextDepth); reason != "" {
		return nil, reason
	}
	return &root, ""
}

// checkTree refuses a YAML tree with an anchor or alias, more than maxNodes
// values or more than maxDepth levels.
func checkTree(n *yaml.Node, depth int, nodes *int, maxNodes, maxDepth int) string {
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
		if reason := checkTree(c, depth+1, nodes, maxNodes, maxDepth); reason != "" {
			return reason
		}
	}
	return ""
}

// contextBuilder collects the claims of one file.
type contextBuilder struct {
	repo         string
	res          *ContextResult
	fileAudience []string
}

// add validates a claim exactly as a person's is, and keeps it within the file's bound.
func (b *contextBuilder) add(relation, kind, id string, value any) {
	raw, err := json.Marshal(value)
	if err != nil {
		b.res.Skipped++
		return
	}
	n, err := normalize(NewNote{Relation: relation, SubjectKind: kind, SubjectID: id, Value: raw, Audience: b.fileAudience})
	switch {
	case err != nil:
		b.res.Skipped++
	case len(b.res.Claims) >= MaxContextClaims:
		b.res.Skipped++
	default:
		b.res.Claims = append(b.res.Claims, ContextClaim{
			Relation: n.Relation, SubjectKind: n.SubjectKind, SubjectID: n.SubjectID, Value: n.Value, Audience: n.Audience,
		})
	}
}

func (b *contextBuilder) addRepo(relation string, value any) {
	b.add(relation, SubjectRepo, b.repo, value)
}

// decode reads n into out, counting a value of the wrong shape as one skipped entry.
func (b *contextBuilder) decode(n *yaml.Node, out any) bool {
	if n.Decode(out) != nil {
		b.res.Skipped++
		return false
	}
	return true
}

// audience reads the file's audience. One that does not validate leaves it empty:
// the claims are then seen by unlimited callers only.
func (b *contextBuilder) audience(n *yaml.Node) {
	if n == nil {
		return
	}
	var in []string
	if !b.decode(n, &in) {
		return
	}
	out, err := normalizeAudience(in)
	if err != nil {
		b.res.Skipped++
		return
	}
	b.fileAudience = out
}

func (b *contextBuilder) reviewers(n *yaml.Node) {
	var teams []string
	if n != nil && b.decode(n, &teams) {
		b.addRepo(RelationReviewers, teamsValue{Teams: teams})
	}
}

func (b *contextBuilder) runbook(n *yaml.Node) {
	var url string
	if n != nil && b.decode(n, &url) {
		b.addRepo(RelationRunbook, urlValue{URL: url})
	}
}

func (b *contextBuilder) tracker(n *yaml.Node) {
	var t contextTracker
	if n == nil || !b.decode(n, &t) {
		return
	}
	b.res.Ignored += unknownKeys(n, "system", "key")
	b.addRepo(RelationTracker, trackerValue(t))
}

func (b *contextBuilder) escalation(n *yaml.Node) {
	var channel string
	if n != nil && b.decode(n, &channel) {
		b.addRepo(RelationEscalation, channelValue{Channel: channel})
	}
}

func (b *contextBuilder) rules(n *yaml.Node) {
	var rules []string
	if n == nil || !b.decode(n, &rules) {
		return
	}
	for _, r := range rules {
		b.addRepo(RelationGroundRule, ruleValue{Text: r})
	}
}

// deploys reads the accounts this repo says it deploys. Each is a claim about an
// account, which only a person or the graph's own evidence can confirm.
func (b *contextBuilder) deploys(n *yaml.Node) {
	if n == nil || n.Kind != yaml.SequenceNode {
		if n != nil {
			b.res.Skipped++
		}
		return
	}
	for _, item := range n.Content {
		var d contextDeploy
		if !b.decode(item, &d) {
			continue
		}
		b.res.Ignored += unknownKeys(item, "account", "path")
		b.add(RelationDeploysFrom, SubjectAccount, strings.TrimSpace(d.Account), repoValue{Repo: b.repo, Path: strings.TrimSpace(d.Path)})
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
