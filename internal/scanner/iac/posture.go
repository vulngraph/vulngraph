package iac

import (
	"sort"
	"strings"
	"sync"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/checks"
)

// Declared is one Terraform resource projected onto the asset its apply would
// create: the live asset type, and only the metadata keys whose value is
// known before apply, in exactly the encoding the live collector writes. A key
// the configuration does not settle — a value known only after apply, an
// effective value derived from other resources or the account, a runtime
// fact — is left out, so checks.Check.Evaluable reports the check unknown
// rather than clean.
type Declared struct {
	Asset    asset.Asset
	Resource Resource
	// unknownChecks are the checks this declaration leaves unknown however
	// they answer when silent (translation.UnknownChecks).
	unknownChecks []string
}

// translation is what a translator builds for one resource.
type translation struct {
	Meta map[string]string
	Name string
	Tags map[string]string
	// UnknownChecks names checks whose silence this declaration cannot vouch
	// for: a check reading a key whose ABSENCE means something ("not a
	// global cluster member") when the configuration leaves it unresolved.
	UnknownChecks []string
}

// translator projects one Terraform resource type onto a live asset type.
type translator struct {
	provider  asset.Provider
	assetType string
	// structural lists the checks of assetType that read no metadata key but
	// the asset's Name, which the translation sets when the configuration
	// fixes it. Every other check without metadata keys reads a field a
	// declaration cannot know, so on a declared asset it is never counted as
	// evaluated.
	structural []string
	// opaque lists the metadata keys whose live value is structured (JSON,
	// encoded lists). Evaluable probes an absent key with scalar values, which
	// can never make a check over a structured value fire, so its silence
	// would read as clean: a check reading an absent opaque key is unknown.
	opaque []string
	// neverClean lists checks of assetType that read something a declaration
	// can never settle in a way probing sees (a timestamp, an asset field such
	// as PublicIP): silent, they are unknown.
	neverClean []string
	build      func(r Resource, ix *Index) (translation, bool)
}

// translators maps a Terraform resource type to its translator. Each
// translate_*.go file contributes one table.
var translators = joinTranslators(
	awsEBSTranslators,
	awsNetTranslators,
	awsStorageTranslators,
	awsDatabaseTranslators,
	awsServicesTranslators,
	awsIAMTranslators,
	gcpTranslators,
	gcpGKETranslators,
	gcpDataTranslators,
	azureTranslators,
	azureRegistryTranslators,
	azureWebAppTranslators,
)

func joinTranslators(tables ...map[string]translator) map[string]translator {
	out := map[string]translator{}
	for _, t := range tables {
		for k, v := range t {
			if _, dup := out[k]; dup {
				panic("iac: duplicate translator for " + k)
			}
			out[k] = v
		}
	}
	return out
}

// declaredAssetPrefix starts every declared asset ID, so a declared asset can
// never be mistaken for, or collide with, a collected one.
const declaredAssetPrefix = "declared:"

// ResourceKey identifies a resource within its repository: the address, prefixed
// with its module directory outside the repository root.
func (r Resource) ResourceKey() string {
	switch {
	case r.Module == "." || r.Module == "":
		return r.Address + r.Instance
	case strings.HasPrefix(r.Module, "module."):
		return r.Module + "." + r.Address + r.Instance // a plan address
	}
	return r.Module + "/" + r.Address + r.Instance
}

// Translate projects every resource with a translator onto its declared asset.
func Translate(resources []Resource) []Declared {
	ix := newIndex(resources)
	var out []Declared
	for _, r := range resources {
		if r.Mode != "resource" {
			continue
		}
		t, ok := translators[r.Type]
		if !ok {
			continue
		}
		built, ok := t.build(r, ix)
		if !ok {
			continue
		}
		if built.Meta == nil {
			built.Meta = map[string]string{}
		}
		out = append(out, Declared{
			Asset: asset.Asset{
				ID:       declaredAssetPrefix + r.ResourceKey(),
				Name:     built.Name,
				Type:     t.assetType,
				Provider: t.provider,
				Tags:     built.Tags,
				Metadata: built.Meta,
			},
			Resource:      r,
			unknownChecks: built.UnknownChecks,
		})
	}
	return out
}

// registry is the live check registry, built once.
var registry = sync.OnceValue(checks.Default)

// Outcome is what one check concluded about one declared resource.
type Outcome int

const (
	// OutcomeUnknown: the check stayed silent but could not evaluate the
	// declaration — something it reads is not known before apply.
	OutcomeUnknown Outcome = iota
	// OutcomeClean: the check evaluated the declaration and it complies.
	OutcomeClean
	// OutcomeViolates: the declaration breaches the check.
	OutcomeViolates
)

// Posture is the result of running the live checks over declared assets.
type Posture struct {
	Issues    []Issue
	Evaluated int // (resource, check) pairs the checks could evaluate
	Unknown   int // (resource, check) pairs a check could not evaluate
	// Undecided is every pair counted in Unknown.
	Undecided []IssueKey
}

// outcome runs one check over one declared asset. t is the asset's
// translator; a declared object that is not a Terraform translation passes
// the zero translator.
func outcome(c checks.Check, t translator, unknownChecks []string, a asset.Asset) Outcome {
	if c.Violates(a) {
		return OutcomeViolates
	}
	if containsString(t.neverClean, c.ID) || containsString(unknownChecks, c.ID) {
		return OutcomeUnknown
	}
	if len(c.RequiredKeys) == 0 {
		if a.Name != "" && containsString(t.structural, c.ID) {
			return OutcomeClean
		}
		return OutcomeUnknown
	}
	for _, k := range c.RequiredKeys {
		if _, ok := a.Metadata[k]; !ok && containsString(t.opaque, k) {
			return OutcomeUnknown
		}
	}
	if c.Evaluable(a) {
		return OutcomeClean
	}
	return OutcomeUnknown
}

// EvaluatePosture runs every live check that applies to each declared asset.
// A check that fires becomes an Issue carrying the live check's ID, so the
// finding it produces names the same rule as the live finding on the
// deployed resource.
func EvaluatePosture(decls []Declared) Posture {
	var p Posture
	for _, d := range decls {
		evaluate(d.Asset, translators[d.Resource.Type], d.unknownChecks, issueAt{d.Resource.ResourceKey(), d.Resource.File, d.Resource.Line}, &p)
	}
	return p
}

// issueAt is where an issue is reported.
type issueAt struct {
	key, file string
	line      int
}

func evaluate(a asset.Asset, t translator, unknownChecks []string, at issueAt, p *Posture) {
	for _, c := range registry().All() {
		if !c.AppliesTo(a) {
			continue
		}
		switch outcome(c, t, unknownChecks, a) {
		case OutcomeViolates:
			p.Evaluated++
			p.Issues = append(p.Issues, registryIssue(c, a, at))
		case OutcomeClean:
			p.Evaluated++
		default:
			p.Unknown++
			p.Undecided = append(p.Undecided, IssueKey{Resource: at.key, RuleID: c.ID})
		}
	}
}

func registryIssue(c checks.Check, a asset.Asset, at issueAt) Issue {
	sev := c.Severity
	if c.SeverityFor != nil {
		sev = c.SeverityFor(a)
	}
	title := c.Title
	if c.TitleFor != nil {
		title = c.TitleFor(a)
	}
	return Issue{
		RuleID:    c.ID,
		Title:     title,
		Severity:  string(sev),
		Resource:  at.key,
		File:      at.file,
		Line:      at.line,
		AssetType: a.Type,
		Detail:    c.Description,
		Fix:       c.Remediation,
	}
}

func containsString(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

// Index finds the resources a translation merges into its own: the split
// resources (an S3 bucket's public access block, a security group's rules)
// that configure one live resource from separate Terraform blocks.
type Index struct {
	byType   map[string][]Resource
	attached map[[2]string]*attachIndex // (child type, attr) → its children, indexed once
}

// attachIndex is one (child type, attr) pair's children, indexed so Attached
// is a lookup rather than a scan of every child for every parent.
type attachIndex struct {
	byRef     map[[2]string][]Resource // (module, referenced address)
	byLiteral map[string][]Resource
	// anyLiteral: some child names its parent by a known literal.
	anyLiteral bool
	// anyUnknown: some child's attr is set to a value neither known nor a
	// resolvable reference.
	anyUnknown bool
}

func newIndex(resources []Resource) *Index {
	ix := &Index{byType: map[string][]Resource{}, attached: map[[2]string]*attachIndex{}}
	for _, r := range resources {
		if r.Mode == "resource" {
			ix.byType[r.Type] = append(ix.byType[r.Type], r)
		}
	}
	for _, rs := range ix.byType {
		sort.Slice(rs, func(i, j int) bool { return rs[i].ResourceKey() < rs[j].ResourceKey() })
	}
	return ix
}

func (ix *Index) attachIndexFor(childType, attr string) *attachIndex {
	k := [2]string{childType, attr}
	if a, ok := ix.attached[k]; ok {
		return a
	}
	a := &attachIndex{byRef: map[[2]string][]Resource{}, byLiteral: map[string][]Resource{}}
	for _, c := range ix.byType[childType] {
		if ref, ok := c.Refs[attr]; ok {
			// A reference resolves in its own module only.
			a.byRef[[2]string{c.Module, ref}] = append(a.byRef[[2]string{c.Module, ref}], c)
			continue
		}
		switch {
		case c.Attrs[attr].Kind == "string":
			a.anyLiteral = true
			a.byLiteral[c.Attrs[attr].Str] = append(a.byLiteral[c.Attrs[attr].Str], c)
		case c.Unknown[attr]:
			a.anyUnknown = true
		}
	}
	ix.attached[k] = a
	return a
}

// Attached returns the resources of childType that configure parent through
// their attr attribute: in parent's module, by a reference to parent
// ("aws_s3_bucket.b.id"), or by a known literal equal to parent's own known
// value of key ("bucket = \"my-bucket\""; key "" disables that match).
//
// uncertain reports a resource of childType anywhere in the repository whose
// attr is set to a value that is neither known nor a reference this module
// resolves — it may configure parent, so what parent's merged settings are is
// unknown and the caller must leave the keys it would merge out.
func (ix *Index) Attached(parent Resource, childType, attr, key string) (children []Resource, uncertain bool) {
	a := ix.attachIndexFor(childType, attr)
	var literal string
	if key != "" {
		if v, ok := parent.Attrs[key]; ok && v.Kind == "string" && v.Str != "" {
			literal = v.Str
		}
	}
	children = append(children, a.byRef[[2]string{parent.Module, parent.Address}]...)
	switch {
	case literal != "":
		children = append(children, a.byLiteral[literal]...)
	case key != "" && a.anyLiteral:
		uncertain = true // parent's own name is unknown, so any literal may be it
	}
	sort.Slice(children, func(i, j int) bool { return children[i].ResourceKey() < children[j].ResourceKey() })
	return children, uncertain || a.anyUnknown
}
