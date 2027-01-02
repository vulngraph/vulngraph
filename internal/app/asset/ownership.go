package asset

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// EdgeTypeDefinedIn is the IaC ownership edge: resource → the repo declaring it.
// Emitted by the tf/k8s-manifest/image ownership correlators.
const EdgeTypeDefinedIn = "defined_in"

// EdgeTypeMentionedIn records that a repository file names the resource
// without declaring it (correlate's declared-identity harvest): a weak link,
// never an owner.
const EdgeTypeMentionedIn = "mentioned_in"

// OwnerSource names the tier an owner was resolved from. The zero value means
// resolution has not run (or could not complete) — it is NOT "unowned", which
// is OwnerSourceNone: an affirmative "every tier was consulted and none named an
// owner". Routing and filtering must keep the two apart.
type OwnerSource string

const (
	OwnerSourceTag        OwnerSource = "tag"        // an explicit owner/team tag on the resource
	OwnerSourceCodeowners OwnerSource = "codeowners" // the defining repo's CODEOWNERS, path-matched
	OwnerSourceIaC        OwnerSource = "iac"        // the repo that declares the resource (defined_in)
	OwnerSourceNone       OwnerSource = "none"       // resolved: nobody owns it
)

// Owner confidence values. Tag ownership is an operator's own statement (high);
// IaC-derived ownership inherits the defined_in edge's confidence.
const (
	OwnerConfidenceHigh   = "high"
	OwnerConfidenceMedium = "medium"
	OwnerConfidenceLow    = "low"
)

// Ownership is the single owner of an asset, with where it came from.
type Ownership struct {
	// Team is the normalised owner (NormalizeOwner). Empty unless Source is a
	// resolving tier.
	Team string
	// Contact is the same owner as it can be reached (OwnerContact): an email
	// stays an email. Empty when Team is.
	Contact    string
	Source     OwnerSource
	Confidence string
	// Evidence is the exact claim, for an operator asking "why this team":
	// "tag:team", "codeowners:org/repo:/infra/", "defined_in:org/repo".
	Evidence string
}

// Resolved reports whether ownership resolution completed (owned or not).
func (o Ownership) Resolved() bool { return o.Source != "" }

// Unowned reports an affirmative "no tier named an owner".
func (o Ownership) Unowned() bool { return o.Source == OwnerSourceNone }

// DefaultOwnerTagKeys are the tag keys that name an owner, strongest first.
// Order matters: the first key present wins. Exact-case matches, because tag
// keys are case-sensitive on every provider and a team that tags both Owner and
// owner means two different things by them.
var DefaultOwnerTagKeys = []string{"owner", "Owner", "team", "Team", "app.kubernetes.io/part-of"}

// OwnerTagKeys returns the tag keys to consult: the operator's configured keys
// first (they know their own convention), then the defaults. Duplicates and
// blanks are dropped.
func OwnerTagKeys(configured []string) []string {
	out := make([]string, 0, len(configured)+len(DefaultOwnerTagKeys))
	seen := map[string]bool{}
	for _, k := range append(append([]string{}, configured...), DefaultOwnerTagKeys...) {
		k = strings.TrimSpace(k)
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, k)
	}
	return out
}

// TagOwner returns the raw value of the first owner tag present on a, and its
// key. keys nil means DefaultOwnerTagKeys. Raw (un-normalised) so a caller that
// shows the operator's own label — the remediation reasoner's provenance — reads
// exactly what was tagged.
// MetaTagsUnknown marks an asset whose tags the collector could not read this
// sweep (a refused tag:GetResources or iam:GetUser). Its empty Tags are no
// observation: owner and environment resolution read them as unknown.
const MetaTagsUnknown = "tags_unknown"

// TagsUnknown reports an asset whose tags were not read.
func TagsUnknown(a Asset) bool { return a.Metadata[MetaTagsUnknown] == "true" }

func TagOwner(a Asset, keys []string) (value, key string) {
	if keys == nil {
		keys = DefaultOwnerTagKeys
	}
	for _, k := range keys {
		if v := strings.TrimSpace(a.Tags[k]); v != "" {
			return v, k
		}
	}
	return "", ""
}

// emailOwner matches an owner written as an email address: one "@" between a
// local part and a dotted domain, no slash or space. ownerEmailRE is the same
// pattern for ClickHouse's match() (ownerTagExpr).
var emailOwner = regexp.MustCompile(ownerEmailRE)

const ownerEmailRE = `^[^@/\s]+@[^@/\s]+\.[^@/\s]+$`

// NormalizeOwner folds an owner label into the one canonical key owners are
// stored, filtered, counted and routed on: OwnerContact, with an email reduced
// to its local part ("jane.doe@example.com" → "jane.doe") so the person tagged
// by email in one place and by handle in another is one owner, not two. An
// installation is one organization, so two people sharing a local part across
// domains is the rarer error than one person split in two. The key is not an
// address: where an owner is shown to be contacted, use OwnerContact.
func NormalizeOwner(v string) string {
	v = OwnerContact(v)
	if emailOwner.MatchString(v) {
		v, _, _ = strings.Cut(v, "@")
	}
	return v
}

// OwnerContact is an owner label in the form a person reaches it by: trimmed
// and lower-cased, a CODEOWNERS team handle reduced to the team name
// ("@acme/payments" → "payments", so it meets the same team's
// `team=payments` tag), a user handle without its "@", and an email kept
// whole.
func OwnerContact(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if strings.HasPrefix(v, "@") {
		v = strings.TrimPrefix(v, "@")
		if i := strings.LastIndex(v, "/"); i >= 0 {
			v = v[i+1:]
		}
	}
	return v
}

// ownerKeySQL is NormalizeOwner's email step over a ClickHouse expression that
// is already OwnerContact'd (a stored owner_team): an email reduced to its
// local part. Its one arg is ownerEmailRE, bound, never interpolated.
func ownerKeySQL(expr string) (string, []any) {
	return "if(match(" + expr + ", ?), splitByChar('@', " + expr + ")[1], " + expr + ")", []any{ownerEmailRE}
}

// OwnerEmailPattern is ownerEmailRE, the arg OwnerKeySQL binds.
const OwnerEmailPattern = ownerEmailRE

// OwnerKeySQL is ownerKeySQL for other domains' stored owner columns.
func OwnerKeySQL(expr string) (string, []any) { return ownerKeySQL(expr) }

// OwnershipEvidence is the graph input ResolveOwnership weighs beyond the
// asset's own tags.
type OwnershipEvidence struct {
	DefinedIn []Edge           // defined_in edges out of the asset
	Repos     map[string]Asset // defining repos by id, for their CODEOWNERS
}

// ResolveOwnership is the single owner resolver. Tiers, strongest first:
//
//  1. an explicit owner tag (keys: OwnerTagKeys)
//  2. for a github_repo itself, its own CODEOWNERS catch-all rule
//  3. the repo declaring the resource (defined_in), refined to a team by that
//     repo's CODEOWNERS rule for the declaring file's path when one matches (a
//     claim with no path meets only the catch-all rule) —
//     a team is what routing needs, and CODEOWNERS can only be reached through
//     the defining repo, so it refines the IaC claim rather than competing with
//     it; with no matching rule the repo itself is the owner ("repo:org/name")
//  4. otherwise unowned (OwnerSourceNone) — including when several repos hold
//     the strongest defined_in claim equally: the evidence then says so, and
//     no repo is picked
//
// An asset whose tags were not read this sweep (MetaTagsUnknown) and names
// no owner tag is unresolved: its owner tag, the strongest tier, may exist.
//
// Pure: the caller fetches the evidence (Service.ResolveOwner).
func ResolveOwnership(a Asset, ev OwnershipEvidence, tagKeys []string) Ownership {
	if v, k := TagOwner(a, tagKeys); v != "" {
		return Ownership{Team: NormalizeOwner(v), Contact: OwnerContact(v), Source: OwnerSourceTag, Confidence: OwnerConfidenceHigh, Evidence: "tag:" + k}
	}
	if TagsUnknown(a) {
		return Ownership{Evidence: "tags:unread"}
	}
	if (a.Type == "github_workflow" || a.Type == "github_app_token_scope") && a.Metadata["repo"] != "" {
		id := a.Metadata["repo"]
		if repo, found := ev.Repos[id]; found {
			path := a.Metadata["workflow_path"]
			if owner, pattern, ok := ParseCodeowners(repo.Metadata[MetaCodeowners]).Owner(path); ok {
				confidence := OwnerConfidenceHigh
				if path == "" {
					confidence = OwnerConfidenceMedium
				}
				return Ownership{Team: NormalizeOwner(owner), Contact: OwnerContact(owner), Source: OwnerSourceCodeowners, Confidence: confidence, Evidence: "codeowners:" + id + ":" + pattern}
			}
			if owner := ResolveOwnership(repo, OwnershipEvidence{}, tagKeys); owner.Team != "" {
				return owner
			}
			name := "repo:" + strings.ToLower(id)
			return Ownership{Team: name, Contact: name, Source: OwnerSourceIaC, Confidence: OwnerConfidenceHigh, Evidence: "repo:" + id}
		}
	}
	if a.Type == "github_repo" {
		if owner, pattern, ok := ParseCodeowners(a.Metadata[MetaCodeowners]).Owner(""); ok {
			return Ownership{
				Team: NormalizeOwner(owner), Contact: OwnerContact(owner), Source: OwnerSourceCodeowners, Confidence: OwnerConfidenceMedium,
				Evidence: "codeowners:" + a.ID + ":" + pattern,
			}
		}
	}
	e, repos := StrongestEdge(ev.DefinedIn, DefiningRepo)
	if repos == 0 {
		return Ownership{Source: OwnerSourceNone}
	}
	if repos > 1 {
		// Several repos hold the claim equally: none of them is named the owner.
		return Ownership{Source: OwnerSourceNone, Evidence: fmt.Sprintf(
			"defined_in:ambiguous: %d repos at %s confidence", repos, edgeConfidence(e))}
	}
	conf := edgeConfidence(e)
	if repo, found := ev.Repos[e.DstID]; found {
		// A claim with no declaring path (tfstate knows addresses, not files) can
		// only meet the repo's catch-all rule, which says less than a path match:
		// it is capped at medium.
		path := e.Properties["path"]
		if owner, pattern, ok := ParseCodeowners(repo.Metadata[MetaCodeowners]).Owner(path); ok {
			c := conf
			if path == "" && c == OwnerConfidenceHigh {
				c = OwnerConfidenceMedium
			}
			return Ownership{
				Team: NormalizeOwner(owner), Contact: OwnerContact(owner), Source: OwnerSourceCodeowners, Confidence: c,
				Evidence: "codeowners:" + e.DstID + ":" + pattern,
			}
		}
	}
	repoOwner := "repo:" + strings.ToLower(e.DstID)
	return Ownership{
		Team: repoOwner, Contact: repoOwner, Source: OwnerSourceIaC, Confidence: conf,
		Evidence: "defined_in:" + e.DstID,
	}
}

// BestDefiningEdge picks the strongest defined_in claim: an identifier can
// appear in more than one repo (a shared module and the root module calling
// it), so a high-confidence declaration beats a referencing one. It reports
// false when no repo is named or when several hold the strongest claim
// equally — a mention shared by three repos identifies none of them.
func BestDefiningEdge(edges []Edge) (Edge, bool) {
	e, repos := StrongestEdge(edges, DefiningRepo)
	return e, repos == 1
}

// DefiningRepo is the repo a defined_in edge names as declaring the resource,
// or "" for an identifier mention, which declares nothing (IsIdentifierMention).
func DefiningRepo(e Edge) string {
	if IsIdentifierMention(e) {
		return ""
	}
	return e.DstID
}

// edgeConfidence reads the claim's confidence; an edge that does not say is
// treated as low — it carries no evidence of being the declaring repo.
func edgeConfidence(e Edge) string {
	switch c := e.Properties["confidence"]; c {
	case OwnerConfidenceHigh, OwnerConfidenceMedium:
		return c
	}
	return OwnerConfidenceLow
}

// ResolveOwner fetches the evidence for a and resolves its owner. A failed
// graph read is returned as an error — never as OwnerSourceNone, which would
// route a resource whose owner we merely could not look up as "nobody's".
// tagKeys nil means DefaultOwnerTagKeys; the stored owner tag keys are
// consulted after them, and the owner is renamed to its alias group's
// canonical name (OwnerConfig).
func (s *Service) ResolveOwner(ctx context.Context, a Asset, tagKeys []string) (Ownership, error) {
	if a.ID == "" {
		return Ownership{}, fmt.Errorf("ResolveOwner: %w", ErrNotFound)
	}
	cfg, err := s.OwnerConfig(ctx)
	if err != nil {
		return Ownership{}, fmt.Errorf("ResolveOwner: %w", err)
	}
	tagKeys = cfg.Keys(tagKeys)
	if v, _ := TagOwner(a, tagKeys); v != "" {
		return canonicalOwner(ResolveOwnership(a, OwnershipEvidence{}, tagKeys), cfg), nil // no graph read needed
	}
	if (a.Type == "github_workflow" || a.Type == "github_app_token_scope") && a.Metadata["repo"] != "" && !TagsUnknown(a) {
		repo, err := s.repo.GetAsset(ctx, a.Metadata["repo"])
		if err == nil {
			return canonicalOwner(ResolveOwnership(a, OwnershipEvidence{Repos: map[string]Asset{repo.ID: repo}}, tagKeys), cfg), nil
		}
		if !errors.Is(err, ErrNotFound) {
			return Ownership{}, fmt.Errorf("ResolveOwner: parent repo: %w", err)
		}
	}
	edges, err := s.repo.EdgesOut(ctx, a.ID, EdgeTypeDefinedIn)
	if err != nil {
		return Ownership{}, fmt.Errorf("ResolveOwner: defined_in: %w", err)
	}
	ev := OwnershipEvidence{DefinedIn: edges}
	if e, ok := BestDefiningEdge(edges); ok {
		repo, err := s.repo.GetAsset(ctx, e.DstID)
		switch {
		case err == nil:
			ev.Repos = map[string]Asset{repo.ID: repo}
		case errors.Is(err, ErrNotFound):
			// The repo is not in inventory: no CODEOWNERS to refine with, the
			// defined_in claim still stands.
		default:
			return Ownership{}, fmt.Errorf("ResolveOwner: defining repo: %w", err)
		}
	}
	return canonicalOwner(ResolveOwnership(a, ev, tagKeys), cfg), nil
}
