package correlate

import (
	"encoding/json"
	"iter"
	"maps"
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/ciem"
	"github.com/vulngraph/vulngraph/internal/awspolicy"
)

// EdgeFederatedAccess links a GitHub repo (or K8s workload) to the cloud IAM
// role it can assume via a federated trust (OIDC, IRSA, WIF). This is the
// "supply chain to cloud access" attack path: a compromised repo pipeline
// becomes a privileged cloud identity.
const EdgeFederatedAccess = "federated_access"

// FederationTrust discovers IAM roles with federated trust policies and
// emits federated_access edges to any matching repos in the graph.
//
// This rule covers GitHub Actions OIDC → AWS IAM role
// (token.actions.githubusercontent.com). The other two federated trusts emit the
// same edge type from their own rules, because each is driven from a different
// side of the join: GCP Workload Identity from the ServiceAccount's annotation
// (gcp_wif.go), EKS IRSA from the role's trust policy (irsa.go).
type FederationTrust struct{}

func (FederationTrust) Name() string { return "federation_trust" }

func (FederationTrust) InterestedIn() []string {
	return []string{"iam_role", "github_repo"}
}

func (r FederationTrust) Correlate(g Graph) []asset.Edge { return slices.Collect(r.Edges(g)) }

func (FederationTrust) Edges(g Graph) iter.Seq[asset.Edge] {
	return func(yield func(asset.Edge) bool) {
		// Two-sided: a role's trust policy is matched against g's live repos. A
		// partial run that changed only a repo (not any role) can still need this
		// — a brand-new repo can match an EXISTING, untouched role's trust subject
		// — so only skip unchanged roles when no github_repo changed this run.
		skipUnchanged := g.OtherSideUnchanged("github_repo")
		for _, role := range g.IAMRoles() {
			if skipUnchanged && !g.NeedsRecompute(role.ID) {
				continue
			}
			for edge := range githubOIDCStream(role, g) {
				if !yield(edge) {
					return
				}
			}
		}

	}
}

// githubOIDCStream parses an IAM role's trust policy for GitHub Actions OIDC
// principals and matches them against repos in the graph.
//
// GitHub trust policy condition format:
//
//	"token.actions.githubusercontent.com:sub": "repo:org/name:ref:refs/heads/main"
//	or "repo:org/name:*"  (any branch, under StringLike only)
//
// Grants whose repo set is exact are emitted first, so a repo admitted both
// exactly and by an approximated grant keeps the exact edge.
func githubOIDCStream(role asset.Asset, g Graph) iter.Seq[asset.Edge] {
	return func(yield func(asset.Edge) bool) {
		var grants []githubGrant
		for _, pol := range trustPolicies(role) {
			// Only trust policies contain federated principals; skip identity/boundary/scp.
			if pol.Type != "trust" && pol.Type != "" {
				continue
			}
			grants = append(grants, githubGrants(pol.Document)...)
		}

		seen := map[string]bool{}
		for _, approximate := range []bool{false, true} {
			for _, grant := range grants {
				if grant.approximate() != approximate {
					continue
				}
				for m := range grant.repos(g) {
					if seen[m.repo.ID] {
						continue
					}
					seen[m.repo.ID] = true
					if !yield(githubEdge(m.repo, role, m.subject, approximate)) {
						return
					}
				}
			}
		}
	}
}

func githubEdge(repo, role asset.Asset, sub string, approximate bool) asset.Edge {
	props := map[string]string{
		"origin":     edgeOrigin,
		"rule":       "federation_trust",
		"trust_type": "github_oidc",
		"subject":    sub,
		"provenance": "trust_policy",
	}
	if approximate {
		props["confidence"] = confidenceMedium
	}
	return asset.Edge{
		SrcID: repo.ID, SrcType: "github_repo",
		DstID: role.ID, DstType: role.Type,
		EdgeType:   EdgeFederatedAccess,
		Properties: props,
	}
}

// subCondition is one condition on a web-identity token's sub claim. A token
// satisfies it when its sub matches any one of the values. like marks the
// StringLike family, whose values are glob patterns; every other string
// operator compares the value literally, so "repo:org/*" under StringEquals
// names a sub that ends in a star character, which no token carries.
type subCondition struct {
	values []string
	like   bool
	fold   bool // ...IgnoreCase
}

// matches reports whether a concrete sub satisfies the condition.
func (c subCondition) matches(sub string) bool {
	for _, v := range c.values {
		switch {
		case c.like && ciem.WildcardMatch(v, sub):
			return true
		case c.fold && strings.EqualFold(v, sub):
			return true
		case v == sub:
			return true
		}
	}
	return false
}

// subConditions returns a trust statement's conditions on the sub claim of the
// keys keyOK accepts (lowercased): those a token's sub must match, and those it
// must not. IAM ANDs the conditions of one statement, so a token is admitted
// only when it satisfies every required one and no negated one. Operators and
// keys are read in sorted order so the result is the same on every run. An
// operator is read as on a key the token always carries, so StringLikeIfExists
// is StringLike.
func subConditions(stmt trustStatement, keyOK func(key string) bool) (required, negated []subCondition) {
	for _, op := range slices.Sorted(maps.Keys(stmt.Condition)) {
		matching, neg := awspolicy.PresentKeyOperator(op)
		if !matching && !neg {
			continue
		}
		lowerOp := strings.ToLower(op)
		condMap := stmt.Condition[op]
		for _, key := range slices.Sorted(maps.Keys(condMap)) {
			if lk := strings.ToLower(key); !strings.HasSuffix(lk, ":sub") || !keyOK(lk) {
				continue
			}
			c := subCondition{
				values: conditionStrings(condMap[key]),
				like:   strings.Contains(lowerOp, "like"),
				fold:   strings.Contains(lowerOp, "ignorecase"),
			}
			if matching {
				required = append(required, c)
			} else {
				negated = append(negated, c)
			}
		}
	}
	return required, negated
}

// githubGrant is one Allow statement federating GitHub Actions: the sub
// conditions a workflow's token must all satisfy. With none, GitHub's provider
// issues tokens to every workflow in every repository on github.com and an aud
// check alone does not narrow that, so the role is assumable from ANY repo.
//
// A sub under a negated operator (StringNotLike) names repos kept OUT; it is
// not read, so the grant is never narrower than its required conditions.
type githubGrant struct {
	required []subCondition
}

// githubMatch is a repo a grant admits and the sub value that admitted it.
type githubMatch struct {
	repo    asset.Asset
	subject string
}

// literal returns the first required condition compared literally, if any.
func (gr githubGrant) literal() (subCondition, bool) {
	for _, c := range gr.required {
		if !c.like {
			return c, true
		}
	}
	return subCondition{}, false
}

// approximate reports whether repos over-approximates the grant: several
// pattern conditions and no literal one. Each repo it returns can satisfy
// every pattern on its own, which is necessary but does not prove one token
// satisfies them all.
func (gr githubGrant) approximate() bool {
	_, hasLiteral := gr.literal()
	return !hasLiteral && len(gr.required) > 1
}

// repos streams the collected repos whose workflows the grant admits.
func (gr githubGrant) repos(g Graph) iter.Seq[githubMatch] {
	lit, ok := gr.literal()
	if !ok {
		return gr.patternRepos(g)
	}
	// A literal condition lists the only subs that can be admitted, so the
	// statement's AND is decided exactly: each listed sub either satisfies
	// every other condition or it does not.
	return func(yield func(githubMatch) bool) {
		for _, sub := range lit.values {
			// A literal "*" or "?" is a character no GitHub sub contains.
			if strings.ContainsAny(sub, "*?") || !gr.admits(sub) {
				continue
			}
			// The full "org/name" is required: a short-name match would link
			// repo:otherorg/infra to every repo called "infra" in the estate.
			if repo, ok := g.RepoByFullName(githubRepoFromSub(sub)); ok {
				if !yield(githubMatch{repo: repo, subject: sub}) {
					return
				}
			}
		}
	}
}

// admits reports whether a concrete sub satisfies every required condition.
func (gr githubGrant) admits(sub string) bool {
	for _, c := range gr.required {
		if !c.matches(sub) {
			return false
		}
	}
	return true
}

// patternRepos resolves a grant whose conditions are all patterns (or absent):
// the repos the first condition's patterns can match, kept only if every
// further condition has a pattern the repo can match too.
func (gr githubGrant) patternRepos(g Graph) iter.Seq[githubMatch] {
	first := subCondition{values: []string{"*"}, like: true}
	var rest []subCondition
	if len(gr.required) > 0 {
		first, rest = gr.required[0], gr.required[1:]
	}
	return func(yield func(githubMatch) bool) {
		for _, pattern := range first.values {
			for repo := range githubReposForPattern(g, pattern) {
				if githubRepoSatisfiesAll(rest, repo.ID) && !yield(githubMatch{repo: repo, subject: pattern}) {
					return
				}
			}
		}
	}
}

// githubReposForPattern streams the repos a StringLike sub pattern trusts: the
// one it names, or, when the "org/name" part holds a wildcard
// ("repo:org/*:ref:refs/heads/main"), every repo whose full name it can match.
func githubReposForPattern(g Graph, pattern string) iter.Seq[asset.Asset] {
	return func(yield func(asset.Asset) bool) {
		name := githubRepoFromSub(pattern)
		if name == "" {
			return
		}
		if !strings.ContainsAny(name, "*?") {
			if repo, ok := g.RepoByFullName(name); ok {
				yield(repo)
			}
			return
		}
		for _, repo := range g.GitHubRepos() {
			if githubSubjectMatchesRepo(pattern, repo.ID) && !yield(repo) {
				return
			}
		}
	}
}

// githubRepoSatisfiesAll reports whether each pattern condition has a pattern
// that some token GitHub issues to repoFull can satisfy.
func githubRepoSatisfiesAll(conds []subCondition, repoFull string) bool {
	for _, c := range conds {
		if !slices.ContainsFunc(c.values, func(p string) bool { return githubSubjectMatchesRepo(p, repoFull) }) {
			return false
		}
	}
	return true
}

// githubSubjectMatchesRepo reports whether a StringLike sub pattern can be
// satisfied by some token GitHub issues to repoFull, i.e. whether the pattern
// can match a string beginning "repo:<org/name>:" (the suffix — ref,
// environment, pull_request — varies per workflow run, so any suffix counts).
// IAM's "*" matches any run of characters including ":" and "/", so this runs
// the glob as an NFA over that literal prefix: if any pattern position is
// still live after consuming it, the rest of the pattern can always be
// completed. Case-insensitive, as GitHub owner/repo names are.
func githubSubjectMatchesRepo(pattern, repoFull string) bool {
	p := strings.ToLower(pattern)
	closure := func(states map[int]bool) map[int]bool {
		for i := 0; i < len(p); i++ {
			if states[i] && p[i] == '*' {
				states[i+1] = true
			}
		}
		return states
	}
	states := closure(map[int]bool{0: true})
	for _, c := range []byte("repo:" + strings.ToLower(repoFull) + ":") {
		next := map[int]bool{}
		for i := range states {
			switch {
			case i >= len(p):
			case p[i] == '*':
				next[i] = true
			case p[i] == '?' || p[i] == c:
				next[i+1] = true
			}
		}
		if len(next) == 0 {
			return false
		}
		states = closure(next)
	}
	return true
}

// trustStatement is one trust-policy statement, enough to find an OIDC
// federation grant (GitHub Actions or EKS/IRSA) and its sub condition.
type trustStatement struct {
	Effect    string                    `json:"Effect"`
	Principal json.RawMessage           `json:"Principal"`
	Condition map[string]map[string]any `json:"Condition"`
}

// githubGrants returns one githubGrant per Allow statement of a trust policy
// document that federates GitHub Actions.
//
// Statement is accepted as a single object as well as an array, since a role
// trusted by GitHub Actions almost always has exactly one trust statement (the
// single-object shape), not the array shape — this is the common case, not an
// edge case.
func githubGrants(document string) []githubGrant {
	var grants []githubGrant
	for _, stmt := range trustStatements(document) {
		if !strings.EqualFold(stmt.Effect, "Allow") || !hasFederatedGitHub(stmt.Principal) {
			continue
		}
		required, _ := subConditions(stmt, func(key string) bool {
			return strings.Contains(key, "actions.githubusercontent.com")
		})
		grants = append(grants, githubGrant{required: required})
	}
	return grants
}

// trustStatements decodes a trust policy's Statement(s), tolerant of the
// single-object-or-array polymorphism AWS allows and of URL-encoded documents.
func trustStatements(document string) []trustStatement {
	if document == "" {
		return nil
	}
	document = awspolicy.NormalizeDocument(document)
	var policy struct {
		Statement json.RawMessage `json:"Statement"`
	}
	if json.Unmarshal([]byte(document), &policy) != nil || len(policy.Statement) == 0 {
		return nil
	}
	var arr []trustStatement
	if json.Unmarshal(policy.Statement, &arr) == nil {
		return arr
	}
	var one trustStatement
	if json.Unmarshal(policy.Statement, &one) == nil {
		return []trustStatement{one}
	}
	return nil
}

func hasFederatedGitHub(principal json.RawMessage) bool {
	for _, f := range federatedPrincipals(principal) {
		if strings.Contains(strings.ToLower(f), "actions.githubusercontent.com") {
			return true
		}
	}
	return false
}

// federatedPrincipals returns the Federated values of a trust statement's
// Principal block, tolerant of the single-string-or-array polymorphism AWS
// allows. Empty when the statement names no federated principal.
func federatedPrincipals(principal json.RawMessage) []string {
	if principal == nil {
		return nil
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(principal, &m); err != nil {
		return nil
	}
	raw, ok := m["Federated"]
	if !ok {
		return nil
	}
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		return many
	}
	return nil
}

func conditionStrings(v any) []string {
	switch val := v.(type) {
	case string:
		return []string{val}
	case []any:
		var out []string
		for _, item := range val {
			if s, ok := item.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// githubRepoFromSub extracts the "org/name" portion from a GitHub OIDC sub.
// Input: "repo:org/name:ref:refs/heads/main" → "org/name"
// Input: "repo:org/name:*" → "org/name"
func githubRepoFromSub(sub string) string {
	sub = strings.TrimPrefix(sub, "repo:")
	if i := strings.Index(sub, ":"); i > 0 {
		return sub[:i]
	}
	return sub
}

// decodePolicies reads the asset metadata policies JSON (same format as
// internal/app/ciem parsePolicies but local to avoid the import).
func decodePolicies(raw string) []struct{ Type, Document string } {
	if raw == "" {
		return nil
	}
	var stored []struct {
		Type     string `json:"type"`
		Document string `json:"document"`
	}
	if err := json.Unmarshal([]byte(raw), &stored); err != nil {
		return nil
	}
	out := make([]struct{ Type, Document string }, len(stored))
	for i, s := range stored {
		out[i] = struct{ Type, Document string }{s.Type, s.Document}
	}
	return out
}
