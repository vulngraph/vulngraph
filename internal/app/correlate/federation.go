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
					if seen[m.repo.ID] || grant.denied(m) {
						continue
					}
					seen[m.repo.ID] = true
					if !yield(githubEdge(m.repo, role, m.subject, approximate || m.unverified)) {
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
// not read, so the grant is never narrower than its required conditions. A
// Deny in the same document removes a repo only when it denies the repo's
// every token (see denied).
type githubGrant struct {
	provider string
	required []subCondition
	denials  []webIdentityDenial
}

// githubMatch is a repo a grant admits and the sub value that admitted it.
// exact marks a concrete sub; otherwise subject is the admitting pattern and
// the repo's workflows may present any sub beginning with one of
// githubSubjectPrefixes. unverified marks a sub that pins an immutable id the
// inventory does not carry for the repo (githubRepoMatch.verified).
type githubMatch struct {
	repo       asset.Asset
	subject    string
	exact      bool
	unverified bool
}

// denied reports whether a Deny removes the match: for a concrete sub, a Deny
// that applies to it; for a pattern match, one that applies to every token
// the repo's workflows can present, since a Deny of one branch leaves the
// others able to assume.
func (gr githubGrant) denied(m githubMatch) bool {
	for _, d := range gr.denials {
		if m.exact && d.denies(gr.provider, m.subject) || !m.exact && d.reaches(gr.provider) && deniesEveryRepoToken(d, m.repo, m.subject) {
			return true
		}
	}
	return false
}

// deniesEveryRepoToken reports whether d's sub conditions hold for every token
// GitHub issues to repo that the Allow's pattern admits: each required
// condition has a pattern ending in "*" that matches every sub prefix the repo
// may be issued and the Allow admits (githubSubjectPrefixes), and no excluded
// condition can match any of the repo's tokens.
func deniesEveryRepoToken(d webIdentityDenial, repo asset.Asset, allow string) bool {
	prefixes := slices.DeleteFunc(githubSubjectPrefixes(repo), func(p string) bool { return !subjectPatternAdmitsPrefix(allow, p) })
	if len(prefixes) == 0 {
		return false // which tokens the Allow admits is not known, so no Deny is proven to cover them
	}
	for _, c := range d.required {
		if !slices.ContainsFunc(c.values, func(v string) bool {
			return c.like && strings.HasSuffix(v, "*") && !slices.ContainsFunc(prefixes, func(p string) bool { return !ciem.WildcardMatch(v, p) })
		}) {
			return false
		}
	}
	for _, c := range d.excluded {
		if slices.ContainsFunc(c.values, func(v string) bool {
			if c.like {
				return githubPatternMatchesRepo(v, repo)
			}
			return parseGitHubSubject(v).names(repo)
		}) {
			return false
		}
	}
	return true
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
			// The full "org/name" (or an immutable id) is required: a
			// short-name match would link repo:otherorg/infra to every repo
			// called "infra" in the estate.
			for _, m := range parseGitHubSubject(sub).resolve(g) {
				if !yield(githubMatch{repo: m.repo, subject: sub, exact: true, unverified: !m.verified}) {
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
			for m := range githubReposForPattern(g, pattern) {
				if githubRepoSatisfiesAll(rest, m.repo) && !yield(githubMatch{repo: m.repo, subject: pattern, unverified: !m.verified}) {
					return
				}
			}
		}
	}
}

// githubReposForPattern streams the repos a StringLike sub pattern trusts: the
// one it names (by "org/name" or immutable id, parseGitHubSubject), or, when
// what names the repo holds a wildcard ("repo:org/*:ref:refs/heads/main"),
// every repo one of whose sub prefixes it can match.
func githubReposForPattern(g Graph, pattern string) iter.Seq[githubRepoMatch] {
	return func(yield func(githubRepoMatch) bool) {
		ref := parseGitHubSubject(pattern)
		if ref.full+ref.id+ref.ownerID != "" && ref.literal() {
			for _, m := range ref.resolve(g) {
				if !yield(m) {
					return
				}
			}
			return
		}
		for _, repo := range g.GitHubRepos() {
			if githubPatternMatchesRepo(pattern, repo) && !yield(githubRepoMatch{repo: repo, verified: true}) {
				return
			}
		}
	}
}

// githubRepoSatisfiesAll reports whether each pattern condition has a pattern
// that some token GitHub issues to repo can satisfy.
func githubRepoSatisfiesAll(conds []subCondition, repo asset.Asset) bool {
	for _, c := range conds {
		if !slices.ContainsFunc(c.values, func(p string) bool { return githubPatternMatchesRepo(p, repo) }) {
			return false
		}
	}
	return true
}

// githubPatternMatchesRepo reports whether a StringLike sub pattern can be
// satisfied by some token GitHub issues to repo, in any sub shape it may be
// issued (githubSubjectPrefixes).
func githubPatternMatchesRepo(pattern string, repo asset.Asset) bool {
	return slices.ContainsFunc(githubSubjectPrefixes(repo), func(prefix string) bool { return subjectPatternAdmitsPrefix(pattern, prefix) })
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
	return subjectPatternAdmitsPrefix(pattern, "repo:"+repoFull+":")
}

// subjectPatternAdmitsPrefix reports whether a StringLike pattern can match
// some string beginning with prefix (case-insensitive).
func subjectPatternAdmitsPrefix(pattern, prefix string) bool {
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
	for _, c := range []byte(strings.ToLower(prefix)) {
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
// federation grant (GitHub Actions or EKS/IRSA), its sub condition, and the
// Deny statements that take part of it back.
type trustStatement struct {
	Effect string `json:"Effect"`
	// Action (or NotAction) names the assumption methods the statement
	// governs. Federated entry is sts:AssumeRoleWithWebIdentity; a statement
	// for another method neither grants nor denies it.
	Action    json.RawMessage           `json:"Action"`
	NotAction json.RawMessage           `json:"NotAction"`
	Principal json.RawMessage           `json:"Principal"`
	Condition map[string]map[string]any `json:"Condition"`
}

const webIdentityAction = "sts:AssumeRoleWithWebIdentity"

// coversWebIdentity reports whether the statement applies to
// sts:AssumeRoleWithWebIdentity under IAM's action wildcards. NotAction
// applies it to every action it does not list. A statement with neither, as
// older inventory fixtures are written, is read as covering it.
func (s trustStatement) coversWebIdentity() bool {
	matches := func(p string) bool { return ciem.WildcardMatch(p, webIdentityAction) }
	if len(s.Action) == 0 {
		return len(s.NotAction) == 0 || !slices.ContainsFunc(jsonStrings(s.NotAction), matches)
	}
	return slices.ContainsFunc(jsonStrings(s.Action), matches)
}

// webIdentityAllow reports whether the statement is an Allow of federated
// entry.
func (s trustStatement) webIdentityAllow() bool {
	return strings.EqualFold(s.Effect, "Allow") && s.coversWebIdentity()
}

// webIdentityDenial is a Deny of federated entry whose conditions are all on
// the token's sub, so whether it applies to one sub is decided exactly. A Deny
// with any other condition (aud, a tag, the source network) may or may not
// apply, so it is never credited with removing an entry: a missed Deny keeps
// an attack path, a guessed one hides it.
type webIdentityDenial struct {
	stmt     trustStatement
	required []subCondition // the Deny applies when sub matches all of these
	excluded []subCondition // and none of these
}

// webIdentityDenials returns the Deny statements of a trust document that
// remove federated entry for some subs, keyed off keyOK as subConditions is.
func webIdentityDenials(statements []trustStatement, keyOK func(key string) bool) []webIdentityDenial {
	var out []webIdentityDenial
	for _, stmt := range statements {
		if !strings.EqualFold(stmt.Effect, "Deny") || !stmt.coversWebIdentity() {
			continue
		}
		required, excluded := subConditions(stmt, keyOK)
		keys := 0
		for _, kv := range stmt.Condition {
			keys += len(kv)
		}
		if keys != len(required)+len(excluded) {
			continue
		}
		out = append(out, webIdentityDenial{stmt: stmt, required: required, excluded: excluded})
	}
	return out
}

// reaches reports whether the Deny's Principal names provider: the wildcard,
// AWS "*" (which reaches every principal), or the provider itself.
func (d webIdentityDenial) reaches(provider string) bool {
	var raw string
	if json.Unmarshal(d.stmt.Principal, &raw) == nil {
		return raw == "*"
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(d.stmt.Principal, &m) != nil {
		return false
	}
	for kind, values := range m {
		for _, v := range jsonStrings(values) {
			if strings.EqualFold(kind, "AWS") && v == "*" || strings.EqualFold(kind, "Federated") && (v == "*" || strings.EqualFold(v, provider)) {
				return true
			}
		}
	}
	return false
}

// denies reports whether the Deny removes the token with this concrete sub.
func (d webIdentityDenial) denies(provider, sub string) bool {
	if !d.reaches(provider) {
		return false
	}
	return irsaGrant{required: d.required, excluded: d.excluded}.admits(sub)
}

// jsonStrings decodes a string-or-array JSON value.
func jsonStrings(raw json.RawMessage) []string {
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

// githubGrants returns one githubGrant per Allow statement of a trust policy
// document that federates GitHub Actions.
//
// Statement is accepted as a single object as well as an array, since a role
// trusted by GitHub Actions almost always has exactly one trust statement (the
// single-object shape), not the array shape — this is the common case, not an
// edge case.
func githubGrants(document string) []githubGrant {
	githubKey := func(key string) bool { return strings.Contains(key, "actions.githubusercontent.com") }
	statements := trustStatements(document)
	denials := webIdentityDenials(statements, githubKey)
	var grants []githubGrant
	for _, stmt := range statements {
		provider := githubProvider(stmt.Principal)
		if !stmt.webIdentityAllow() || provider == "" {
			continue
		}
		required, _ := subConditions(stmt, githubKey)
		grants = append(grants, githubGrant{provider: provider, required: required, denials: denials})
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

// githubProvider returns the statement's GitHub Actions federated principal,
// or "" when it names none.
func githubProvider(principal json.RawMessage) string {
	for _, f := range federatedPrincipals(principal) {
		if strings.Contains(strings.ToLower(f), "actions.githubusercontent.com") {
			return f
		}
	}
	return ""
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
	return jsonStrings(raw)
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
