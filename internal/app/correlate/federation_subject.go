package correlate

import (
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// RepoByGitHubID returns the github_repo whose immutable GitHub id
// (asset.MetaGitHubRepositoryID) is id, if present.
func (g Graph) RepoByGitHubID(id string) (asset.Asset, bool) {
	a, ok := g.reposByGitHubID[id]
	return a, ok
}

// githubSubjectRef is what a GitHub Actions OIDC sub names about the
// repository its token was issued to. GitHub issues the sub in one of these
// shapes, all read here:
//
//	repo:org/name:ref:refs/heads/main                 the default
//	repo:org@<owner id>/name@<repository id>:...      immutable identifiers
//	repository_owner_id:<id>:repository_id:<id>:...   a customised claim set
//
// A customised claim set lists claims in the order the organisation or repo
// configured; repo and repository carry the name forms.
type githubSubjectRef struct {
	full    string // "org/name", "" when the sub names no repository name
	id      string // repository_id, "" when absent
	ownerID string // repository_owner_id, "" when absent
}

// parseGitHubSubject reads a sub (or a StringLike pattern over one) into the
// repository it names. Claims are read as key:value pairs from the start;
// pull_request carries no value. Wildcards are kept as written.
func parseGitHubSubject(sub string) githubSubjectRef {
	var ref githubSubjectRef
	tokens := strings.Split(sub, ":")
	for i := 0; i+1 < len(tokens); i += 2 {
		key, value := strings.ToLower(tokens[i]), tokens[i+1]
		switch key {
		case "pull_request":
			i-- // a bare claim: the next token is a key
		case "repo", "repository":
			ref.full, ref.ownerID, ref.id = splitRepoClaim(value, ref.ownerID, ref.id)
		case "repository_id":
			ref.id = value
		case "repository_owner_id":
			ref.ownerID = value
		}
	}
	return ref
}

// splitRepoClaim reads "org/name" or "org@<owner id>/name@<repository id>".
// Ids already read from separate claims are kept when the value carries none.
func splitRepoClaim(value, ownerID, id string) (string, string, string) {
	owner, name, ok := strings.Cut(value, "/")
	if !ok {
		return value, ownerID, id
	}
	if o, oid, found := strings.Cut(owner, "@"); found {
		owner, ownerID = o, oid
	}
	if n, rid, found := strings.Cut(name, "@"); found {
		name, id = n, rid
	}
	return owner + "/" + name, ownerID, id
}

// githubRepoMatch is a repository a sub resolves to. verified is false when
// the sub pins an immutable id the inventory does not carry for the repo, so
// the match rests on its name alone.
type githubRepoMatch struct {
	repo     asset.Asset
	verified bool
}

// literal reports whether ref names its repository with no wildcard.
func (ref githubSubjectRef) literal() bool {
	return !strings.ContainsAny(ref.full+ref.id+ref.ownerID, "*?")
}

// resolve returns the repositories a sub without wildcards names. An
// immutable id decides: a repo whose recorded id differs is another
// repository, even under the same name (deleted and recreated, or a name
// taken over), and a repo with that id but another name was renamed, so no
// token it is issued carries the sub. A sub naming only its owner is issued
// to every repository of that owner.
func (ref githubSubjectRef) resolve(g Graph) []githubRepoMatch {
	switch {
	case ref.id != "":
		if repo, ok := g.RepoByGitHubID(ref.id); ok {
			if ref.full != "" && !strings.EqualFold(repo.ID, ref.full) || !idAgrees(ref.ownerID, repo.Metadata[asset.MetaGitHubOwnerID]) {
				return nil
			}
			return []githubRepoMatch{{repo: repo, verified: true}}
		}
		if repo, ok := g.RepoByFullName(ref.full); ok && repo.Metadata[asset.MetaGitHubRepositoryID] == "" &&
			idAgrees(ref.ownerID, repo.Metadata[asset.MetaGitHubOwnerID]) {
			return []githubRepoMatch{{repo: repo}}
		}
		return nil
	case ref.full != "":
		repo, ok := g.RepoByFullName(ref.full)
		if !ok || !idAgrees(ref.ownerID, repo.Metadata[asset.MetaGitHubOwnerID]) {
			return nil
		}
		return []githubRepoMatch{{repo: repo, verified: ref.ownerID == "" || repo.Metadata[asset.MetaGitHubOwnerID] != ""}}
	case ref.ownerID != "":
		var out []githubRepoMatch
		for _, repo := range g.GitHubRepos() {
			if repo.Metadata[asset.MetaGitHubOwnerID] == ref.ownerID {
				out = append(out, githubRepoMatch{repo: repo, verified: true})
			}
		}
		return out
	}
	return nil
}

// idAgrees reports whether a sub's id is consistent with the one recorded:
// equal, or either side absent.
func idAgrees(sub, recorded string) bool {
	return sub == "" || recorded == "" || sub == recorded
}

// names reports whether ref can name repo: by full name or by an id the repo
// carries. Used where a broader answer is the conservative one (an exception
// to a Deny).
func (ref githubSubjectRef) names(repo asset.Asset) bool {
	return ref.full != "" && strings.EqualFold(ref.full, repo.ID) ||
		ref.id != "" && ref.id == repo.Metadata[asset.MetaGitHubRepositoryID]
}

// githubSubjectPrefixes are the sub prefixes GitHub may issue to repo's
// workflows: the default "repo:org/name:", and, when the inventory carries
// the repo's ids, the immutable-identifier and claim-set forms.
func githubSubjectPrefixes(repo asset.Asset) []string {
	out := []string{"repo:" + repo.ID + ":"}
	id, ownerID := repo.Metadata[asset.MetaGitHubRepositoryID], repo.Metadata[asset.MetaGitHubOwnerID]
	if owner, name, ok := strings.Cut(repo.ID, "/"); ok && id != "" && ownerID != "" {
		out = append(out, "repo:"+owner+"@"+ownerID+"/"+name+"@"+id+":",
			"repository_owner_id:"+ownerID+":repository_id:"+id+":")
	}
	if id != "" {
		out = append(out, "repository_id:"+id+":")
	}
	if ownerID != "" {
		out = append(out, "repository_owner_id:"+ownerID+":")
	}
	return out
}
