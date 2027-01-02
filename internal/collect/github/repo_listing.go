package github

import (
	"strconv"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// repoOwner is a repository's owner account with its immutable id, which a
// GitHub Actions OIDC subject can name in place of the login.
type repoOwner struct {
	appAccount
	ID int64 `json:"id"`
}

type repo struct {
	// ID is the repository's immutable id (the OIDC repository_id claim).
	ID            int64     `json:"id"`
	Owner         repoOwner `json:"owner"`
	Name          string    `json:"name"`
	FullName      string    `json:"full_name"`
	HTMLURL       string    `json:"html_url"`
	Visibility    string    `json:"visibility"`
	Archived      bool      `json:"archived"`
	Fork          bool      `json:"fork"`
	IsTemplate    bool      `json:"is_template"`
	Language      string    `json:"language"`
	DefaultBranch string    `json:"default_branch"`
	// AllowForking is nil when the listing did not carry the field.
	AllowForking *bool `json:"allow_forking"`
	// PushedAt stays a string so a value GitHub formats unexpectedly cannot
	// fail the repository listing; sbomSettled parses it.
	PushedAt string `json:"pushed_at"`
}

// idMetadata is the repository's and its owner's immutable ids, as the
// github_repo metadata a GitHub Actions OIDC subject in the immutable form
// resolves through (asset.MetaGitHubRepositoryID, asset.MetaGitHubOwnerID).
// An id the listing did not carry is left out, never written as 0.
func (r repo) idMetadata() map[string]string {
	out := map[string]string{}
	if r.ID > 0 {
		out[asset.MetaGitHubRepositoryID] = strconv.FormatInt(r.ID, 10)
	}
	if r.Owner.ID > 0 {
		out[asset.MetaGitHubOwnerID] = strconv.FormatInt(r.Owner.ID, 10)
	}
	return out
}
