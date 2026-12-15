package github

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Pull requests are read with the connector's own read-only App (ADR 107):
// Pull requests: read, the one permission the code-fix flow adds. Nothing here
// writes to GitHub.
const (
	prFilePages    = 3
	prFilesPerPage = 100
)

// ErrPullRequestNotFound: GitHub has no such pull request in the repo.
var ErrPullRequestNotFound = errors.New("github: pull request not found")

// PullRequestInfo is what one pull request read yields.
type PullRequestInfo struct {
	Repo        string
	Number      int
	HTMLURL     string
	State       string
	Merged      bool
	MergeCommit string
	MergedAt    time.Time
	BaseRef     string
	// Files are the changed paths read, a rename listing both names;
	// FilesComplete is false when more files exist than prFilePages pages hold.
	Files         []string
	FilesComplete bool
}

// AppConfigFunc returns the decrypted config of the enabled GitHub connector
// that collects repo, or an error when none does.
type AppConfigFunc func(ctx context.Context, repo string) (map[string]string, error)

// PullRequestReader reads pull requests through the App of the connector that
// collects the repo.
type PullRequestReader struct {
	c      *Collector
	config AppConfigFunc
}

func NewPullRequestReader(config AppConfigFunc) *PullRequestReader {
	return &PullRequestReader{c: New(), config: config}
}

type pullRequestJSON struct {
	Number         int       `json:"number"`
	HTMLURL        string    `json:"html_url"`
	State          string    `json:"state"`
	Merged         bool      `json:"merged"`
	MergeCommitSHA string    `json:"merge_commit_sha"`
	MergedAt       time.Time `json:"merged_at"`
	Base           struct {
		Ref  string `json:"ref"`
		Repo struct {
			FullName string `json:"full_name"`
		} `json:"repo"`
	} `json:"base"`
}

type prFileJSON struct {
	Filename         string `json:"filename"`
	PreviousFilename string `json:"previous_filename"`
}

// PullRequest reads pull request number in repo ("owner/name") and its changed
// files, at most prFilePages pages of them.
func (r *PullRequestReader) PullRequest(ctx context.Context, repo string, number int) (PullRequestInfo, error) {
	owner, name, ok := strings.Cut(repo, "/")
	if !ok || owner == "" || name == "" || number < 1 {
		return PullRequestInfo{}, fmt.Errorf("PullRequest: %q #%d is not a pull request", repo, number)
	}
	cfg, err := r.config(ctx, repo)
	if err != nil {
		return PullRequestInfo{}, fmt.Errorf("PullRequest: %w", err)
	}
	baseURL := r.c.baseURL
	if base := cfg["base_url"]; base != "" {
		if err := checkBaseURL(base); err != nil {
			return PullRequestInfo{}, fmt.Errorf("PullRequest: %w", err)
		}
		baseURL = base
	}
	jwtToken, err := appJWT(cfg["app_id"], cfg["private_key_pem"])
	if err != nil {
		return PullRequestInfo{}, fmt.Errorf("PullRequest: %w", err)
	}
	credential, err := r.c.installationTokenInfo(ctx, baseURL, cfg["installation_id"], jwtToken)
	if err != nil {
		return PullRequestInfo{}, fmt.Errorf("PullRequest: %w", err)
	}
	prPath := fmt.Sprintf("%s/repos/%s/%s/pulls/%d", strings.TrimSuffix(baseURL, "/"), url.PathEscape(owner), url.PathEscape(name), number)
	var pr pullRequestJSON
	if err := r.get(ctx, prPath, credential.Token, &pr); err != nil {
		return PullRequestInfo{}, fmt.Errorf("PullRequest: %w", err)
	}
	info := PullRequestInfo{
		Repo: pr.Base.Repo.FullName, Number: pr.Number, HTMLURL: pr.HTMLURL, State: pr.State, Merged: pr.Merged,
		MergeCommit: pr.MergeCommitSHA, MergedAt: pr.MergedAt, BaseRef: pr.Base.Ref,
	}
	for page := 1; page <= prFilePages; page++ {
		var files []prFileJSON
		if err := r.get(ctx, prPath+"/files?per_page="+strconv.Itoa(prFilesPerPage)+"&page="+strconv.Itoa(page), credential.Token, &files); err != nil {
			return PullRequestInfo{}, fmt.Errorf("PullRequest: files: %w", err)
		}
		for _, f := range files {
			info.Files = append(info.Files, f.Filename)
			if f.PreviousFilename != "" {
				info.Files = append(info.Files, f.PreviousFilename)
			}
		}
		if len(files) < prFilesPerPage {
			info.FilesComplete = true
			break
		}
	}
	return info, nil
}

func (r *PullRequestReader) get(ctx context.Context, rawURL, token string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return fmt.Errorf("get: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	if err := r.c.doJSON(req, http.StatusOK, out); err != nil {
		var api *apiError
		if errors.As(err, &api) && api.status == http.StatusNotFound {
			return ErrPullRequestNotFound
		}
		return fmt.Errorf("get: %w", err)
	}
	return nil
}
