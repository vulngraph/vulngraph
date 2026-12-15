package github

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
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
	CreatedAt   time.Time
	// Author is the login that opened it.
	Author  string
	BaseRef string
}

// ChangedFiles are the paths a pull request changes, a rename listing both
// names. Complete is false when more files exist than prFilePages pages hold.
type ChangedFiles struct {
	Names    []string
	Complete bool
}

// AppConfigFunc returns the decrypted config of the one enabled GitHub
// connector that collects repo, or an error when none does or when more than one
// could be the one.
type AppConfigFunc func(ctx context.Context, repo string) (map[string]string, error)

// tokenRefreshMargin is how long before expiry a cached token is replaced.
const tokenRefreshMargin = 5 * time.Minute

type cachedToken struct {
	token   string
	expires time.Time
}

// PullRequestReader reads pull requests through the App of the connector that
// collects the repo. Its tokens are limited to Pull requests: read on the one
// repo being read, and reused until shortly before they expire.
type PullRequestReader struct {
	c      *Collector
	config AppConfigFunc
	now    func() time.Time

	mu     sync.Mutex // guards tokens and mints; never held across a network call
	tokens map[string]cachedToken
	// mints serialises minting per key, so reads of one repo share a token and
	// a slow mint for one repo does not hold up another.
	mints map[string]*sync.Mutex
}

func NewPullRequestReader(config AppConfigFunc) *PullRequestReader {
	return &PullRequestReader{c: New(), config: config, now: time.Now, tokens: map[string]cachedToken{}, mints: map[string]*sync.Mutex{}}
}

type pullRequestJSON struct {
	Number         int       `json:"number"`
	HTMLURL        string    `json:"html_url"`
	State          string    `json:"state"`
	Merged         bool      `json:"merged"`
	MergeCommitSHA string    `json:"merge_commit_sha"`
	MergedAt       time.Time `json:"merged_at"`
	CreatedAt      time.Time `json:"created_at"`
	User           struct {
		Login string `json:"login"`
	} `json:"user"`
	Base struct {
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

// prSession is where and with what one repo's pull requests are read.
type prSession struct {
	baseURL, token, repoPath string
}

// pullPath is the address of pull request number.
func (s prSession) pullPath(number int) string { return fmt.Sprintf("%s/pulls/%d", s.repoPath, number) }

// session resolves the connector for repo and a token limited to reading its
// pull requests.
func (r *PullRequestReader) session(ctx context.Context, repo string) (prSession, error) {
	owner, name, ok := strings.Cut(repo, "/")
	if !ok || owner == "" || name == "" {
		return prSession{}, fmt.Errorf("session: %q is not a repo", repo)
	}
	cfg, err := r.config(ctx, repo)
	if err != nil {
		return prSession{}, fmt.Errorf("session: %w", err)
	}
	baseURL := r.c.baseURL
	if base := cfg["base_url"]; base != "" {
		if err := checkBaseURL(base); err != nil {
			return prSession{}, fmt.Errorf("session: %w", err)
		}
		baseURL = base
	}
	token, err := r.token(ctx, cfg, baseURL, name)
	if err != nil {
		return prSession{}, fmt.Errorf("session: %w", err)
	}
	return prSession{
		baseURL: baseURL, token: token,
		repoPath: fmt.Sprintf("%s/repos/%s/%s", strings.TrimSuffix(baseURL, "/"), url.PathEscape(owner), url.PathEscape(name)),
	}, nil
}

func (r *PullRequestReader) token(ctx context.Context, cfg map[string]string, baseURL, repoName string) (string, error) {
	key := strings.Join([]string{baseURL, cfg["app_id"], cfg["installation_id"], repoName}, "\x00")
	r.mu.Lock()
	mint := r.mints[key]
	if mint == nil {
		mint = &sync.Mutex{}
		r.mints[key] = mint
	}
	r.mu.Unlock()

	mint.Lock()
	defer mint.Unlock()
	if tok, ok := r.cached(key); ok {
		return tok, nil
	}
	jwtToken, err := appJWT(cfg["app_id"], cfg["private_key_pem"])
	if err != nil {
		return "", fmt.Errorf("token: %w", err)
	}
	cred, err := r.c.installationTokenScoped(ctx, baseURL, cfg["installation_id"], jwtToken,
		&tokenScope{Repositories: []string{repoName}, Permissions: map[string]string{"pull_requests": "read"}})
	if err != nil {
		return "", fmt.Errorf("token: %w", err)
	}
	if cred.ExpiresAt.IsZero() {
		return cred.Token, nil // no expiry reported: used for this read only, never cached
	}
	r.mu.Lock()
	r.tokens[key] = cachedToken{token: cred.Token, expires: cred.ExpiresAt}
	r.mu.Unlock()
	return cred.Token, nil
}

func (r *PullRequestReader) cached(key string) (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	t, ok := r.tokens[key]
	if !ok || !r.now().Before(t.expires.Add(-tokenRefreshMargin)) {
		return "", false
	}
	return t.token, true
}

// PullRequest reads the state of pull request number in repo ("owner/name"),
// without its files.
func (r *PullRequestReader) PullRequest(ctx context.Context, repo string, number int) (PullRequestInfo, error) {
	if number < 1 {
		return PullRequestInfo{}, fmt.Errorf("PullRequest: %q #%d is not a pull request", repo, number)
	}
	s, err := r.session(ctx, repo)
	if err != nil {
		return PullRequestInfo{}, fmt.Errorf("PullRequest: %w", err)
	}
	var pr pullRequestJSON
	if err := r.get(ctx, s.pullPath(number), s.token, &pr); err != nil {
		return PullRequestInfo{}, fmt.Errorf("PullRequest: %w", err)
	}
	return PullRequestInfo{
		Repo: pr.Base.Repo.FullName, Number: pr.Number, HTMLURL: pr.HTMLURL, State: pr.State, Merged: pr.Merged,
		MergeCommit: pr.MergeCommitSHA, MergedAt: pr.MergedAt, CreatedAt: pr.CreatedAt, Author: pr.User.Login, BaseRef: pr.Base.Ref,
	}, nil
}

// ChangedFiles reads the files pull request number changes, at most
// prFilePages pages of them.
func (r *PullRequestReader) ChangedFiles(ctx context.Context, repo string, number int) (ChangedFiles, error) {
	if number < 1 {
		return ChangedFiles{}, fmt.Errorf("ChangedFiles: %q #%d is not a pull request", repo, number)
	}
	s, err := r.session(ctx, repo)
	if err != nil {
		return ChangedFiles{}, fmt.Errorf("ChangedFiles: %w", err)
	}
	var out ChangedFiles
	for page := 1; page <= prFilePages; page++ {
		var files []prFileJSON
		if err := r.get(ctx, s.pullPath(number)+"/files?per_page="+strconv.Itoa(prFilesPerPage)+"&page="+strconv.Itoa(page), s.token, &files); err != nil {
			return ChangedFiles{}, fmt.Errorf("ChangedFiles: %w", err)
		}
		for _, f := range files {
			out.Names = append(out.Names, f.Filename)
			if f.PreviousFilename != "" {
				out.Names = append(out.Names, f.PreviousFilename)
			}
		}
		if len(files) < prFilesPerPage {
			out.Complete = true
			break
		}
	}
	return out, nil
}

// Open pull request listing bounds.
const (
	listPages   = 3
	listPerPage = 100
	maxBodyRead = 16 * 1024
)

// OpenCandidate is an open pull request as a listing shows it.
type OpenCandidate struct {
	Number   int
	HTMLURL  string
	BaseRepo string
	HeadRepo string
	HeadRef  string
	Body     string
	// CreatedAt is when it was opened.
	CreatedAt time.Time
}

type openPullJSON struct {
	Number    int       `json:"number"`
	CreatedAt time.Time `json:"created_at"`
	HTMLURL   string    `json:"html_url"`
	Body      string    `json:"body"`
	Head      struct {
		Ref  string `json:"ref"`
		Repo *struct {
			FullName string `json:"full_name"`
		} `json:"repo"`
	} `json:"head"`
	Base struct {
		Repo struct {
			FullName string `json:"full_name"`
		} `json:"repo"`
	} `json:"base"`
}

// OpenPullRequests lists the newest open pull requests of repo, at most
// listPages pages of listPerPage, with the head branch and body that carry a
// tag. Complete is false when more were left unread. It is GET
// /repos/{repo}/pulls, which needs only Pull requests: read, the permission the
// reader already has; the search API is not used.
func (r *PullRequestReader) OpenPullRequests(ctx context.Context, repo string) ([]OpenCandidate, bool, error) {
	s, err := r.session(ctx, repo)
	if err != nil {
		return nil, false, fmt.Errorf("OpenPullRequests: %w", err)
	}
	var out []OpenCandidate
	for page := 1; page <= listPages; page++ {
		var pulls []openPullJSON
		u := fmt.Sprintf("%s/pulls?state=open&sort=created&direction=desc&per_page=%d&page=%d", s.repoPath, listPerPage, page)
		if err := r.get(ctx, u, s.token, &pulls); err != nil {
			return nil, false, fmt.Errorf("OpenPullRequests: %w", err)
		}
		for _, p := range pulls {
			c := OpenCandidate{
				Number: p.Number, HTMLURL: p.HTMLURL, BaseRepo: p.Base.Repo.FullName, HeadRef: p.Head.Ref, Body: p.Body, CreatedAt: p.CreatedAt,
			}
			if p.Head.Repo != nil {
				c.HeadRepo = p.Head.Repo.FullName
			}
			if len(c.Body) > maxBodyRead {
				c.Body = c.Body[:maxBodyRead]
			}
			out = append(out, c)
		}
		if len(pulls) < listPerPage {
			return out, true, nil
		}
	}
	return out, false, nil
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
