package codefix

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/agentwork"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// Discovery limits (ADR 108).
const (
	// MaxDiscoverTags bounds the outstanding tags one run reads.
	MaxDiscoverTags = 200
	// MaxDiscoverRepos bounds the repos one run lists pull requests of.
	MaxDiscoverRepos = 20
	// RefusedRetry is how long a tag whose pull request was refused is left
	// alone before it is looked at again.
	RefusedRetry = time.Hour
	// maxBodyScan bounds the pull request body read for a trailer.
	maxBodyScan = 16 * 1024
	// discoveredBy is the linked-by of a link made from a tag.
	discoveredBy = "auto-discovery"
)

// Candidate is an open pull request as a listing shows it: enough to see
// whether it carries a tag, never enough to link it.
type Candidate struct {
	Number  int
	HTMLURL string
	// BaseRepo and HeadRepo are the full names of the repos the pull request is
	// into and from: a fork's pull request has a different head repo.
	BaseRepo string
	HeadRepo string
	HeadRef  string
	Body     string
	// CreatedAt is when it was opened.
	CreatedAt time.Time
}

// CredentialState is what a credential is now, for a tag issued to it.
type CredentialState struct {
	// Admin: its scope is admin.
	Admin bool
	// AllowsLink: its tool allowlist, if any, includes link_pull_request.
	AllowsLink bool
	// AccountScoped: it is limited to some accounts, which a code fix is not
	// available to (a repo belongs to no account), whenever the limit was set.
	AccountScoped bool
}

// OpenPullRequests is what the reader adds for discovery: the newest open pull
// requests of a repo, a bounded number of them. Complete is false when more
// exist than were read.
type OpenPullRequests struct {
	List     []Candidate
	Complete bool
}

// DiscoverResult counts what one discovery run did.
type DiscoverResult struct {
	Repos, Matched, Linked, Refused, Ambiguous, Unread int
}

// carries reports whether a pull request is the one a tag was issued for: from
// a branch of the same repo (a fork's pull request is anyone's), opened no
// earlier than the tag (an older one edited to add the trailer is not it), and
// named as the tag suggested. A tag for a proposal is matched by that exact
// branch alone: a trailer is text anyone who can read the pull request can copy.
// It is a match, not a vouching.
func (t Tag) carries(c Candidate) bool {
	if !strings.EqualFold(c.HeadRepo, t.Repo) || !strings.EqualFold(c.BaseRepo, t.Repo) {
		return false
	}
	if c.CreatedAt.IsZero() || c.CreatedAt.Before(t.CreatedAt) {
		return false
	}
	if c.HeadRef == t.Branch {
		return true
	}
	return t.ProposalID == "" && hasTrailer(c.Body, t.Token)
}

// hasTrailer reports whether body has a "Vulngraph-Fix: <token>" line.
func hasTrailer(body, token string) bool {
	if len(body) > maxBodyScan {
		body = body[:maxBodyScan]
	}
	for _, line := range strings.Split(body, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), TrailerKey)
		if ok && strings.TrimSpace(rest) == token {
			return true
		}
	}
	return false
}

// Discover finds the pull requests agents opened for their tags and links them
// through linkPR, the checks link_pull_request makes: nothing a tag says is
// believed beyond where to look. Only repos with an outstanding tag are listed,
// at most MaxDiscoverRepos of them and three pages of open pull requests each,
// the longest unscanned first. A pull request that is refused leaves its tag to
// be looked at again after RefusedRetry; one that is linked uses the tag up.
func (s *Service) Discover(ctx context.Context) (DiscoverResult, error) {
	var res DiscoverResult
	now := s.now()
	tags, err := s.store.OutstandingTags(ctx, now, now.Add(-RefusedRetry), MaxDiscoverTags)
	if err != nil {
		return res, fmt.Errorf("Discover: %w", err)
	}
	byRepo := map[string][]Tag{}
	var order []string
	for _, t := range tags {
		key := strings.ToLower(t.Repo)
		if _, seen := byRepo[key]; !seen {
			if len(order) == MaxDiscoverRepos {
				continue
			}
			order = append(order, key)
		}
		byRepo[key] = append(byRepo[key], t)
	}
	for _, key := range order {
		if err := ctx.Err(); err != nil {
			return res, fmt.Errorf("Discover: %w", err)
		}
		repoTags := byRepo[key]
		res.Repos++
		// Stamped before the listing is read, so a repo that cannot be listed goes to
		// the back of the queue and cannot starve the ones that can.
		s.markScanned(ctx, repoTags, now)
		open, err := s.prs.OpenPullRequests(ctx, repoTags[0].Repo)
		if err != nil {
			res.Unread++
			log.FromContext(ctx).Warn().Err(err).Str("repo", repoTags[0].Repo).Msg("codefix: open pull requests unreadable")
			continue
		}
		if !open.Complete {
			log.FromContext(ctx).Warn().Str("repo", repoTags[0].Repo).Msg("codefix: more open pull requests than were listed; a tagged one may not have been seen")
		}
		for _, t := range repoTags {
			var found []Candidate
			for _, c := range open.List {
				if t.carries(c) {
					found = append(found, c)
				}
			}
			switch len(found) {
			case 0:
			case 1:
				res.Matched++
				s.linkTagged(ctx, t, found[0], now, &res)
			default:
				// Two pull requests claim one tag: which is the agent's is not for
				// Vulngraph to guess. link_pull_request still names the right one.
				res.Matched++
				res.Ambiguous++
				log.FromContext(ctx).Warn().Str("repo", t.Repo).Str("finding_id", t.FindingID).Int("pull_requests", len(found)).
					Msg("codefix: more than one open pull request carries the same tag; none is linked")
				if err := s.store.RefuseTag(ctx, t.ID, now); err != nil {
					log.FromContext(ctx).Warn().Err(err).Msg("codefix: refusal not recorded")
				}
			}
		}
	}
	return res, nil
}

func (s *Service) markScanned(ctx context.Context, tags []Tag, now time.Time) {
	ids := make([]string, len(tags))
	for i, t := range tags {
		ids[i] = t.ID
	}
	if err := s.store.ScanTags(ctx, ids, now); err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("codefix: tag scan not recorded")
	}
}

// linkTagged links one found pull request for its tag, or leaves the tag.
func (s *Service) linkTagged(ctx context.Context, t Tag, c Candidate, now time.Time, res *DiscoverResult) {
	lg := log.FromContext(ctx).With().Str("repo", t.Repo).Int("pr", c.Number).Str("finding_id", t.FindingID).Logger()
	ref, err := ParsePRURL(c.HTMLURL)
	if err == nil {
		err = s.checkIssuer(ctx, t)
	}
	if err == nil {
		err = s.checkAgent(ctx, t)
	}
	var prop *agentwork.Proposal
	if err == nil && t.ProposalID != "" {
		p, perr := s.proposals.Get(ctx, t.ProposalID)
		if perr != nil {
			err = fmt.Errorf("proposal %s: %w", t.ProposalID, ErrUnreadable)
		} else {
			prop = &p
		}
	}
	if err == nil {
		_, err = s.linkPR(ctx, linkInput{ref: ref, findingID: t.FindingID, prop: prop, agent: t.Agent, linkedBy: discoveredBy, tag: &t})
	}
	switch {
	case err == nil:
		res.Linked++
		if cerr := s.store.ConsumeTag(ctx, t.ID, now); cerr != nil {
			lg.Warn().Err(cerr).Msg("codefix: tag not marked used; the link is already made, so a repeat finds it again")
		}
	case errors.Is(err, ErrRefused):
		res.Refused++
		lg.Debug().Err(err).Msg("codefix: a tagged pull request was not linked")
		if rerr := s.store.RefuseTag(ctx, t.ID, now); rerr != nil {
			lg.Warn().Err(rerr).Msg("codefix: refusal not recorded")
		}
	default:
		res.Unread++
		lg.Warn().Err(err).Msg("codefix: a tagged pull request could not be checked")
	}
}

// checkIssuer holds a tag to the admin it was issued under still being an
// enabled admin with the authority they had, as an approval is.
func (s *Service) checkIssuer(ctx context.Context, t Tag) error {
	if s.approvers == nil {
		return refuse("issuer lookup is not configured, so a tag cannot be checked")
	}
	u, err := s.approvers.GetUserByID(ctx, t.IssuedBy)
	switch {
	case err != nil:
		return refuse("the admin the tag was issued to cannot be found")
	case u.DisabledAt != nil:
		return refuse("the admin the tag was issued to is disabled")
	case u.Role != auth.RoleAdmin:
		return refuse("the user the tag was issued to is no longer an admin")
	case u.AuthorityVersion != t.IssuerAuthority:
		return refuse("the admin's authority changed since the tag was issued")
	}
	return nil
}

// checkAgent holds a tag to the credential it was issued to still being a live,
// admin credential that may call link_pull_request: revoking it, letting it
// expire, narrowing it or demoting it ends what its tags can do.
func (s *Service) checkAgent(ctx context.Context, t Tag) error {
	c, err := s.store.Credential(ctx, t.Agent)
	switch {
	case errors.Is(err, ErrNotFound):
		return refuse("the credential the tag was issued to is gone, revoked, expired or disabled")
	case err != nil:
		return fmt.Errorf("credential %s: %w", t.Agent, ErrUnreadable)
	case !c.Admin:
		return refuse("the credential the tag was issued to is no longer an admin credential")
	case c.AccountScoped:
		return refuse("the credential the tag was issued to is now limited to some accounts, which a code fix is not available to")
	case !c.AllowsLink:
		return refuse("the credential the tag was issued to may no longer call %s", LinkTool)
	}
	return nil
}
