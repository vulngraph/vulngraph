package asset

import (
	"context"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// ImageTagCandidates returns up to limit images whose commit-shaped tag has no
// current commit check by connectorID, for the GitHub collector to check.
func (s *Service) ImageTagCandidates(ctx context.Context, connectorID string, limit int) ([]ImageTagCandidate, error) {
	out, err := s.repo.ImageTagCandidates(ctx, connectorID, limit)
	if err != nil {
		return nil, fmt.Errorf("ImageTagCandidates: %w", err)
	}
	return out, nil
}

// ownerReasonUnread is the reason when the evidence behind it could not be
// read: saying nothing would leave a bare "unknown", and guessing would say
// more than was read.
const ownerReasonUnread = "why no repository is linked could not be read"

// ownerReasonOCI closes every reason: no collector reads an image's OCI
// source labels.
const ownerReasonOCI = "OCI source labels are not collected"

// lineageEvidence is what fillOwnerReasons read once for every image.
type lineageEvidence struct {
	coverage map[string]RepoImageCoverage // by GitHub connector
	checks   map[string][]Asset           // commit checks by image id
	liveRepo map[string]bool              // matched repositories still listed
}

// fillOwnerReasons says, for each image no repository is linked to, which
// evidence was looked for and how much of it was read, per GitHub connector. A
// failed read leaves ownerReasonUnread rather than failing the locations read.
func (s *Service) fillOwnerReasons(ctx context.Context, out *Locations) {
	var ids []string
	for _, im := range out.Images {
		if len(im.Owners) == 0 {
			ids = append(ids, im.ID)
		}
	}
	if len(ids) == 0 {
		return
	}
	ev, err := s.readLineageEvidence(ctx, ids)
	for i := range out.Images {
		im := &out.Images[i]
		if len(im.Owners) > 0 {
			continue
		}
		if err != nil {
			im.OwnerReason = ownerReasonUnread
			continue
		}
		im.OwnerReason = ownerReason(im.Tag, ev.checks[im.ID], ev.coverage, ev.liveRepo)
	}
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("Locations: image lineage evidence unreadable; owner reason unknown")
	}
}

func (s *Service) readLineageEvidence(ctx context.Context, imageIDs []string) (lineageEvidence, error) {
	cov, err := s.repo.RepoImageCoverage(ctx)
	if err != nil {
		return lineageEvidence{}, fmt.Errorf("repository coverage: %w", err)
	}
	rows, err := s.repo.ImageCommitChecks(ctx, imageIDs)
	if err != nil {
		return lineageEvidence{}, fmt.Errorf("commit checks: %w", err)
	}
	ev := lineageEvidence{coverage: cov, checks: map[string][]Asset{}, liveRepo: map[string]bool{}}
	var matched []string
	for _, r := range rows {
		ev.checks[r.Metadata["target_id"]] = append(ev.checks[r.Metadata["target_id"]], r)
		if r.Metadata[MetaImageCommitVerdict] == ImageCommitMatch && r.Metadata["repo"] != "" {
			matched = append(matched, r.Metadata["repo"])
		}
	}
	if len(matched) > 0 {
		live, err := s.repo.LiveIDs(ctx, slices.Compact(slices.Sorted(slices.Values(matched))))
		if err != nil {
			return lineageEvidence{}, fmt.Errorf("matched repositories: %w", err)
		}
		for _, id := range live {
			ev.liveRepo[id] = true
		}
	}
	return ev, nil
}

// ownerReason states every lineage path that was tried for an image and why
// none linked it, per GitHub connector: the repositories naming its path (with
// how many were not read) and its tag as a commit; then the OCI labels
// Vulngraph does not collect.
func ownerReason(tag string, checks []Asset, coverage map[string]RepoImageCoverage, liveRepo map[string]bool) string {
	byConnector := map[string]Asset{}
	matches := 0
	for _, c := range checks {
		byConnector[c.Metadata[MetaImageCommitConnector]] = c
		if c.Metadata[MetaImageCommitVerdict] == ImageCommitMatch {
			matches++
		}
	}
	connectors := make([]string, 0, len(coverage)+len(byConnector))
	for id := range coverage {
		connectors = append(connectors, id)
	}
	for id := range byConnector {
		if _, ok := coverage[id]; !ok {
			connectors = append(connectors, id)
		}
	}
	sort.Strings(connectors)

	var parts []string
	if len(connectors) == 0 {
		parts = append(parts, "no GitHub connector has read any repository", tagReason(tag, Asset{}, false, liveRepo))
	}
	for _, id := range connectors {
		check, checked := byConnector[id]
		parts = append(parts, fmt.Sprintf("GitHub connector %s: %s, and %s", shortID(id), pathReason(coverage[id]), tagReason(tag, check, checked, liveRepo)))
	}
	if matches > 1 {
		parts = append(parts, "more than one GitHub connector matched the tag, so nothing is linked")
	}
	return strings.Join(append(parts, ownerReasonOCI), "; ")
}

func shortID(id string) string {
	if id == "" {
		return "(unnamed)"
	}
	if len(id) > 8 {
		return id[:8]
	}
	return id
}

func pathReason(cov RepoImageCoverage) string {
	if cov.Read+cov.Partial+cov.Unread == 0 {
		return "none of its repositories' files have been read for the image paths they name"
	}
	reason := fmt.Sprintf("no workflow, compose file or other file naming this image path was found in the %d repositories it read", cov.Read)
	var unread []string
	if cov.Partial > 0 {
		unread = append(unread, fmt.Sprintf("%d read in part", cov.Partial))
	}
	if cov.Unread > 0 {
		unread = append(unread, fmt.Sprintf("%d not read", cov.Unread))
	}
	if len(unread) > 0 {
		reason += " (" + strings.Join(unread, ", ") + ")"
	}
	return reason
}

func tagReason(tag string, check Asset, checked bool, liveRepo map[string]bool) string {
	switch {
	case tag == "":
		return "the image has no tag to match to a commit"
	case !CommitShapedTag(tag):
		return fmt.Sprintf("tag %q is not a commit SHA", tag)
	case !checked:
		return fmt.Sprintf("tag %q looks like a commit SHA but has not been checked against its commits yet", tag)
	}
	repos, repo := check.Metadata[MetaImageCommitRepos], check.Metadata["repo"]
	switch check.Metadata[MetaImageCommitVerdict] {
	case ImageCommitNoMatch:
		return fmt.Sprintf("tag %q matches no commit on the default branch of the %s repositories its installation can read", tag, repos)
	case ImageCommitAmbiguous:
		return fmt.Sprintf("tag %q names more than one commit, or a commit outside its %s repositories, so it names none", tag, repos)
	case ImageCommitAfterPush:
		return fmt.Sprintf("tag %q matches a commit of %s made after the image was pushed, so it is not the image's source", tag, repo)
	case ImageCommitMatch:
		if !liveRepo[repo] {
			return fmt.Sprintf("tag %q is commit %s of %s, which is no longer in the GitHub inventory, so nothing is linked",
				tag, check.Metadata[MetaImageCommitSHA], repo)
		}
		return fmt.Sprintf("tag %q is commit %s of %s, the only one of its %s repositories; the link appears after the next correlation",
			tag, check.Metadata[MetaImageCommitSHA], repo, repos)
	}
	return fmt.Sprintf("tag %q was checked against commits, but the result is unreadable", tag)
}
