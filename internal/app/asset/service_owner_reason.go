package asset

import (
	"context"
	"fmt"
	"strings"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// ImageTagCandidates returns up to limit images whose commit-shaped tag has no
// current commit check, for the GitHub collector to check.
func (s *Service) ImageTagCandidates(ctx context.Context, limit int) ([]ImageTagCandidate, error) {
	out, err := s.repo.ImageTagCandidates(ctx, limit)
	if err != nil {
		return nil, fmt.Errorf("ImageTagCandidates: %w", err)
	}
	return out, nil
}

// ownerReasonUnread is the reason when the evidence behind it could not be
// read: saying nothing would leave a bare "unknown", and guessing would say
// more than was read.
const ownerReasonUnread = "why no repository is linked could not be read"

// fillOwnerReasons says, for each image no repository is linked to, which
// evidence was looked for and how much of it was read. A failed read leaves
// ownerReasonUnread rather than failing the locations read.
func (s *Service) fillOwnerReasons(ctx context.Context, out *Locations) {
	var ids []string
	for _, im := range out.Images {
		if len(im.Owners) == 0 {
			ids = append(ids, ImageCommitID(im.ID))
		}
	}
	if len(ids) == 0 {
		return
	}
	cov, covErr := s.repo.RepoImageCoverage(ctx)
	rows, rowsErr := s.repo.ByIDs(ctx, ids)
	if covErr != nil || rowsErr != nil {
		log.FromContext(ctx).Warn().AnErr("coverage", covErr).AnErr("commit_checks", rowsErr).
			Msg("Locations: image lineage evidence unreadable; owner reason unknown")
		for i := range out.Images {
			if len(out.Images[i].Owners) == 0 {
				out.Images[i].OwnerReason = ownerReasonUnread
			}
		}
		return
	}
	checks := make(map[string]Asset, len(rows))
	for _, r := range rows {
		if r.Type == TypeDeclaredImageCommit {
			checks[r.ID] = r
		}
	}
	for i := range out.Images {
		im := &out.Images[i]
		if len(im.Owners) == 0 {
			check, ok := checks[ImageCommitID(im.ID)]
			im.OwnerReason = ownerReason(im.Tag, check, ok, cov)
		}
	}
}

// ownerReason states every lineage path that was tried for an image and why
// none linked it: the repositories naming its path (with how many were not
// read), its tag as a commit, and the OCI labels Vulngraph does not collect.
func ownerReason(tag string, check Asset, checked bool, cov RepoImageCoverage) string {
	parts := []string{pathReason(cov), tagReason(tag, check, checked), "OCI source labels are not collected"}
	return strings.Join(parts, "; ")
}

func pathReason(cov RepoImageCoverage) string {
	if cov.Read+cov.Partial+cov.Unread == 0 {
		return "no repository's files have been read for the image paths they name"
	}
	reason := fmt.Sprintf("no workflow, compose file or other file naming this image path was found in the %d repositories read", cov.Read)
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

func tagReason(tag string, check Asset, checked bool) string {
	switch {
	case tag == "":
		return "the image has no tag to match to a commit"
	case !CommitShapedTag(tag):
		return fmt.Sprintf("tag %q is not a commit SHA", tag)
	case !checked:
		return fmt.Sprintf("tag %q looks like a commit SHA but has not been checked against commits yet", tag)
	}
	repos := check.Metadata[MetaImageCommitRepos]
	switch check.Metadata[MetaImageCommitVerdict] {
	case ImageCommitNoMatch:
		return fmt.Sprintf("tag %q matches no commit on the default branch of the %s repositories the GitHub App can read", tag, repos)
	case ImageCommitAmbiguous:
		return fmt.Sprintf("tag %q matches commits in more than one repository, so it names none", tag)
	case ImageCommitAfterPush:
		return fmt.Sprintf("tag %q matches a commit of %s made after the image was pushed, so it is not the image's source",
			tag, check.Metadata["repo"])
	case ImageCommitMatch:
		return fmt.Sprintf("tag %q is commit %s of %s; the link appears after the next correlation",
			tag, check.Metadata[MetaImageCommitSHA], check.Metadata["repo"])
	}
	return fmt.Sprintf("tag %q was checked against commits, but the result is unreadable", tag)
}
