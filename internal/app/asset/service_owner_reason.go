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

// ConnectorNames returns each connector's display name by id, so a reason names
// the connector a person configured rather than its id.
type ConnectorNames func(ctx context.Context) (map[string]string, error)

// WithConnectorNames wires the connector names the owner reason uses. Without
// it, or when the read fails, a connector is named by its short id.
func (s *Service) WithConnectorNames(fn ConnectorNames) *Service {
	s.connectorNames = fn
	return s
}

// lineageEvidence is what fillOwnerReasons read once for every image.
type lineageEvidence struct {
	coverage map[string]RepoImageCoverage // by GitHub connector
	checks   map[string][]Asset           // commit checks by image id
	liveRepo map[string]bool              // matched or named repositories still listed
	sources  map[string]Asset             // OCI source rows by image id
	scanned  map[string]bool              // images a scan has read
	names    map[string]string            // connector display names by id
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
		im.OwnerReason = ownerReason(im.Tag, ev.checks[im.ID], ev) + "; " + sourceReason(im.ID, ev)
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
	sources, scanned, err := s.repo.ImageSourceReads(ctx, imageIDs)
	if err != nil {
		return lineageEvidence{}, fmt.Errorf("image sources: %w", err)
	}
	ev := lineageEvidence{coverage: cov, checks: map[string][]Asset{}, liveRepo: map[string]bool{}, sources: sources, scanned: scanned}
	if s.connectorNames != nil {
		// A name is a courtesy: an unread one falls back to the id.
		if names, err := s.connectorNames(ctx); err == nil {
			ev.names = names
		} else {
			log.FromContext(ctx).Warn().Err(err).Msg("Locations: connector names unreadable; reasons name connectors by id")
		}
	}
	var matched []string
	for _, r := range rows {
		ev.checks[r.Metadata["target_id"]] = append(ev.checks[r.Metadata["target_id"]], r)
		if r.Metadata[MetaImageCommitVerdict] == ImageCommitMatch && r.Metadata["repo"] != "" {
			matched = append(matched, r.Metadata["repo"])
		}
	}
	for _, src := range sources {
		if repo := src.Metadata["repo"]; repo != "" {
			matched = append(matched, repo)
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
// how many were not read) and its tag as a commit; sourceReason adds the
// image's OCI source label. A connector's match that another connector
// contradicts (a second match, or an ambiguous tag) says it linked nothing.
func ownerReason(tag string, checks []Asset, ev lineageEvidence) string {
	byConnector := map[string]Asset{}
	matches, ambiguous := 0, false
	for _, c := range checks {
		byConnector[c.Metadata[MetaImageCommitConnector]] = c
		switch c.Metadata[MetaImageCommitVerdict] {
		case ImageCommitMatch:
			matches++
		case ImageCommitAmbiguous:
			ambiguous = true
		}
	}
	blocked := ""
	switch {
	case matches > 1:
		blocked = "another GitHub connector also matched the tag"
	case ambiguous:
		blocked = "another GitHub connector found the tag ambiguous"
	}
	connectors := make([]string, 0, len(ev.coverage)+len(byConnector))
	for id := range ev.coverage {
		connectors = append(connectors, id)
	}
	for id := range byConnector {
		if _, ok := ev.coverage[id]; !ok {
			connectors = append(connectors, id)
		}
	}
	sort.Strings(connectors)

	var parts []string
	if len(connectors) == 0 {
		parts = append(parts, "no GitHub connector has read any repository", tagReason(tag, Asset{}, false, ev.liveRepo, ""))
	}
	for _, id := range connectors {
		check, checked := byConnector[id]
		parts = append(parts, fmt.Sprintf("GitHub connector %s: %s, and %s", connectorLabel(id, ev.names),
			pathReason(ev.coverage[id]), tagReason(tag, check, checked, ev.liveRepo, blocked)))
	}
	return strings.Join(parts, "; ")
}

// sourceReason says what the image's OCI source label named, or why it was not
// read: an image never scanned has labels nobody has looked at.
func sourceReason(imageID string, ev lineageEvidence) string {
	src, ok := ev.sources[imageID]
	switch repo := src.Metadata["repo"]; {
	case ok && repo != "" && !ev.liveRepo[repo]:
		return fmt.Sprintf("its OCI source %s names %s (unverified), which is not in the GitHub inventory", ociSourceWord(src), repo)
	case ok && repo != "":
		return fmt.Sprintf("its OCI source %s names %s%s, unverified: whoever built the image sets it, and a label can be the base image's, so it links nothing until a commit check of the image's tag confirms that repository",
			ociSourceWord(src), repo, ociRevisionWords(src))
	case ev.scanned[imageID]:
		return "its OCI source label (org.opencontainers.image.source) names no GitHub repository"
	}
	return "its OCI source label has not been read: the image has not been scanned"
}

func ociSourceWord(src Asset) string {
	if src.Metadata[MetaImageSourceOrigin] == ImageSourceAnnotation {
		return "annotation"
	}
	return "label"
}

func ociRevisionWords(src Asset) string {
	if c := src.Metadata[MetaImageSourceCommit]; c != "" {
		return " at commit " + c[:min(len(c), 12)]
	}
	return ""
}

// connectorLabel names a connector by its configured name, or by its short id
// when the name is unknown.
func connectorLabel(id string, names map[string]string) string {
	if name := names[id]; name != "" {
		return fmt.Sprintf("%q", name)
	}
	switch {
	case id == "":
		return "(unnamed)"
	case len(id) > 8:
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

// tagReason says what one connector's commit check found. blocked, when set,
// is why a match of this connector links nothing.
func tagReason(tag string, check Asset, checked bool, liveRepo map[string]bool, blocked string) string {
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
		if blocked != "" {
			return fmt.Sprintf("tag %q is commit %s of %s, but %s, so nothing is linked",
				tag, check.Metadata[MetaImageCommitSHA], repo, blocked)
		}
		return fmt.Sprintf("tag %q is commit %s of %s, the only one of its %s repositories; the link appears after the next correlation",
			tag, check.Metadata[MetaImageCommitSHA], repo, repos)
	}
	return fmt.Sprintf("tag %q was checked against commits, but the result is unreadable", tag)
}
