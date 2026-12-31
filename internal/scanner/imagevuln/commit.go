package imagevuln

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/intel/osv"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

const commitUnknownLabel = "__image_ref__"

func imageCommit(root fs.FS, ref string) (string, string) {
	if sourced, ok := root.(ImageSourced); ok && sourced.ManifestAnnotation(annotationRevision) {
		rev := strings.ToLower(strings.TrimSpace(sourced.ImageAnnotations()[annotationRevision]))
		if osv.ValidCommit(rev) {
			return rev, "oci_revision"
		}
	}
	_, tag := asset.ImageTag(ref)
	if sha, ok := asset.CommitPrefix(strings.ToLower(tag)); ok && len(sha) == 40 && osv.ValidCommit(sha) {
		return strings.ToLower(sha), "image_tag"
	}
	return "", ""
}

func imageCommitFinding(imgID, ref, commit, source string, v Vuln, now time.Time) finding.Finding {
	meta := maps.Clone(v.AdvisoryMeta)
	if meta == nil {
		meta = map[string]string{}
	}
	meta["origin"], meta["image_ref"], meta["commit"], meta["commit_source"] = "image_commit", ref, commit, source
	meta["advisory"] = v.Advisory
	remediation := "Rebuild the image from a patched commit or release."
	if v.SourceRepo != "" {
		meta["source_repo"] = v.SourceRepo
		remediation = fmt.Sprintf("Rebuild the image from a patched commit or release of %s.", v.SourceRepo)
	}
	if v.FixedCommit != "" {
		meta["fixed_commit"] = v.FixedCommit
		remediation += " Advisory fixed commit: " + v.FixedCommit[:min(12, len(v.FixedCommit))] + "."
	}
	if strings.HasPrefix(v.CheckID, "MAL-") {
		remediation = "Rebuild without the malicious code immediately. Investigate whether running workloads executed it, audit outbound activity, and rotate credentials that may have been exposed."
		if v.CVE != "" {
			meta["cve"] = v.CVE
		}
	}
	title := strings.ReplaceAll(v.Title, commitUnknownLabel, ref)
	description := strings.ReplaceAll(v.Description, commitUnknownLabel, ref)
	return finding.Finding{
		ID: dbutil.DeterministicID(v.CheckID, imgID), Source: "supply_chain", Type: "vulnerable_dependency",
		Severity: v.Severity, Title: title, Description: description, Remediation: remediation,
		ResourceType: "container_image", ResourceID: imgID, ResourceName: ref, Region: "global",
		CheckID: v.CheckID, DetectedAt: now, Metadata: meta,
	}
}

// scanCommit only marks a clean, complete query authoritative for reconciliation.
func (s *Scanner) scanCommit(ctx context.Context, root fs.FS, ref, digest string, res *Result) error {
	cq, ok := s.vulns.(CommitVulnQuerier)
	if !ok {
		return nil
	}
	commit, source := imageCommit(root, ref)
	if commit == "" {
		return nil
	}
	matches, err := cq.VulnsForCommits(ctx, []string{commit})
	if err != nil {
		return fmt.Errorf("ScanImage: query commit for %s: %w", digest, err)
	}
	res.CommitScanned = true
	res.ScannedCommit = commit
	for _, v := range matches[commit] {
		res.Findings = append(res.Findings, imageCommitFinding(imageAssetID(digest), ref, commit, source, v, time.Now()))
	}
	return nil
}
