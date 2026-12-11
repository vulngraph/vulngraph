package imagevuln

import (
	"fmt"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/scanner/contentscan"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

// ContentSource is the finding source for secrets and known-malware files
// found inside an image.
const ContentSource = "image_content"

// contentCoverageCheckID names the image-level finding that says the content
// scan did not reach every file.
const contentCoverageCheckID = "image-content-scan-incomplete"

// ContentInventory is implemented by an image view that searched the image's
// files while reading them. ok is false when no content scan ran.
type ContentInventory interface {
	ContentScan() (res contentscan.Result, ok bool)
}

// ContentCoverageFindingID is the id of an image's content-coverage finding.
func ContentCoverageFindingID(digest string) string {
	return dbutil.DeterministicID(contentCoverageCheckID, imageAssetID(digest))
}

// contentOf is the view's content scan, ok false when none ran.
func contentOf(root any) (contentscan.Result, bool) {
	if c, ok := root.(ContentInventory); ok {
		return c.ContentScan()
	}
	return contentscan.Result{}, false
}

// contentFindings turns a content scan into findings: one per secret or
// malware hit (never holding the secret, only its fingerprint and location),
// and an image-level coverage finding when the scan stopped at a bound, so
// an image with no hit is not read as holding none.
func contentFindings(imgID, ref string, res contentscan.Result, now time.Time) []finding.Finding {
	var out []finding.Finding
	for _, h := range res.Hits {
		sev, typ := finding.SeverityHigh, "secret"
		desc := fmt.Sprintf("%s found in %s at line %d of image %s. The value is not stored; its fingerprint is %s "+
			"(the first 16 hex characters of its SHA-256).", h.Title, h.Path, h.Line, ref, h.Fingerprint)
		remediation := "Rotate the credential now: anyone who can pull the image can read it. Then rebuild the image " +
			"without it and pass the credential at run time (a secret store or a mounted secret)."
		if h.Kind == contentscan.KindMalware {
			sev, typ = finding.SeverityCritical, "malware"
			desc = fmt.Sprintf("%s: the SHA-256 of %s in image %s (%s) is on the configured malware list.", h.Title, h.Path, ref, h.Fingerprint)
			remediation = "Stop running the image, find how the file got into the build, and rebuild from a trusted base."
		}
		if h.Removed {
			desc += " A later layer deletes or replaces the file, so a running container does not see it, but the " +
				"earlier layer still holds it: deleting a file in a later build step does not take it out of the image."
			remediation += " Deleting the file in a later step is not enough: rebuild without it (a build secret or a " +
				"multi-stage build)."
		}
		out = append(out, finding.Finding{
			ID:           dbutil.DeterministicID(ContentSource, imgID, h.Rule, h.Path, h.Fingerprint),
			Source:       ContentSource,
			Type:         typ,
			Severity:     sev,
			Title:        fmt.Sprintf("%s in image file %s", h.Title, h.Path),
			Description:  desc,
			Remediation:  remediation,
			ResourceType: "container_image",
			ResourceID:   imgID,
			ResourceName: ref,
			Region:       "global",
			CheckID:      "image-content-" + h.Rule,
			DetectedAt:   now,
			Metadata:     hitMetadata(ref, h),
		})
	}
	if !res.Complete {
		out = append(out, finding.Finding{
			ID:       dbutil.DeterministicID(contentCoverageCheckID, imgID),
			Source:   ContentSource,
			Type:     "coverage",
			Severity: finding.SeverityLow,
			Title:    fmt.Sprintf("The secret and malware scan of %s is incomplete", ref),
			Description: "The image's files were not all searched for secrets and known-malware hashes, so a " +
				"missing finding is not evidence the image holds none.\n\nReason: " + res.Reason,
			Remediation:  "Shrink the image, or scan it with a tool without these limits.",
			ResourceType: "container_image",
			ResourceID:   imgID,
			ResourceName: ref,
			Region:       "global",
			CheckID:      contentCoverageCheckID,
			DetectedAt:   now,
			Metadata:     map[string]string{"image_ref": ref, "content_gap_reason": res.Reason},
		})
	}
	return out
}

func hitMetadata(ref string, h contentscan.Hit) map[string]string {
	m := map[string]string{
		"image_ref": ref, "path": h.Path, "line": fmt.Sprint(h.Line), "fingerprint": h.Fingerprint, "rule": h.Rule,
	}
	if h.Removed {
		m["removed_by_later_layer"] = "true"
	}
	return m
}
