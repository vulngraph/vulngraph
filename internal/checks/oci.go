package checks

import (
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

var ociBucketPublicRead = Check{
	ID: "oci-bucket-public-read", Title: "Object Storage bucket permits anonymous reads",
	Description: "ObjectRead allows anonymous listing and reading. ObjectReadWithoutList allows anonymous reads of objects whose names are known.",
	Remediation: "Review whether public access is intended. Set the bucket visibility to NoPublicAccess for private data.",
	Type:        "exposure", Severity: finding.SeverityHigh, Provider: asset.ProviderOCI, AssetType: "oci_bucket",
	Violates: func(a asset.Asset) bool {
		mode := a.Metadata["public_access_type"]
		return mode == "ObjectRead" || mode == "ObjectReadWithoutList"
	},
}
