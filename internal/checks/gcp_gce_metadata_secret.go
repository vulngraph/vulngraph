package checks

import (
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

var gcpGCEMetadataSecret = Check{
	ID:          "gcp-gce-metadata-secret",
	Title:       "Compute Engine instance metadata contains a credential",
	Description: "A metadata value of this instance, usually its startup script, holds a recognisable credential (cloud key, token or private key). Instance metadata is readable by anyone with compute.instances.get and by every process on the VM through the metadata server.",
	Remediation: "Move the credential to Secret Manager and fetch it at boot with the instance's service account, then rotate the exposed value. Remove it from the metadata item: `gcloud compute instances remove-metadata INSTANCE --keys=KEY`.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityHigh,
	Provider:    asset.ProviderGCP,
	AssetType:   "gce_instance",
	Violates:    func(a asset.Asset) bool { return a.Metadata["metadata_secrets"] != "" },
	EvidenceFor: func(a asset.Asset) map[string]string {
		return map[string]string{"credentials": a.Metadata["metadata_secrets"]}
	},
}
