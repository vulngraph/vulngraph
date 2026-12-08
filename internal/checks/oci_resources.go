package checks

import (
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

func ociComputeStorageChecks() []Check {
	const cmkRemediation = "Create a key in OCI Vault and assign it to the resource (for a volume or file system, change the encryption key; for a bucket, update the bucket's encryption key)."
	return []Check{
		Check{
			ID: "oci-instance-legacy-imds", Title: "Compute instance still serves the legacy metadata endpoint",
			Description: "The instance leaves the IMDSv1 metadata endpoint enabled (CIS OCI 3.1). Any request-forgery flaw in a workload can then read instance metadata without a session header.",
			Remediation: "Disable legacy IMDS endpoints on the instance (Edit instance, Instance options) after confirming that agents use IMDSv2.",
			Type:        "misconfiguration", Severity: finding.SeverityMedium, Provider: asset.ProviderOCI, AssetType: "oci_instance",
			Violates: func(a asset.Asset) bool { return a.Metadata["legacy_imds_disabled"] == "false" },
		},
		Check{
			ID: "oci-instance-secure-boot-disabled", Title: "Compute instance has Secure Boot disabled",
			Description: "The instance's platform configuration reports Secure Boot off (CIS OCI 3.2). Instances whose shape has no platform configuration are not evaluated.",
			Remediation: "Enable Secure Boot in the instance's shielded-instance settings; the instance restarts to apply it.",
			Type:        "misconfiguration", Severity: finding.SeverityLow, Provider: asset.ProviderOCI, AssetType: "oci_instance",
			Violates: func(a asset.Asset) bool { return a.Metadata["secure_boot_enabled"] == "false" },
		},
		Check{
			ID: "oci-instance-no-in-transit-encryption", Title: "Compute instance does not encrypt block volume traffic in transit",
			Description: "In-transit encryption between the instance and its paravirtualized block volumes is off (CIS OCI 3.3).",
			Remediation: "Enable in-transit encryption in the instance's launch options. It can be changed only by recreating the attachments or the instance, depending on shape.",
			Type:        "misconfiguration", Severity: finding.SeverityLow, Provider: asset.ProviderOCI, AssetType: "oci_instance",
			Violates: func(a asset.Asset) bool { return a.Metadata["in_transit_encryption_enabled"] == "false" },
		},
		Check{
			ID: "oci-bucket-no-cmk", Title: "Object Storage bucket is not encrypted with a customer-managed key",
			Description: "The bucket uses an Oracle-managed key (CIS OCI 5.1.2). A customer-managed key lets the tenancy rotate, disable and audit use of the key.",
			Remediation: cmkRemediation,
			Type:        "hygiene", Severity: finding.SeverityInfo, Provider: asset.ProviderOCI, AssetType: "oci_bucket",
			Violates: func(a asset.Asset) bool { return a.Metadata["kms_key_configured"] == "false" },
		},
		Check{
			ID: "oci-bucket-versioning-disabled", Title: "Object Storage bucket does not keep object versions",
			Description: "Versioning is Disabled or Suspended on the bucket (CIS OCI 5.1.3), so an overwrite or delete cannot be undone.",
			Remediation: "Enable versioning on the bucket (Edit bucket, Enable versioning).",
			Type:        "hygiene", Severity: finding.SeverityLow, Provider: asset.ProviderOCI, AssetType: "oci_bucket",
			Violates: func(a asset.Asset) bool {
				v := a.Metadata["versioning"]
				return v == "Disabled" || v == "Suspended"
			},
		},
		Check{
			ID: "oci-block-volume-no-cmk", Title: "Block volume is not encrypted with a customer-managed key",
			Description: "The block volume uses an Oracle-managed key (CIS OCI 5.2.1).",
			Remediation: cmkRemediation,
			Type:        "hygiene", Severity: finding.SeverityInfo, Provider: asset.ProviderOCI, AssetType: "oci_block_volume",
			Violates: func(a asset.Asset) bool { return a.Metadata["cmk_encrypted"] == "false" },
		},
		Check{
			ID: "oci-boot-volume-no-cmk", Title: "Boot volume is not encrypted with a customer-managed key",
			Description: "The boot volume uses an Oracle-managed key (CIS OCI 5.2.2).",
			Remediation: cmkRemediation,
			Type:        "hygiene", Severity: finding.SeverityInfo, Provider: asset.ProviderOCI, AssetType: "oci_boot_volume",
			Violates: func(a asset.Asset) bool { return a.Metadata["cmk_encrypted"] == "false" },
		},
		Check{
			ID: "oci-file-system-no-cmk", Title: "File system is not encrypted with a customer-managed key",
			Description: "The file system uses an Oracle-managed key (CIS OCI 5.3.1).",
			Remediation: cmkRemediation,
			Type:        "hygiene", Severity: finding.SeverityInfo, Provider: asset.ProviderOCI, AssetType: "oci_file_system",
			Violates: func(a asset.Asset) bool { return a.Metadata["cmk_encrypted"] == "false" },
		},
		Check{
			ID: "oci-no-non-root-compartment", Title: "Tenancy has no compartment besides the root",
			Description: "Every resource lives in the root compartment because the tenancy has no other active compartment (CIS OCI 6.1), so access cannot be scoped by compartment.",
			Remediation: "Create compartments for the workloads and move resources into them, then scope policies to those compartments.",
			Type:        "hygiene", Severity: finding.SeverityLow, Provider: asset.ProviderOCI, AssetType: ociTenancyType,
			Violates: func(a asset.Asset) bool {
				n, ok := ociNumber(a, "non_root_compartment_count")
				return ok && n == 0
			},
		},
		Check{
			ID: "oci-resources-in-root-compartment", Title: "Resources exist in the root compartment",
			Description: "The root compartment holds buckets, instances, clusters, volumes, file systems, subnets, security lists, security groups or keys (CIS OCI 6.2). Only those resource families are counted; others are not enumerated.",
			Remediation: "Move the resources into dedicated compartments and keep the root compartment for policies and compartment structure.",
			Type:        "hygiene", Severity: finding.SeverityLow, Provider: asset.ProviderOCI, AssetType: ociTenancyType,
			Violates: func(a asset.Asset) bool {
				n, ok := ociNumber(a, "root_compartment_resource_count")
				return ok && n > 0
			},
			EvidenceFor: func(a asset.Asset) map[string]string {
				return map[string]string{"resources": a.Metadata["root_compartment_resource_count"]}
			},
		},
	}
}
