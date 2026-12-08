package checks

import (
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// OCI posture checks, mapped to the CIS Oracle Cloud Infrastructure
// Foundations Benchmark in internal/checks/benchmarks/cis_oci_foundations_*.yaml.
// Each reads metadata the OCI collector (internal/collect/oci) writes only from
// a successful read, so an absent key means unknown and never a violation.

const (
	ociTenancyType = "oci_tenancy"
	ociUserType    = "oci_user"
)

// ociCredentialMaxAgeDays is the rotation window CIS asks of user credentials.
const ociCredentialMaxAgeDays = 90

// ociMinPasswordLength is the shortest password CIS accepts in the IAM policy.
const ociMinPasswordLength = 14

func ociChecks() []Check {
	checks := []Check{ociBucketPublicRead}
	checks = append(checks, ociIdentityChecks()...)
	checks = append(checks, ociNetworkChecks()...)
	checks = append(checks, ociComputeStorageChecks()...)
	checks = append(checks, ociMonitoringChecks()...)
	return checks
}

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
