package checks

import (
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// The disk scan's file walk (opt-in, ADR 096 amendment) stamps a VM with the
// secrets and known-malware hashes it found in the disk's files. The keys are
// absent when the files were not read, and empty when they were read and clean.

const (
	diskSecretDescription = "The agentless disk scan found a recognisable credential (cloud key pair, token or private key) in a file on this VM's disk. Anyone who can read the disk, a snapshot of it, or the file on the host can use it."
	diskSecretRemediation = "Revoke the credential and issue a new one through a secret manager the workload reads at run time, then remove the file. Deleting the file does not revoke the value, and earlier snapshots still hold it."
	diskMalwareDesc       = "The agentless disk scan found a file on this VM's disk whose SHA-256 is on the configured known-malware list, or that matches a configured malware rule. The match is on the file's bytes; it says nothing about whether the file has run."
	diskMalwareRemedy     = "Treat the VM as compromised: isolate it, preserve a snapshot for investigation, rotate every credential it could reach, and rebuild it from a known-good image."
)

func diskSecretEvidence(a asset.Asset) map[string]string {
	return map[string]string{"credentials": a.Metadata["disk_secrets"], "disk_contents": a.Metadata["disk_contents"]}
}

func diskMalwareEvidence(a asset.Asset) map[string]string {
	return map[string]string{"files": a.Metadata["disk_malware"]}
}

var awsEC2DiskSecret = Check{
	ID: "aws-ec2-disk-secret", Title: "EC2 instance disk holds a credential in its files",
	Description: diskSecretDescription, Remediation: diskSecretRemediation,
	Type: "misconfiguration", Severity: finding.SeverityHigh, Provider: asset.ProviderAWS, AssetType: "ec2_instance",
	Violates:    func(a asset.Asset) bool { return a.Metadata["disk_secrets"] != "" },
	EvidenceFor: diskSecretEvidence,
}

var azureVMDiskSecret = Check{
	ID: "azure-vm-disk-secret", Title: "Azure VM disk holds a credential in its files",
	Description: diskSecretDescription, Remediation: diskSecretRemediation,
	Type: "misconfiguration", Severity: finding.SeverityHigh, Provider: asset.ProviderAzure, AssetType: "azure_vm",
	Violates:    func(a asset.Asset) bool { return a.Metadata["disk_secrets"] != "" },
	EvidenceFor: diskSecretEvidence,
}

var awsEC2DiskMalware = Check{
	ID: "aws-ec2-disk-malware", Title: "EC2 instance disk holds a file matching a known-malware hash",
	Description: diskMalwareDesc, Remediation: diskMalwareRemedy,
	Type: "misconfiguration", Severity: finding.SeverityCritical, Provider: asset.ProviderAWS, AssetType: "ec2_instance",
	Violates:    func(a asset.Asset) bool { return a.Metadata["disk_malware"] != "" },
	EvidenceFor: diskMalwareEvidence,
}

var azureVMDiskMalware = Check{
	ID: "azure-vm-disk-malware", Title: "Azure VM disk holds a file matching a known-malware hash",
	Description: diskMalwareDesc, Remediation: diskMalwareRemedy,
	Type: "misconfiguration", Severity: finding.SeverityCritical, Provider: asset.ProviderAzure, AssetType: "azure_vm",
	Violates:    func(a asset.Asset) bool { return a.Metadata["disk_malware"] != "" },
	EvidenceFor: diskMalwareEvidence,
}
