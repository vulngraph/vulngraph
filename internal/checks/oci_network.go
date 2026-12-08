package checks

import (
	"encoding/json"
	"slices"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// ociIngressRule is one entry of the collector's "ingress" metadata.
type ociIngressRule struct {
	Protocol   string `json:"protocol"`
	Source     string `json:"source"`
	SourceType string `json:"source_type"`
	Min        int    `json:"min"`
	Max        int    `json:"max"`
	Valid      bool   `json:"valid"`
}

// ociIngress parses the ingress rules; ok is false when they were not read.
func ociIngress(a asset.Asset) ([]ociIngressRule, bool) {
	raw, present := a.Metadata["ingress"]
	if !present {
		return nil, false
	}
	var rules []ociIngressRule
	if err := json.Unmarshal([]byte(raw), &rules); err != nil {
		return nil, false
	}
	return rules, true
}

// ociIngressUnreadable reports an "ingress" value present but not decodable.
func ociIngressUnreadable(a asset.Asset, keys []string) bool {
	if !slices.Contains(keys, "ingress") {
		return false
	}
	raw, present := a.Metadata["ingress"]
	if !present {
		return false
	}
	var rules []ociIngressRule
	return json.Unmarshal([]byte(raw), &rules) != nil
}

// ociProbeWorldOpen is an ingress value that admits every port from anywhere:
// the probe that tells Evaluable an absent "ingress" could have fired.
const ociProbeWorldOpen = `[{"protocol":"all","source":"0.0.0.0/0","source_type":"CIDR_BLOCK","min":1,"max":65535,"valid":true}]`

func (r ociIngressRule) fromInternet() bool {
	return r.Valid && (r.SourceType == "" || r.SourceType == "CIDR_BLOCK") && (r.Source == "0.0.0.0/0" || r.Source == "::/0")
}

// ociWorldIngress reports an ingress rule open to the internet on a TCP port.
func ociWorldIngress(a asset.Asset, port int) bool {
	rules, ok := ociIngress(a)
	if !ok {
		return false
	}
	for _, r := range rules {
		if r.fromInternet() && (r.Protocol == "6" || r.Protocol == "all") && r.Min <= port && port <= r.Max {
			return true
		}
	}
	return false
}

// ociDefaultListOpen reports a default security list that admits non-ICMP
// traffic from the internet. It stays silent until both the rules and the
// default flag were read.
func ociDefaultListOpen(a asset.Asset) bool {
	if a.Metadata["is_default"] != "true" {
		return false
	}
	rules, ok := ociIngress(a)
	if !ok {
		return false
	}
	for _, r := range rules {
		if r.fromInternet() && r.Protocol != "1" && r.Protocol != "58" {
			return true
		}
	}
	return false
}

func ociNetworkChecks() []Check {
	const remediation = "Remove the rule or narrow its source to the addresses that need access, and reach administrative ports through a bastion or a VPN."
	return []Check{
		Check{
			ID: "oci-security-list-ssh-open-internet", Title: "OCI security list allows SSH (22) from the internet",
			Description: "An ingress rule admits TCP port 22 from 0.0.0.0/0 or ::/0 (CIS OCI 2.1), exposing SSH on every subnet that uses the list.",
			Remediation: remediation,
			Type:        "exposure", Severity: finding.SeverityHigh, Provider: asset.ProviderOCI, AssetType: "oci_security_list",
			Violates:    func(a asset.Asset) bool { return ociWorldIngress(a, 22) },
			TableProbes: []string{ociProbeWorldOpen},
		},
		Check{
			ID: "oci-security-list-rdp-open-internet", Title: "OCI security list allows RDP (3389) from the internet",
			Description: "An ingress rule admits TCP port 3389 from 0.0.0.0/0 or ::/0 (CIS OCI 2.2), exposing RDP on every subnet that uses the list.",
			Remediation: remediation,
			Type:        "exposure", Severity: finding.SeverityHigh, Provider: asset.ProviderOCI, AssetType: "oci_security_list",
			Violates:    func(a asset.Asset) bool { return ociWorldIngress(a, 3389) },
			TableProbes: []string{ociProbeWorldOpen},
		},
		Check{
			ID: "oci-nsg-ssh-open-internet", Title: "OCI network security group allows SSH (22) from the internet",
			Description: "A valid ingress rule admits TCP port 22 from 0.0.0.0/0 or ::/0 (CIS OCI 2.3), exposing SSH on every VNIC in the group.",
			Remediation: remediation,
			Type:        "exposure", Severity: finding.SeverityHigh, Provider: asset.ProviderOCI, AssetType: "oci_network_security_group",
			Violates:    func(a asset.Asset) bool { return ociWorldIngress(a, 22) },
			TableProbes: []string{ociProbeWorldOpen},
		},
		Check{
			ID: "oci-nsg-rdp-open-internet", Title: "OCI network security group allows RDP (3389) from the internet",
			Description: "A valid ingress rule admits TCP port 3389 from 0.0.0.0/0 or ::/0 (CIS OCI 2.4), exposing RDP on every VNIC in the group.",
			Remediation: remediation,
			Type:        "exposure", Severity: finding.SeverityHigh, Provider: asset.ProviderOCI, AssetType: "oci_network_security_group",
			Violates:    func(a asset.Asset) bool { return ociWorldIngress(a, 3389) },
			TableProbes: []string{ociProbeWorldOpen},
		},
		Check{
			ID: "oci-default-security-list-open", Title: "OCI default security list admits traffic from the internet",
			Description: "The default security list of a VCN has an ingress rule from 0.0.0.0/0 or ::/0 for a protocol other than ICMP (CIS OCI 2.5). Every subnet created without an explicit list inherits it. Traffic restricted to other sources is not evaluated.",
			Remediation: "Remove the non-ICMP internet ingress rules from the default security list and attach purpose-built security lists or network security groups to subnets.",
			Type:        "exposure", Severity: finding.SeverityMedium, Provider: asset.ProviderOCI, AssetType: "oci_security_list",
			Violates:    ociDefaultListOpen,
			TableProbes: []string{ociProbeWorldOpen},
		},
	}
}
