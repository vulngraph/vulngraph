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

// ociEgressRule is one entry of the collector's "egress" metadata.
type ociEgressRule struct {
	Protocol        string `json:"protocol"`
	Destination     string `json:"destination"`
	DestinationType string `json:"destination_type"`
}

// ociRuleListUnreadable reports a required "ingress" or "egress" value that is
// present but not decodable.
func ociRuleListUnreadable(a asset.Asset, keys []string) bool {
	for _, k := range []string{"ingress", "egress"} {
		raw, present := a.Metadata[k]
		if !present || !slices.Contains(keys, k) {
			continue
		}
		var rules []json.RawMessage
		if json.Unmarshal([]byte(raw), &rules) != nil {
			return true
		}
	}
	return false
}

// ociProbeWorldOpen is an ingress value that admits every port from anywhere:
// the probe that tells Evaluable an absent "ingress" could have fired.
const ociProbeWorldOpen = `[{"protocol":"all","source":"0.0.0.0/0","source_type":"CIDR_BLOCK","min":1,"max":65535,"valid":true}]`

// ociProbeWorldEgress is the egress counterpart: all protocols to the internet.
const ociProbeWorldEgress = `[{"protocol":"all","destination":"0.0.0.0/0","destination_type":"CIDR_BLOCK"}]`

func (r ociIngressRule) fromInternet() bool {
	return r.Valid && ociAnywhere(r.Source, r.SourceType)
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

func ociAnywhere(cidr, kind string) bool {
	return (kind == "" || kind == "CIDR_BLOCK") && (cidr == "0.0.0.0/0" || cidr == "::/0")
}

// ociDefaultListOpen reports a default security list that admits non-ICMP
// traffic from the internet, or sends all protocols to it. Each direction is
// judged only from rules that were read.
func ociDefaultListOpen(a asset.Asset) bool {
	if a.Metadata["is_default"] != "true" {
		return false
	}
	ingress, _ := ociIngress(a)
	for _, r := range ingress {
		if r.fromInternet() && r.Protocol != "1" && r.Protocol != "58" {
			return true
		}
	}
	raw, present := a.Metadata["egress"]
	if !present {
		return false
	}
	var egress []ociEgressRule
	if json.Unmarshal([]byte(raw), &egress) != nil {
		return false
	}
	for _, r := range egress {
		if r.Protocol == "all" && ociAnywhere(r.Destination, r.DestinationType) {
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
			Description: "The default security list of a VCN has an ingress rule from 0.0.0.0/0 or ::/0 for a protocol other than ICMP, or an egress rule that sends all protocols to 0.0.0.0/0 or ::/0 (CIS OCI 2.5). Every subnet created without an explicit list inherits it. Ingress from other sources and egress for a single protocol are not evaluated.",
			Remediation: "Remove the non-ICMP internet ingress rules and the all-protocol internet egress rule from the default security list, and attach purpose-built security lists or network security groups to subnets.",
			Type:        "exposure", Severity: finding.SeverityMedium, Provider: asset.ProviderOCI, AssetType: "oci_security_list",
			Violates:    ociDefaultListOpen,
			TableProbes: []string{ociProbeWorldOpen, ociProbeWorldEgress},
		},
	}
}
