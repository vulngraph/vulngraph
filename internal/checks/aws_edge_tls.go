package checks

// aws_edge_tls.go — edge exposure and TLS-policy posture: Lambda function URLs
// without IAM auth, EKS clusters without private endpoint access, CloudFront
// and ELBv2 TLS policies without post-quantum or FIPS support, and ELBv2
// balancers with no listeners.

import (
	"slices"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

func awsEdgeTLSChecks() []Check {
	return []Check{
		awsLambdaFunctionURLNoIAM,
		awsEKSNoPrivateEndpoint,
		awsCloudFrontNoPQCTLS,
		awsELBv2ListenerNoFIPS,
		awsELBv2ListenerNoPQC,
		awsELBv2NoListeners,
	}
}

// AWS publishes front-end policy names and key-exchange groups for both types:
// https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html
// https://docs.aws.amazon.com/elasticloadbalancing/latest/network/describe-ssl-policies.html
// Unrecognized policy names have no entry. CNSA2 INTEROP1/2 offer pure ML-KEM-1024;
// other documented PQ listener policies offer hybrid key exchange.
var elbv2PolicySupportsMLKEM = map[string]bool{
	"ELBSecurityPolicy-2015-05":                                  false,
	"ELBSecurityPolicy-2016-08":                                  false,
	"ELBSecurityPolicy-FS-1-1-2019-08":                           false,
	"ELBSecurityPolicy-FS-1-2-2019-08":                           false,
	"ELBSecurityPolicy-FS-1-2-Res-2019-08":                       false,
	"ELBSecurityPolicy-FS-1-2-Res-2020-10":                       false,
	"ELBSecurityPolicy-FS-2018-06":                               false,
	"ELBSecurityPolicy-TLS-1-1-2017-01":                          false,
	"ELBSecurityPolicy-TLS-1-2-2017-01":                          false,
	"ELBSecurityPolicy-TLS-1-2-Ext-2018-06":                      false,
	"ELBSecurityPolicy-TLS13-1-0-2021-06":                        false,
	"ELBSecurityPolicy-TLS13-1-0-FIPS-2023-04":                   false,
	"ELBSecurityPolicy-TLS13-1-0-FIPS-PQ-2025-09":                true,
	"ELBSecurityPolicy-TLS13-1-0-PQ-2025-09":                     true,
	"ELBSecurityPolicy-TLS13-1-1-2021-06":                        false,
	"ELBSecurityPolicy-TLS13-1-1-FIPS-2023-04":                   false,
	"ELBSecurityPolicy-TLS13-1-2-2021-06":                        false,
	"ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP2-FIPS-PQ-2026-07": true,
	"ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-2023-04":              false,
	"ELBSecurityPolicy-TLS13-1-2-Ext0-FIPS-PQ-2025-09":           true,
	"ELBSecurityPolicy-TLS13-1-2-Ext0-RFC9151-FIPS-2023-07":      false,
	"ELBSecurityPolicy-TLS13-1-2-Ext1-2021-06":                   false,
	"ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-2023-04":              false,
	"ELBSecurityPolicy-TLS13-1-2-Ext1-FIPS-PQ-2025-09":           true,
	"ELBSecurityPolicy-TLS13-1-2-Ext1-PQ-2025-09":                true,
	"ELBSecurityPolicy-TLS13-1-2-Ext2-2021-06":                   false,
	"ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-2023-04":              false,
	"ELBSecurityPolicy-TLS13-1-2-Ext2-FIPS-PQ-2025-09":           true,
	"ELBSecurityPolicy-TLS13-1-2-Ext2-PQ-2025-09":                true,
	"ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04":                   false,
	"ELBSecurityPolicy-TLS13-1-2-FIPS-PQ-2025-09":                true,
	"ELBSecurityPolicy-TLS13-1-2-PQ-2025-09":                     true,
	"ELBSecurityPolicy-TLS13-1-2-RFC9151-FIPS-2023-07":           false,
	"ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP1-FIPS-2023-07":  false,
	"ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP2-FIPS-2023-07":  false,
	"ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP3-FIPS-2023-07":  false,
	"ELBSecurityPolicy-TLS13-1-2-RFC9151-INTEROP4-FIPS-2023-07":  false,
	"ELBSecurityPolicy-TLS13-1-2-Res-2021-06":                    false,
	"ELBSecurityPolicy-TLS13-1-2-Res-FIPS-2023-04":               false,
	"ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09":            true,
	"ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09":                 true,
	"ELBSecurityPolicy-TLS13-1-3-2021-06":                        false,
	"ELBSecurityPolicy-TLS13-1-3-CNSA2-INTEROP1-FIPS-PQ-2026-07": true,
	"ELBSecurityPolicy-TLS13-1-3-FIPS-2023-04":                   false,
	"ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09":                true,
	"ELBSecurityPolicy-TLS13-1-3-PQ-2025-09":                     true,
	"ELBSecurityPolicy-TLS13-1-3-RFC9151-FIPS-2023-07":           false,
}

var awsLambdaFunctionURLNoIAM = Check{
	ID:          "aws-lambda-function-url-no-iam-auth",
	Title:       "Lambda function URL does not require IAM authentication",
	Description: "The function has a URL whose auth type is not AWS_IAM (NONE), so anyone on the internet can invoke it with a plain HTTPS request, with no signature and no credentials. They can trigger arbitrary executions, exhaust concurrency and reach whatever the execution role can. Functions without a URL, or with AWS_IAM auth, are not flagged. Graded High.",
	Remediation: "Console: Lambda → the function → Configuration → Function URL → Edit → Auth type AWS_IAM, then sign requests with SigV4. CLI: `aws lambda update-function-url-config --function-name NAME --auth-type AWS_IAM`. If the URL is not needed, delete it: `aws lambda delete-function-url-config --function-name NAME`.",
	Type:        "exposure",
	Severity:    finding.SeverityHigh,
	Provider:    asset.ProviderAWS,
	AssetType:   "lambda_function",
	Violates: func(a asset.Asset) bool {
		v := a.Metadata["url_auth_type"]
		return v != "" && v != "AWS_IAM"
	},
	TableProbes: []string{"NONE"},
	EvidenceFor: func(a asset.Asset) map[string]string {
		return map[string]string{"url_auth_type": a.Metadata["url_auth_type"]}
	},
}

var awsEKSNoPrivateEndpoint = Check{
	ID:          "aws-eks-private-endpoint-disabled",
	Title:       "EKS cluster API endpoint has no private access",
	Description: "Private endpoint access is off, so worker nodes and in-VPC clients reach the Kubernetes API server only over its public endpoint, and node-to-control-plane traffic leaves the VPC. Enabling private access keeps that traffic inside the VPC. Graded High.",
	Remediation: "Console: EKS → the cluster → Networking → Manage endpoint access → enable Private access. CLI: `aws eks update-cluster-config --name NAME --resources-vpc-config endpointPrivateAccess=true`. Consider also turning public access off once clients reach the VPC.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityHigh,
	Provider:    asset.ProviderAWS,
	AssetType:   "eks_cluster",
	Violates:    func(a asset.Asset) bool { return a.Metadata["endpoint_private_access"] == "false" },
}

// These known minimum policies allow viewers to negotiate TLS 1.2 or earlier.
func cloudFrontNoPQC(a asset.Asset) bool {
	if a.Metadata["default_certificate"] == "true" {
		return true
	}
	switch a.Metadata["minimum_protocol_version"] {
	case "SSLv3", "TLSv1", "TLSv1_2016", "TLSv1.1_2016", "TLSv1.2_2018", "TLSv1.2_2019", "TLSv1.2_2021", "TLSv1.2_2025":
		return true
	}
	return false
}

var awsCloudFrontNoPQCTLS = Check{
	ID:          "aws-cloudfront-no-pqc-tls",
	Title:       "CloudFront viewer policy permits TLS versions without hybrid key exchange",
	Description: "This viewer policy permits TLS 1.2 or earlier connections, which cannot use CloudFront hybrid key exchange. A compatible client can still negotiate TLS 1.3 when the policy supports it. The policy does not identify the group negotiated by individual viewers.",
	Remediation: "Console: CloudFront → the distribution → General → Settings → Edit → Security policy TLSv1.3_2025 (this needs a custom certificate; attach an ACM certificate and alternate domain name first). CLI: fetch the config with `aws cloudfront get-distribution-config --id ID`, set ViewerCertificate.MinimumProtocolVersion to TLSv1.3_2025, then `aws cloudfront update-distribution --id ID --if-match ETAG --distribution-config file://config.json`.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityLow,
	Provider:    asset.ProviderAWS,
	AssetType:   "cloudfront_distribution",
	Violates:    cloudFrontNoPQC,
	// An unfamiliar policy can suppress emission, but cannot prove that a
	// previously observed viewer policy now requires TLS 1.3.
	Settles: func(a asset.Asset) (bool, bool) {
		return cloudFrontNoPQC(a) || (a.Metadata["default_certificate"] == "false" && a.Metadata["minimum_protocol_version"] == "TLSv1.3_2025"), true
	},
	TableProbes: []string{"true"},
	EvidenceFor: func(a asset.Asset) map[string]string {
		return edgeEvidence(a, "default_certificate", "minimum_protocol_version")
	},
}

func elbv2FIPSPolicy(policy string) (supported, known bool) {
	_, known = elbv2PolicySupportsMLKEM[policy]
	return known && slices.Contains(strings.Split(policy, "-"), "FIPS"), known
}

func elbv2PQCPolicy(policy string) (supported, known bool) {
	supported, known = elbv2PolicySupportsMLKEM[policy]
	return supported, known
}

// One confirmed violation establishes the finding. Clearing it requires every
// observed TLS listener to meet the policy requirement, or an observed empty list.
func elbv2ListenerPolicyPosture(a asset.Asset, classify func(string) (bool, bool)) (violates, conclusive bool) {
	switch a.Metadata["type"] {
	case lbTypeClassic, lbTypeGateway:
		return false, true
	case lbTypeApplication, lbTypeNetwork:
	default:
		return false, false
	}
	policies, observed := a.Metadata["tls_listener_policies"]
	if !observed || policies == "" {
		return false, observed
	}
	conclusive = true
	for entry := range strings.SplitSeq(policies, ",") {
		_, policy, _ := strings.Cut(entry, "=")
		supported, known := classify(policy)
		if known && !supported {
			return true, true
		}
		if !known {
			conclusive = false
		}
	}
	return false, conclusive
}

func tlsPolicyEvidence(a asset.Asset) map[string]string {
	return map[string]string{"tls_listener_policies": a.Metadata["tls_listener_policies"]}
}

var awsELBv2ListenerNoFIPS = Check{
	ID:          "aws-elbv2-listener-no-fips-tls",
	Title:       "Load balancer TLS listener does not use a FIPS security policy",
	Description: "An HTTPS (ALB) or TLS (NLB) listener uses a documented AWS security policy outside the FIPS policy set. Review this listener if your workloads require a FIPS security policy.",
	Remediation: "Console: EC2 → Load Balancers → the balancer → Listeners → the listener → Edit → Security policy, pick ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09, a FIPS policy that is also on the recommended restricted-cipher list and offers post-quantum key exchange. CLI: `aws elbv2 modify-listener --listener-arn ARN --ssl-policy ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09`. Check client compatibility first.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityLow,
	Provider:    asset.ProviderAWS,
	AssetType:   "load_balancer",
	Violates: func(a asset.Asset) bool {
		violates, _ := elbv2ListenerPolicyPosture(a, elbv2FIPSPolicy)
		return violates
	},
	Settles: func(a asset.Asset) (bool, bool) {
		_, conclusive := elbv2ListenerPolicyPosture(a, elbv2FIPSPolicy)
		return conclusive, true
	},
	TableProbes: []string{"HTTPS:443=ELBSecurityPolicy-2016-08"},
	EvidenceFor: tlsPolicyEvidence,
}

var awsELBv2ListenerNoPQC = Check{
	ID:          "aws-elbv2-listener-no-pqc-tls",
	Title:       "Load balancer TLS listener policy offers only classical key exchange",
	Description: "An HTTPS (ALB) or TLS (NLB) listener uses a documented policy that offers only classical key exchange. Clients need a policy supporting hybrid or pure ML-KEM to negotiate post-quantum key exchange on this hop.",
	Remediation: "Console: EC2 → Load Balancers → the balancer → Listeners → the listener → Edit → Security policy ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09, or ELBSecurityPolicy-TLS13-1-2-Res-FIPS-PQ-2025-09 where FIPS is required (a FIPS-PQ policy without Res is not on the recommended list, so the weak TLS policy check would flag it). CLI: `aws elbv2 modify-listener --listener-arn ARN --ssl-policy ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`. Check client compatibility first.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityLow,
	Provider:    asset.ProviderAWS,
	AssetType:   "load_balancer",
	Violates: func(a asset.Asset) bool {
		violates, _ := elbv2ListenerPolicyPosture(a, elbv2PQCPolicy)
		return violates
	},
	Settles: func(a asset.Asset) (bool, bool) {
		_, conclusive := elbv2ListenerPolicyPosture(a, elbv2PQCPolicy)
		return conclusive, true
	},
	TableProbes: []string{"HTTPS:443=ELBSecurityPolicy-2016-08"},
	EvidenceFor: tlsPolicyEvidence,
}

var awsELBv2NoListeners = Check{
	ID:          "aws-elbv2-no-listeners",
	Title:       "Load balancer has no listeners",
	Description: "An Application, Network or Gateway Load Balancer has no listeners, so it accepts no traffic and forwards nothing. It is usually a leftover from a failed or half-finished teardown that still costs money and holds subnet addresses. Graded Medium.",
	Remediation: "Add the intended listener, or delete the balancer. Console: EC2 → Load Balancers → the balancer → Listeners → Add listener, or Actions → Delete. CLI: `aws elbv2 create-listener --load-balancer-arn ARN --protocol HTTPS --port 443 --certificates CertificateArn=CERT --default-actions Type=forward,TargetGroupArn=TG`, or `aws elbv2 delete-load-balancer --load-balancer-arn ARN`.",
	Type:        "misconfiguration",
	Severity:    finding.SeverityMedium,
	Provider:    asset.ProviderAWS,
	AssetType:   "load_balancer",
	Violates: func(a asset.Asset) bool {
		return lbType(a, lbTypeApplication, lbTypeNetwork, lbTypeGateway) && a.Metadata["listener_count"] == "0"
	},
}
