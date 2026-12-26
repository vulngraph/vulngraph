package asset

import (
	"net/url"
	"strings"
)

// MetaServiceAccountsComplete is written "true" on a k8s_cluster whose
// connector listed every namespace's ServiceAccounts in its last sweep. Absent,
// a ServiceAccount the trust names may exist unread, so the cluster does not
// vouch that none federates into a role.
const MetaServiceAccountsComplete = "service_accounts_complete"

// TrustsEKSOIDC reports whether an IAM role whose trust policy federates by
// federatedTrust ("oidc", "saml" or "") to provider, the role's
// federated_trust and federated_provider metadata, federates to an EKS
// cluster's OIDC provider (IRSA): the provider is
// arn:aws:iam::<acct>:oidc-provider/oidc.eks.<region>.amazonaws.com[.cn]/id/<id>,
// or that issuer URL. federated_provider names one IdP, so a role trusting a
// SAML provider beside its EKS issuer is not seen here.
//
// The pods that can enter such a role are the cluster's service accounts. A
// cluster no Kubernetes connector reads draws no edge from them, so who enters
// the role, and whether anything internet-facing does, is unknown.
func TrustsEKSOIDC(federatedTrust, provider string) bool {
	if federatedTrust != "oidc" {
		return false
	}
	p := strings.ToLower(strings.TrimSpace(provider))
	if i := strings.Index(p, ":oidc-provider/"); i >= 0 {
		p = p[i+len(":oidc-provider/"):]
	}
	if !strings.Contains(p, "://") {
		p = "https://" + p
	}
	u, err := url.Parse(p)
	if err != nil {
		return false
	}
	host := u.Hostname()
	return strings.HasPrefix(host, "oidc.eks.") &&
		(strings.HasSuffix(host, ".amazonaws.com") || strings.HasSuffix(host, ".amazonaws.com.cn"))
}

// EKSTrustIssuer is the OIDC issuer an EKS-trusting role's provider names, in
// NormalizedIssuer form ("oidc.eks.<region>.amazonaws.com/id/<id>"), or ""
// when TrustsEKSOIDC does not hold.
func EKSTrustIssuer(federatedTrust, provider string) string {
	if !TrustsEKSOIDC(federatedTrust, provider) {
		return ""
	}
	p := strings.TrimSpace(provider)
	if i := strings.Index(strings.ToLower(p), ":oidc-provider/"); i >= 0 {
		p = p[i+len(":oidc-provider/"):]
	}
	return NormalizedIssuer(p)
}

// NormalizedIssuer is an OIDC issuer URL in the form two readers compare,
// whatever its scheme, case or trailing slash: a k8s_cluster's oidc_issuer
// against the issuer an IAM role's trust names.
func NormalizedIssuer(issuer string) string {
	return normalizeIssuer(strings.TrimPrefix(strings.ToLower(issuer), "http://"))
}
