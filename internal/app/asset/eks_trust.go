package asset

import (
	"net/url"
	"strings"
)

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
