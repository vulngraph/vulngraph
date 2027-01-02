package kubernetes

import (
	"context"
	"fmt"
	"time"

	collectaws "github.com/vulngraph/vulngraph/internal/collect/aws"
	"github.com/vulngraph/vulngraph/pkg/safenet"
)

// EKSCheck is one step of an EKS connection test; a failed step's Detail
// names its likely cause.
type EKSCheck struct {
	Name   string
	OK     bool
	Detail string
}

// EKSTester runs the connection test of a kubernetes connector in eks mode:
// the same calls a sync starts with, one step each.
type EKSTester struct{}

// TestEKS reports each step, stopping at the first that fails.
func (EKSTester) TestEKS(ctx context.Context, cfg map[string]string) []EKSCheck {
	t, err := eksTargetFrom(cfg)
	if err != nil {
		return []EKSCheck{{Name: "config", Detail: err.Error()}}
	}
	awsCfg, err := collectaws.RoleConfig(ctx, cfg)
	if err != nil {
		return []EKSCheck{{Name: "aws_identity", Detail: err.Error()}}
	}
	return testEKS(ctx, newAWSEKS(awsCfg), t, cfg["kube_system_uid"], safenet.NewGuardedDialer(eksDialTimeout, t.allow), time.Now)
}

func testEKS(ctx context.Context, cp eksControlPlane, t eksTarget, wantUID string, dial dialFunc, now func() time.Time) []EKSCheck {
	cl, principal, err := describeEKS(ctx, cp, t)
	if principal == "" {
		return []EKSCheck{{Name: "aws_identity", Detail: err.Error()}}
	}
	checks := []EKSCheck{{Name: "aws_identity", OK: true, Detail: principal}}
	if err != nil {
		return append(checks, EKSCheck{Name: "describe_cluster", Detail: err.Error()})
	}
	access := "private endpoint only"
	if cl.PublicAccess {
		access = fmt.Sprintf("public endpoint (allowed %v), private access %t", cl.PublicCIDRs, cl.PrivateAccess)
	}
	checks = append(checks, EKSCheck{Name: "describe_cluster", OK: true,
		Detail: fmt.Sprintf("%s is %s at %s, %s", cl.ARN, cl.Status, cl.Endpoint, access)})

	real, err := openEKS(ctx, cp, t, cl, principal, dial, now)
	if err != nil {
		return append(checks, EKSCheck{Name: "cluster_identity", Detail: err.Error()})
	}
	detail := "TLS verified against the cluster's certificate authority; the API server's OIDC issuer matches DescribeCluster (" + cl.Issuer + ")"
	if real.issuerFallback != "" {
		detail = "TLS verified against the cluster's certificate authority; issuer from DescribeCluster (discovery document forbidden): " + cl.Issuer
	}
	checks = append(checks, EKSCheck{Name: "cluster_identity", OK: true, Detail: detail})

	namespaces, err := real.ListNamespaces(ctx)
	if err != nil {
		return append(checks, EKSCheck{Name: "list_namespaces", Detail: real.remote.explain(err).Error()})
	}
	uid := kubeSystemUID(namespaces)
	switch {
	case uid == "":
		return append(checks, EKSCheck{Name: "list_namespaces",
			Detail: fmt.Sprintf("%d namespaces listed, but no kube-system namespace: the cluster's identity cannot be verified", len(namespaces))})
	case wantUID != "" && uid != wantUID:
		return append(checks, EKSCheck{Name: "list_namespaces",
			Detail: fmt.Sprintf("kube-system UID is %s, not the configured kube_system_uid %s: this is another cluster", uid, wantUID)})
	}
	return append(checks, EKSCheck{Name: "list_namespaces", OK: true,
		Detail: fmt.Sprintf("%d namespaces; kube-system UID %s", len(namespaces), uid)})
}
