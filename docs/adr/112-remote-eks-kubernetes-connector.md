# ADR 112 — Read EKS clusters from outside them, bound to the cluster and never stored

**Status:** accepted (builds on [ADR 072](072-cluster-identity-is-discovered-not-configured.md))

## Context

The Kubernetes connector read only the cluster the worker runs in
(`rest.InClusterConfig`). A Vulngraph that runs elsewhere, such as on ECS Fargate, could read
no cluster at all. Copying a kubeconfig or a long-lived service-account token into the
connector config would add the one kind of stored credential the connectors avoid, and a
remote read can fail in ways an in-cluster one does not: no access entry for the caller, an
endpoint the network cannot reach, a token that stops working halfway.

## Decision

A kubernetes connector with config `mode: eks` reads an EKS cluster named by `region` and
`cluster_name` (optionally `cluster_arn`), with the connector's AWS identity: the process's own
(ECS task role, IRSA) or `role_arn` assumed from it through the AWS collector's helpers
(`collectaws.RoleConfig`).

1. **No stored credential.** `eks:DescribeCluster` supplies the endpoint and CA. The bearer token
   is what `aws eks get-token` produces: a presigned STS `GetCallerIdentity` URL signed over the
   `x-k8s-aws-id` header, base64url behind `k8s-aws-v1.`, valid 15 minutes and re-signed two
   minutes before that, so a long sync never sends an expired token.
2. **Bound to the cluster before anything is collected.** TLS verifies the API server against
   DescribeCluster's CA (verification is never skipped). The endpoint must be that region's EKS
   domain on 443. `cluster_arn`, when set, must equal the ARN DescribeCluster returns (which pins
   the account). When readable, the API server's OIDC issuer must equal DescribeCluster's. A 403
   on the discovery document uses the issuer from DescribeCluster instead; other discovery errors
   refuse the sync. The kube-system UID then goes through the same scope gate as
   an in-cluster read (`collect.ObserveKubernetesIdentity`), and the scope is `cluster_name` as
   before, so a remote and an in-cluster connector cannot share a scope or stand in for each
   other's cluster.
3. **The SSRF guard stays on the dial.** client-go builds the TLS transport from the CA, around
   `safenet.NewGuardedDialer`, with no proxy (the guard must see the destination). A private
   endpoint's address is refused unless `endpoint_allow_cidrs` opens its subnet; the metadata
   range never opens.
4. **A refusal is a named cause, never an empty cluster.** The session observes every response.
   A failed sweep's error names its cause (no access entry for role X, the access entry lacks a
   read, the endpoint is private or not admitted, TLS does not verify, the token stopped working
   mid-sync). Unlike in-cluster, where a forbidden best-effort list is a tolerated coverage gap,
   any 401, resource 403 or unanswered request in a remote sweep makes it partial, with the refused
   resources named, so no deletion is decided from a read the access entry cut short. A 403 on the
   issuer document alone does not make the sweep partial when DescribeCluster supplies the issuer.

## Consequences

- Operators create an access entry for the role, bound to the `vulngraph-collector` group of
  `deploy/kubernetes/eks-remote-collector-rbac.yaml` (the chart's collector and policy-engine
  rules, kept equal by test), and grant `eks:DescribeCluster`. `AmazonEKSViewPolicy` alone does
  not cover the RBAC objects, so missing resource reads make the sync partial. A 403 on issuer
  discovery alone falls back to the issuer returned by DescribeCluster.
- `POST /api/connectors/{id}/test` runs the same steps for an eks-mode connector.
- Other managed distributions (GKE, AKS) would follow the same shape: a cloud API for endpoint
  and CA, a short-lived token from the connector's cloud identity, the same identity binding.
