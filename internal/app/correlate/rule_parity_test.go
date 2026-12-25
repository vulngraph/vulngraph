package correlate

import (
	"context"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// ruleParityFixture is stagedFixture plus the smallest input that makes every
// remaining rule emit an edge. The rows are joined to each other on purpose
// (one repo, one shared role), so a rule that reads a type it does not declare
// loses a join partner on the staged path and the parity test below sees it.
func ruleParityFixture() []asset.Asset {
	const (
		sharedRole = "arn:aws:iam::222222222222:role/shared"
		secret     = "arn:aws:secretsmanager:us-east-1:222222222222:secret:9f3c2d1e"
	)
	return append(stagedFixture(),
		// IAMCanAssume
		roleWithTrust("arn:aws:iam::222222222222:role/assumable", map[string]any{"AWS": "arn:aws:iam::222222222222:user/dev"}),
		// GCPImpersonation: a second service account in the shared one's project.
		asset.Asset{ID: "serviceAccount:minter@p2.iam.gserviceaccount.com", Type: "gcp_service_account", AccountID: "p2",
			Metadata: map[string]string{"permissions": "iam.serviceAccounts.getAccessToken"}},
		// DeploysTo, K8sServiceTargets, K8sPodServiceAccount
		asset.Asset{ID: "prod/pod/payments/api-1", Type: "k8s_pod", Tags: map[string]string{"app": "api"},
			Metadata: map[string]string{"namespace": "payments", "service_account": "api", "images": "ghcr.io/org/repo:1.0"}},
		asset.Asset{ID: "prod/service/payments/api", Type: "k8s_service",
			Metadata: map[string]string{"namespace": "payments", "type": "ClusterIP", "selector": "app=api"}},
		// K8sManifestOwnership
		asset.Asset{ID: "prod/deployment/payments/api", Type: "k8s_deployment"},
		declared("org/repo", "deployment/payments/api", "k8s_deployment", "payments", "k8s/api.yaml"),
		// TFOwnership
		asset.Asset{ID: "declared-tf-gce", Type: "declared_tf_resource", Metadata: map[string]string{"repo": "org/repo", "target_id": "gce-00"}},
		// DeclaredIdentityOwnership
		declaredIdentity("org/repo", "iam/roles.tf", kindIamRole, sharedRole),
		// ImageOwnership
		liveImage("image/sha256:aaa", "eu.gcr.io/example-project/api:1.0"),
		declaredImage("org/repo", "eu.gcr.io/example-project/api", "helm/values.yaml"),
		// SecurityGroupAllows, SharedSecurityGroup: the instances' sg-shared. It
		// stays open to the world so InternetReachability keeps its edges.
		asset.Asset{ID: "sg-shared", Type: "security_group", Metadata: map[string]string{
			"ingress": `[{"protocol":"tcp","from_port":443,"to_port":443,"cidrs":["0.0.0.0/0"],"sg_refs":["sg-peer"]}]`}},
		// LoadBalancerRouting: an ALB behind sg-shared forwarding 443 to a group
		// with one registered instance.
		asset.Asset{ID: "arn:aws:elasticloadbalancing:us-east-1:222222222222:loadbalancer/app/web/1", Type: "load_balancer",
			Metadata: map[string]string{"type": "application", "security_groups": "sg-shared",
				"listener_forwarding": `[{"port":443,"protocol":"HTTPS","forward":"open","target_groups":["arn:aws:elasticloadbalancing:us-east-1:222222222222:targetgroup/web/1"]}]`}},
		asset.Asset{ID: "arn:aws:elasticloadbalancing:us-east-1:222222222222:targetgroup/web/1", Type: "lb_target_group",
			Metadata: map[string]string{"target_type": "instance", "targets": "i-lb-target",
				"load_balancer_arns": "arn:aws:elasticloadbalancing:us-east-1:222222222222:loadbalancer/app/web/1"}},
		asset.Asset{ID: "i-lb-target", Type: "ec2_instance"},
		// FederationTrust
		githubTrustRole("arn:aws:iam::222222222222:role/gh-deploy",
			`,"Condition":{"StringEquals":{"token.actions.githubusercontent.com:sub":"repo:org/repo:ref:refs/heads/main"}}`),
		// GCPWorkloadIdentity, IRSATrust
		asset.Asset{ID: "prod/namespace/payments/serviceaccount/api", Type: "k8s_service_account",
			Metadata: map[string]string{"namespace": "payments", "iam.gke.io/gcp-service-account": "shared@p2.iam.gserviceaccount.com"}},
		eksCluster("prod"),
		irsaRole("arn:aws:iam::111122223333:role/payments-api", testOIDCProvider, "system:serviceaccount:payments:api"),
		// CIAccess
		declaredCIAccessAsset("org/repo", "aws", ".github/workflows/deploy.yml", map[string]string{"target_arn": sharedRole, "account_id": "222222222222"}),
		// IAMEffectivePermissions: one dangerous action only. The rule emits an
		// edge per action category to the same policy node, and which of them
		// survives dedupe is not stable.
		asset.Asset{ID: "arn:aws:iam::222222222222:user/deployer", Type: "iam_user", AccountID: "222222222222", Metadata: map[string]string{
			"policies": `[{"name":"pass-role","type":"identity","document":"{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"iam:PassRole\",\"Resource\":\"*\"}]}"}]`}},
		// SecretAccess, DataClassification: the secret is named by an opaque id, so
		// only its resource type classifies it.
		roleWithSecretPolicy("arn:aws:iam::222222222222:role/secret-reader", secret),
		smSecret(secret),
		asset.Asset{ID: "customer-profiles", Name: "customer-profiles", Type: "s3_bucket"},
		// HumanIdentityFederation
		asset.Asset{ID: "arn:aws:iam::222222222222:role/sso", Type: "iam_role", Metadata: map[string]string{"policies": humanOIDCTrustPolicy("person@example.com")}},
		asset.Asset{ID: "human-1", Type: "human_identity", Domain: "person@example.com"},
		// Rows that would expose a rule paged apart from rows it grades
		// together. ImageOwnership: five live builds of the one image, more than
		// a page, declared by two repos (medium for each build), and an image
		// one repo declares (high).
		liveImage("image/sha256:bbb", "eu.gcr.io/example-project/api:1.1"),
		liveImage("image/sha256:ccc", "eu.gcr.io/example-project/api:1.2"),
		liveImage("image/sha256:ddd", "eu.gcr.io/example-project/api:1.3"),
		liveImage("image/sha256:eee", "eu.gcr.io/example-project/api:1.4"),
		liveImage("image/sha256:fff", "eu.gcr.io/example-project/web:2.0"),
		repoAsset("org/deploy"),
		declaredImage("org/deploy", "eu.gcr.io/example-project/api", "values.yaml"),
		declaredImage("org/repo", "eu.gcr.io/example-project/web", "helm/web.yaml"),
		// K8sManifestOwnership: the declared deployment also runs in a second
		// cluster, more than a page of live workloads after the first, which
		// lowers the confidence of both matches.
		asset.Asset{ID: "prod/statefulset/payments/db", Type: "k8s_statefulset"},
		asset.Asset{ID: "prod/daemonset/kube-system/agent", Type: "k8s_daemonset"},
		asset.Asset{ID: "prod/job/payments/migrate", Type: "k8s_job"},
		asset.Asset{ID: "staging/deployment/payments/api", Type: "k8s_deployment"},
	)
}

// A rule that reads a type it does not declare in InterestedIn works in every
// test that hands it NewGraph directly and is silently dead in production,
// where the staged path replays only declared types. Every rule must therefore
// emit on the legacy full sweep and emit exactly the same edges when staged.
func TestEveryRuleEmitsTheSameEdgesStaged(t *testing.T) {
	rows := ruleParityFixture()
	limits := DefaultStagedViewLimits()
	limits.PageRows = 3
	for _, rule := range allRules {
		t.Run(fmt.Sprintf("%T", rule), func(t *testing.T) {
			legacy := &fakeWriter{}
			_, err := NewService(fakeLoader{assets: rows}, legacy, []Rule{rule}).Correlate(context.Background())
			require.NoError(t, err)
			require.NotEmpty(t, legacy.got, "the fixture gives %s nothing to emit, so its staged input is unchecked", rule.Name())

			staged := &fakeWriter{}
			_, err = NewService(&stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}, staged, []Rule{rule}).WithStagedViews(limits).Correlate(context.Background())
			require.NoError(t, err)
			require.ElementsMatch(t, legacy.got, staged.got)
			require.ElementsMatch(t, legacy.annotations, staged.annotations)
		})
	}
}
