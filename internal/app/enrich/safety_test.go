package enrich

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

// noPath is a reach walk that measured no internet path to the resource.
var noPath = fakeReach{hops: reachNone, ok: true}

// quickWin is evidence that earns "safe": live, unreferenced, classified
// non-production, and measured unreachable from the internet.
var quickWin = safetyEvidence{present: true, env: asset.EnvDev, unreachable: true}

func TestClassifySafety(t *testing.T) {
	with := func(mut func(*safetyEvidence)) safetyEvidence {
		ev := quickWin
		mut(&ev)
		return ev
	}
	cases := []struct {
		name string
		ev   safetyEvidence
		want string
	}{
		{"positive evidence on every axis is safe", quickWin, SafetySafe},
		{"staging is non-production too", with(func(e *safetyEvidence) { e.env = asset.EnvStaging }), SafetySafe},
		{"prod is risky", with(func(e *safetyEvidence) { e.env = asset.EnvProd }), SafetyRisky},
		{"an exposure edge is risky", with(func(e *safetyEvidence) { e.exposed = true }), SafetyRisky},
		{"depended-on is risky", with(func(e *safetyEvidence) { e.dependents = 3 }), SafetyRisky},
		{"depended-on and stale is risky", with(func(e *safetyEvidence) { e.dependents = 1; e.present = false }), SafetyRisky},
		{"stale/gone is caution", with(func(e *safetyEvidence) { e.present = false }), SafetyCaution},
		{"unknown environment is caution, not non-production", with(func(e *safetyEvidence) { e.env = asset.EnvUnknown }), SafetyCaution},
		{"unstamped environment is caution", with(func(e *safetyEvidence) { e.env = "" }), SafetyCaution},
		{"unknown or reachable internet path is caution", with(func(e *safetyEvidence) { e.unreachable = false }), SafetyCaution},
		{"an exposure check is never safe", with(func(e *safetyEvidence) { e.exposureRisk = true }), SafetyCaution},
		{"an identity is never safe", with(func(e *safetyEvidence) { e.identity = true }), SafetyCaution},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, classifySafety(tc.ev))
		})
	}
}

func TestIsPresent(t *testing.T) {
	now := time.Date(2026, 7, 7, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name string
		a    asset.Asset
		want bool
	}{
		{"seen recently", asset.Asset{LastSeen: now.Add(-1 * time.Hour)}, true},
		{"stale (not seen in 30d)", asset.Asset{LastSeen: now.Add(-30 * 24 * time.Hour)}, false},
		{"never had a last-seen (uncorrelated)", asset.Asset{}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := isPresent(tc.a, now); got != tc.want {
				t.Fatalf("isPresent = %v, want %v", got, tc.want)
			}
		})
	}
}

// The safety band reads asset.ClassifyEnvironment. Production is risky, and
// only a positive non-production classification can be safe: an untagged or
// conflicting resource is unknown, and unknown is never "not production".
func TestAssessSafety_Environment(t *testing.T) {
	now := time.Date(2026, 7, 7, 0, 0, 0, 0, time.UTC)
	fnd := finding.Finding{ResourceID: "i-idle", ResourceType: "k8s_deployment"}
	for _, tc := range []struct {
		name string
		seed asset.Asset
		want string
	}{
		{"tagged prod is risky", asset.Asset{Tags: map[string]string{"example.io/env": "prod"}}, SafetyRisky},
		{"metadata prod is risky", asset.Asset{Metadata: map[string]string{"environment": "production"}}, SafetyRisky},
		{"GCP prod project is risky", asset.Asset{AccountID: "acme-prod-1"}, SafetyRisky},
		{"staging is safe", asset.Asset{Tags: map[string]string{"env": "staging"}}, SafetySafe},
		{"dev is safe", asset.Asset{Tags: map[string]string{"stage": "dev"}}, SafetySafe},
		{"unknown is caution", asset.Asset{Tags: map[string]string{"team": "payments"}}, SafetyCaution},
		{"conflicting env tags are caution", asset.Asset{Tags: map[string]string{"env": "prod", "stage": "dev"}}, SafetyCaution},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.seed.LastSeen = now.Add(-time.Hour)
			p := fakeSafetyProvider{seed: tc.seed}
			require.Equal(t, tc.want, assessSafety(context.Background(), p, noPath, fnd, p.seed, now).Class)
		})
	}
}

// "Not internet-facing" needs the reach walk to have measured no path. A
// failed walk, a node the walk did not find, any path at all, or a type the
// walk cannot measure (an account, a bucket) is not that evidence.
func TestAssessSafety_ReachMustBeMeasuredUnreachable(t *testing.T) {
	now := time.Date(2026, 7, 7, 0, 0, 0, 0, time.UTC)
	dev := asset.Asset{LastSeen: now.Add(-time.Hour), Tags: map[string]string{"env": "dev"}}
	vm := finding.Finding{ResourceID: "i-1", ResourceType: "k8s_deployment"}
	for _, tc := range []struct {
		name  string
		reach ReachProvider
		f     finding.Finding
		want  string
	}{
		{"measured no path is safe", noPath, vm, SafetySafe},
		{"no reach provider is caution", nil, vm, SafetyCaution},
		{"walk error is caution", fakeReach{err: errors.New("graph down")}, vm, SafetyCaution},
		{"node not found is caution", fakeReach{hops: reachNone, ok: false}, vm, SafetyCaution},
		{"direct exposure is caution", fakeReach{hops: 0, ok: true}, vm, SafetyCaution},
		{"a transitive path is caution", fakeReach{hops: 3, ok: true}, vm, SafetyCaution},
		{"an account the walk cannot measure is caution", noPath, finding.Finding{ResourceID: "111122223333", ResourceType: "cloud_account"}, SafetyCaution},
		{"a settings object is caution", noPath, finding.Finding{ResourceID: "settings", ResourceType: "aws_account_settings"}, SafetyCaution},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := assessSafety(context.Background(), fakeSafetyProvider{seed: dev}, tc.reach, tc.f, dev, now)
			require.Equal(t, tc.want, got.Class)
		})
	}
}

// The audit's Start-here rows: exposure checks and the root account were
// listed as safe to fix. Neither qualifies, whatever the evidence beside it.
func TestAssessSafety_ExposureAndIdentityChecksNeverSafe(t *testing.T) {
	now := time.Date(2026, 7, 7, 0, 0, 0, 0, time.UTC)
	dev := asset.Asset{LastSeen: now.Add(-time.Hour), Tags: map[string]string{"env": "dev"}}
	for _, f := range []finding.Finding{
		{ResourceID: "fn", ResourceType: "lambda_function", Type: "exposure", CheckID: "aws-lambda-function-url-no-iam-auth"},
		{ResourceID: "sg-1", ResourceType: "security_group", Type: "exposure", CheckID: "aws-sg-open-database-ports"},
		{ResourceID: "arn:aws:iam::111122223333:root", ResourceType: "iam_user", Type: "misconfiguration", CheckID: "aws-iam-root-no-mfa"},
		{ResourceID: "arn:aws:iam::111122223333:role/idle", ResourceType: "iam_role", Type: "hygiene"},
	} {
		t.Run(f.CheckID+f.ResourceType, func(t *testing.T) {
			got := assessSafety(context.Background(), fakeSafetyProvider{seed: dev}, noPath, f, dev, now)
			require.Equal(t, SafetyCaution, got.Class)
		})
	}
}

// fakeSafetyProvider is a scriptable FixSafetyProvider for assessSafety tests.
type fakeSafetyProvider struct {
	seed      asset.Asset
	into      map[string][]asset.Edge // keyed by the first requested edge type
	out       map[string][]asset.Edge // keyed by edge type (EdgesOut)
	exposed   bool
	edgesErr  error
	outErr    error
	getErr    error
	exposeErr error
}

func (f fakeSafetyProvider) EdgesOut(_ context.Context, _ string, edgeType string) ([]asset.Edge, error) {
	if f.outErr != nil {
		return nil, f.outErr
	}
	return f.out[edgeType], nil
}

func (f fakeSafetyProvider) Get(context.Context, string) (asset.Asset, error) {
	return f.seed, f.getErr
}

// EdgesIntoTypes returns the union of the scripted edges for EVERY requested
// type — the real repo issues one `edge_type IN (…)` query, so keying only off
// types[0] would have made a widened dependentEdgeTypes untestable (and would
// have hidden the very bug fixed here).
func (f fakeSafetyProvider) EdgesIntoTypes(_ context.Context, _ string, types []string) ([]asset.Edge, error) {
	if f.edgesErr != nil {
		return nil, f.edgesErr
	}
	var out []asset.Edge
	for _, t := range types {
		out = append(out, f.into[t]...)
	}
	return out, nil
}

func (f fakeSafetyProvider) HasExposureEdge(context.Context, string) (bool, error) {
	return f.exposed, f.exposeErr
}

func TestAssessSafety(t *testing.T) {
	now := time.Date(2026, 7, 7, 0, 0, 0, 0, time.UTC)
	fnd := finding.Finding{ResourceID: "i-abandoned", ResourceType: "ec2_instance"}

	t.Run("present unreferenced inactive principal carries its evidence but is not safe", func(t *testing.T) {
		p := fakeSafetyProvider{
			seed: asset.Asset{
				AccountID: "111122223333", Region: "eu-west-1",
				LastSeen: now.Add(-1 * time.Hour), // fresh → present
				Tags:     map[string]string{"env": "dev"},
				Metadata: map[string]string{"inactive": "true"},
			},
		}
		role := finding.Finding{ResourceID: "iam_role:abandoned", ResourceType: "iam_role"}
		got := assessSafety(context.Background(), p, noPath, role, p.seed, now)
		if got.Class != SafetyCaution {
			t.Fatalf("Class = %q, want caution (an identity never qualifies)", got.Class)
		}
		if !got.Unused || got.Dependents != 0 {
			t.Fatalf("Unused=%v Dependents=%d, want true/0", got.Unused, got.Dependents)
		}
		if got.FixTarget != "console:111122223333:eu-west-1" {
			t.Fatalf("FixTarget = %q", got.FixTarget)
		}
	})

	t.Run("stale (gone) is caution, never safe", func(t *testing.T) {
		p := fakeSafetyProvider{seed: asset.Asset{LastSeen: now.Add(-40 * 24 * time.Hour), Tags: map[string]string{"env": "dev"}}}
		if got := assessSafety(context.Background(), p, noPath, fnd, p.seed, now); got.Class != SafetyCaution {
			t.Fatalf("Class = %q, want caution", got.Class)
		}
	})

	t.Run("dependents make it risky", func(t *testing.T) {
		p := fakeSafetyProvider{
			seed: asset.Asset{LastSeen: now.Add(-1 * time.Hour)},
			into: map[string][]asset.Edge{
				"dns_points_to": {{SrcID: "dns:a"}, {SrcID: "dns:b"}, {SrcID: "dns:a"}}, // one dup
			},
		}
		got := assessSafety(context.Background(), p, noPath, fnd, p.seed, now)
		if got.Dependents != 2 {
			t.Fatalf("Dependents = %d, want 2 (distinct)", got.Dependents)
		}
		if got.Class != SafetyRisky {
			t.Fatalf("Class = %q, want risky", got.Class)
		}
	})

	t.Run("deploys_to edge yields a repo fix target", func(t *testing.T) {
		p := fakeSafetyProvider{
			into: map[string][]asset.Edge{
				"deploys_to": {{SrcID: "github_repo:org/app", Properties: map[string]string{"confidence": "high"}}},
			},
		}
		got := assessSafety(context.Background(), p, noPath, fnd, p.seed, now)
		if got.FixTarget != "repo:github_repo:org/app" {
			t.Fatalf("FixTarget = %q", got.FixTarget)
		}
	})

	t.Run("fail-open: nil provider and no resource", func(t *testing.T) {
		if got := assessSafety(context.Background(), nil, noPath, fnd, asset.Asset{}, now); got.Class != "" {
			t.Fatalf("nil provider Class = %q, want empty", got.Class)
		}
		if got := assessSafety(context.Background(), fakeSafetyProvider{}, noPath, finding.Finding{}, asset.Asset{}, now); got.Class != "" {
			t.Fatalf("no-resource Class = %q, want empty", got.Class)
		}
	})

	t.Run("fail-open: dependents read error leaves band unknown", func(t *testing.T) {
		p := fakeSafetyProvider{edgesErr: errors.New("graph down")}
		if got := assessSafety(context.Background(), p, noPath, fnd, p.seed, now); got.Class != "" {
			t.Fatalf("edges error Class = %q, want empty", got.Class)
		}
	})

	// A HasExposureEdge error must not be discarded (exposed, _ := ...) and
	// silently default to exposed=false. Every other axis here earns "safe",
	// so this asserts the error produces unknown ("") instead.
	t.Run("fail-open: exposed-edge read error leaves band unknown, never SafetySafe", func(t *testing.T) {
		p := fakeSafetyProvider{seed: asset.Asset{ID: "i-1", LastSeen: now, Tags: map[string]string{"env": "dev"}}, exposeErr: errors.New("graph down")}
		got := assessSafety(context.Background(), p, noPath, fnd, p.seed, now)
		if got.Class != "" {
			t.Fatalf("exposed-edge error Class = %q, want empty (never SafetySafe on an unmeasured exposure)", got.Class)
		}
	})
}

// dependentEdgeTypes is the whole of the "does anything rely on this?" question.
// A type missing from it is not a smaller answer — it is a silent "nothing
// depends on this", which classifies the resource safe to delete. Every entry
// below is an edge_type that can point AT the judged
// resource; the exclusions are equally deliberate.
func TestDependentEdgeTypes(t *testing.T) {
	have := map[string]bool{}
	for _, e := range dependentEdgeTypes {
		if have[e] {
			t.Fatalf("duplicate edge type %q — the dependents count dedupes by src_id, but a duplicate here is a copy-paste bug", e)
		}
		have[e] = true
	}

	required := []struct {
		edgeType string
		why      string
	}{
		{"dns_points_to", "a DNS record resolves here"},
		{"executes_as", "a workload runs as this identity"},
		{"federated_access", "an external IdP federates into this identity"},
		{"depends_on", "the correct dependents for a package, kept for if that type becomes assessable"},
		{"runs_package", "an image ships this package"},
		{"accesses_secret", "an iam_role or service account reads this secret"},
		{"can_assume", "a principal can assume this role"},
		{"has_role", "an instance profile grants this role to a workload"},
		{"binds", "a RoleBinding references this Role"},
		{"targets", "a Service routes traffic to this workload"},
		{"routes_to", "an ingress or an AWS load balancer forwards traffic to this service"},
		{"runs_image", "a workload runs this image; the blast walk reaches it along the same edge"},
		{"runs_container", "a workload runs this container; the blast walk reaches it along the same edge"},
	}
	for _, r := range required {
		t.Run(r.edgeType, func(t *testing.T) {
			if !have[r.edgeType] {
				t.Fatalf("%q missing from dependentEdgeTypes: %s", r.edgeType, r.why)
			}
		})
	}

	excluded := []struct {
		edgeType string
		why      string
	}{
		{"deploys_to", "the deploying repo is the fix OWNER, not a runtime dependent — it feeds FixTarget"},
		{"attached_to", "no such edge_type exists in this platform; listing it would fake a fix for ebs_volume"},
		{"owns", "cloud_account owns ec2_instance is account ownership, not dependency — counting it makes every AWS resource permanently risky"},
	}
	for _, e := range excluded {
		t.Run("excluded/"+e.edgeType, func(t *testing.T) {
			if have[e.edgeType] {
				t.Fatalf("%q must not be a dependent edge: %s", e.edgeType, e.why)
			}
		})
	}
}

// One case per dependency class the widened set added: each must move the
// resource off "safe", because each means something breaks if the fix lands.
func TestAssessSafety_DependencyClassesAreNotSafe(t *testing.T) {
	now := time.Date(2026, 8, 3, 0, 0, 0, 0, time.UTC)
	present := asset.Asset{LastSeen: now.Add(-1 * time.Hour)}

	cases := []struct {
		name       string
		resourceID string
		edgeType   string
		srcs       []string
		wantDeps   int
	}{
		{"role a principal can assume", "arn:aws:iam::1:role/r", "can_assume", []string{"arn:aws:iam::1:user/u"}, 1},
		{"role an instance profile grants", "arn:aws:iam::1:role/r", "has_role", []string{"i-abc"}, 1},
		{"k8s role a binding references", "k8s_role:ns/r", "binds", []string{"k8s_role_binding:ns/b"}, 1},
		{"pod a service routes to", "k8s_pod:ns/p", "targets", []string{"k8s_service:ns/s"}, 1},
		{"secret a role reads", "arn:aws:secretsmanager:...:s", "accesses_secret", []string{"arn:aws:iam::1:role/r"}, 1},
		{"image two ECS services run", "image/team/api:v1", "runs_image", []string{"arn:aws:ecs:svc/a", "arn:aws:ecs:svc/b"}, 2},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			edges := make([]asset.Edge, 0, len(tc.srcs))
			for _, s := range tc.srcs {
				edges = append(edges, asset.Edge{SrcID: s})
			}
			p := fakeSafetyProvider{seed: present, into: map[string][]asset.Edge{tc.edgeType: edges}}

			got := assessSafety(context.Background(), p, noPath, finding.Finding{ResourceID: tc.resourceID}, present, now)

			if got.Dependents != tc.wantDeps {
				t.Fatalf("Dependents = %d, want %d", got.Dependents, tc.wantDeps)
			}
			if got.Class != SafetyRisky {
				t.Fatalf("Class = %q, want risky — %s depends on this resource", got.Class, tc.edgeType)
			}
		})
	}
}

// The regression the widening must not cause: an unreferenced resource of an
// ASSESSABLE type, with the positive evidence, is still safe. The fix must
// discriminate, not blanket-risky.
func TestAssessSafety_UnreferencedResourceStaysSafe(t *testing.T) {
	now := time.Date(2026, 8, 3, 0, 0, 0, 0, time.UTC)
	present := asset.Asset{LastSeen: now.Add(-1 * time.Hour), Tags: map[string]string{"env": "dev"}}
	p := fakeSafetyProvider{seed: present}

	f := finding.Finding{ResourceID: "i-abandoned", ResourceType: "k8s_deployment"}
	if got := assessSafety(context.Background(), p, noPath, f, present, now); got.Class != SafetySafe {
		t.Fatalf("Class = %q, want safe", got.Class)
	}
}

// A type no dependent edge lands on reads zero dependents because nothing was
// measured: an instance behind a load balancer target group or a bucket an
// application reads. The same evidence that grades a modelled type safe leaves
// it at caution.
func TestAssessSafety_UnmodelledDependentsAreNeverSafe(t *testing.T) {
	now := time.Date(2026, 8, 3, 0, 0, 0, 0, time.UTC)
	present := asset.Asset{LastSeen: now.Add(-1 * time.Hour), Tags: map[string]string{"env": "dev"}}
	p := fakeSafetyProvider{seed: present}
	for _, typ := range []string{"ec2_instance", "s3_bucket", "rds_instance"} {
		f := finding.Finding{ResourceID: "r-0example", ResourceType: typ}
		require.Equal(t, SafetyCaution, assessSafety(context.Background(), p, noPath, f, present, now).Class, typ)
	}
}

// A secret whose IAM policy the collector could not read has no accesses_secret
// edges for a reason unrelated to who reads it: zero dependents there is not a
// measurement, so it gets no class at all. The same secret with its policy read
// gets a class (caution: a secret has no reach measurement to prove it is not
// internet-facing), so the rule discriminates.
func TestAssessSafety_UnreadDependentsCarryNoClass(t *testing.T) {
	now := time.Date(2026, 8, 3, 0, 0, 0, 0, time.UTC)
	f := finding.Finding{ResourceID: "proj/secret/db-password", ResourceType: "gcp_secret"}
	for _, tc := range []struct {
		known string
		want  string
	}{
		{known: "false", want: ""},
		{known: "true", want: SafetyCaution},
	} {
		t.Run("accessors_known="+tc.known, func(t *testing.T) {
			seed := asset.Asset{Type: "gcp_secret", LastSeen: now.Add(-1 * time.Hour),
				Metadata: map[string]string{asset.MetaAccessorsKnown: tc.known}}
			got := assessSafety(context.Background(), fakeSafetyProvider{seed: seed}, noPath, f, seed, now)
			require.Equal(t, tc.want, got.Class)
			require.Zero(t, got.Dependents)
		})
	}
}

// A load balancer forwarding to an ECS service is a dependent: before routes_to
// was counted, the service reported dependents=0 and could grade safe.
func TestAssessSafety_LoadBalancerRouteIsADependent(t *testing.T) {
	now := time.Date(2026, 8, 3, 0, 0, 0, 0, time.UTC)
	f := finding.Finding{ResourceID: "svc", ResourceType: "ecs_service"}
	seed := asset.Asset{ID: "svc", Type: "ecs_service", LastSeen: now.Add(-time.Hour)}
	p := fakeSafetyProvider{seed: seed, into: map[string][]asset.Edge{
		"routes_to": {{SrcID: "alb", DstID: "svc", EdgeType: "routes_to"}},
	}}
	got := assessSafety(context.Background(), p, noPath, f, seed, now)
	require.Equal(t, 1, got.Dependents)
	require.Equal(t, SafetyRisky, got.Class)
}

// AWS depends on a service-linked role from inside the service, so zero inbound
// edges in our graph says nothing about who relies on it: no class. An ordinary
// role gets one, and as an identity it is never safe.
func TestAssessSafety_ServiceLinkedRoleCarriesNoClass(t *testing.T) {
	now := time.Date(2026, 8, 3, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name string
		id   string
		path string
		want string
	}{
		{"service-linked by ARN", "arn:aws:iam::111122223333:role/aws-service-role/elasticloadbalancing.amazonaws.com/AWSServiceRoleForElasticLoadBalancing", "", ""},
		{"service-linked by path metadata", "AWSServiceRoleForExample", "/aws-service-role/example.amazonaws.com/", ""},
		{"ordinary role", "arn:aws:iam::111122223333:role/deploy", "/", SafetyCaution},
		{"service-role path is not service-linked", "arn:aws:iam::111122223333:role/service-role/app", "/service-role/", SafetyCaution},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := finding.Finding{ResourceID: tc.id, ResourceType: "iam_role"}
			seed := asset.Asset{ID: tc.id, Type: "iam_role", LastSeen: now.Add(-time.Hour), Metadata: map[string]string{"path": tc.path, "last_used_observed": "true", "last_used_days": "200"}}
			got := assessSafety(context.Background(), fakeSafetyProvider{seed: seed}, noPath, f, seed, now)
			require.Equal(t, tc.want, got.Class)
		})
	}
}

// A role is an identity, so it is never safe; what its usage evidence decides
// is whether a fix is risky. A role's dependents count is a lower bound (people
// assume SSO roles through the IdP and no edge records a caller), so an observed
// recent use is what says someone relies on it.
func TestAssessSafety_IAMRoleRecentUseIsRisky(t *testing.T) {
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	const ssoID = "arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdminAccess_0123456789abcdef"
	const plainID = "arn:aws:iam::111122223333:role/deploy"
	idle := map[string]string{"last_used_observed": "true", "last_used_days": "200"}

	tests := []struct {
		name string
		id   string
		meta map[string]string
		want string
	}{
		{"sso admin role with no edges carries no class", ssoID, map[string]string{"path": "/aws-reserved/sso.amazonaws.com/"}, ""},
		{"sso role observed idle still carries no class", ssoID, idle, ""},
		{"plain role with no usage reading is caution", plainID, nil, SafetyCaution},
		{"plain role with unobserved last-used is caution", plainID, map[string]string{"last_used_days": "3"}, SafetyCaution},
		{"plain role with unparseable last-used is caution", plainID, map[string]string{"last_used_observed": "true", "last_used_days": "x"}, SafetyCaution},
		{"plain role used recently is risky", plainID, map[string]string{"last_used_observed": "true", "last_used_days": "3"}, SafetyRisky},
		{"plain role used 89 days ago is risky", plainID, map[string]string{"last_used_observed": "true", "last_used_days": "89"}, SafetyRisky},
		{"plain role observed idle is caution", plainID, idle, SafetyCaution},
		{"plain role used 90 days ago is caution", plainID, map[string]string{"last_used_observed": "true", "last_used_days": "90"}, SafetyCaution},
		{"never used is caution", plainID, map[string]string{"last_used_observed": "true", "last_used_days": "9999"}, SafetyCaution},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := finding.Finding{ResourceID: tc.id, ResourceType: "iam_role"}
			seed := asset.Asset{ID: tc.id, Type: "iam_role", LastSeen: now.Add(-time.Hour), Tags: map[string]string{"env": "dev"}, Metadata: tc.meta}
			got := assessSafety(context.Background(), fakeSafetyProvider{seed: seed}, noPath, f, seed, now)
			require.Equal(t, tc.want, got.Class)

			// A must-fix role never reaches INV-4 with a safe class.
			f.SafetyClass = got.Class
			res := reconcileConsistency(f, Score{}, MustFix, "privesc")
			require.NotContains(t, res.Violations, consistencyInvSafeMustFix)
			require.Equal(t, got.Class, res.SafetyClass)
		})
	}
}

// A type the dependents model cannot answer for gets NO class — not "safe", which
// would recommend deleting it, and not "risky", which would be a verdict the model
// did not earn. The evidence fields are still populated.
//
// package is the case that forced this. Adding depends_on flips every open
// safe package finding to risky — because a package asset only
// exists in the graph BECAUSE something depends on it. That is the same worklist
// mirrored, not a better one, and "what breaks if this is deleted" is the wrong
// question for a finding whose action is `upgrade`.
func TestAssessSafety_UnassessableTypesCarryNoClass(t *testing.T) {
	now := time.Date(2026, 8, 3, 0, 0, 0, 0, time.UTC)
	present := asset.Asset{LastSeen: now.Add(-1 * time.Hour), AccountID: "111122223333"}

	cases := []struct {
		name         string
		resourceType string
		resourceID   string
		into         map[string][]asset.Edge
	}{
		{
			// >= 1 dependent by construction: the "risky" answer.
			name: "package with dependents", resourceType: "package", resourceID: "pkg:npm/lodash@4.17.20",
			into: map[string][]asset.Edge{"depends_on": {{SrcID: "pkg:npm/app@1"}}},
		},
		{
			// The degenerate "safe" answer, from a type with no graph edges at all.
			name: "ebs_volume with no edges", resourceType: "ebs_volume", resourceID: "vol-123",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := fakeSafetyProvider{seed: present, into: tc.into}
			f := finding.Finding{ResourceID: tc.resourceID, ResourceType: tc.resourceType}

			got := assessSafety(context.Background(), p, noPath, f, present, now)

			if got.Class != "" {
				t.Fatalf("Class = %q, want empty — the model cannot answer for %s", got.Class, tc.resourceType)
			}
			if got.FixTarget == "" {
				t.Fatal("FixTarget must still be computed: withholding the verdict is not withholding the evidence")
			}
		})
	}
}

// Withholding a class must stay a short, argued list — it is a way to say "this
// model does not apply", never a way to silence a type whose edges have simply
// not been mapped.
func TestSafetyUnassessableTypesIsNarrow(t *testing.T) {
	for _, wanted := range []string{"package", "ebs_volume"} {
		if !safetyUnassessableTypes[wanted] {
			t.Fatalf("%q must be unassessable", wanted)
		}
	}
	for _, assessable := range []string{"iam_role", "gcp_service_account", "s3_bucket", "k8s_pod", "github_repo", "ec2_instance"} {
		if safetyUnassessableTypes[assessable] {
			t.Fatalf("%q has real inbound dependent edges — excluding it hides a usable signal", assessable)
		}
	}
	if len(safetyUnassessableTypes) > 4 {
		t.Fatalf("safetyUnassessableTypes has grown to %d: a growing exclusion list means the "+
			"dependents model is being worked around rather than fixed", len(safetyUnassessableTypes))
	}
}

// The IaC owner is a stronger fix location than a deploys_to shipper and must
// win: editing the console on a Terraform-declared resource is reverted by the
// next apply. Before this, nothing outside graphstore read this edge.
func TestFixTargetOf_DefinedInBeatsDeploysToAndConsole(t *testing.T) {
	p := fakeSafetyProvider{
		seed: asset.Asset{AccountID: "111122223333", Region: "eu-west-1"},
		out: map[string][]asset.Edge{
			"defined_in": {{DstID: "contoso/terraform-modules", Properties: map[string]string{"confidence": "high"}}},
		},
		into: map[string][]asset.Edge{
			"deploys_to": {{SrcID: "org/app", Properties: map[string]string{"confidence": "medium"}}},
		},
	}
	f := finding.Finding{ResourceID: "arn:aws:iam::1:role/r"}

	got := assessSafety(context.Background(), p, noPath, f, p.seed, time.Now())

	if got.FixTarget != "repo:contoso/terraform-modules" {
		t.Fatalf("FixTarget = %q, want the declaring repo", got.FixTarget)
	}
}

// An exact declaration beats a merely-referencing one.
func TestFixTargetOf_DefinedInPrefersHighConfidence(t *testing.T) {
	p := fakeSafetyProvider{
		out: map[string][]asset.Edge{
			"defined_in": {
				{DstID: "org/loose", Properties: map[string]string{"confidence": "medium"}},
				{DstID: "org/exact", Properties: map[string]string{"confidence": "high"}},
			},
		},
	}
	f := finding.Finding{ResourceID: "r"}

	got := assessSafety(context.Background(), p, noPath, f, asset.Asset{}, time.Now())

	if got.FixTarget != "repo:org/exact" {
		t.Fatalf("FixTarget = %q, want the high-confidence declaration", got.FixTarget)
	}
}

// No IaC owner: the existing deploys_to → console order must be untouched.
func TestFixTargetOf_FallsBackWhenNoIaCOwner(t *testing.T) {
	p := fakeSafetyProvider{
		seed: asset.Asset{AccountID: "111122223333", Region: "eu-west-1"},
		into: map[string][]asset.Edge{"deploys_to": {{SrcID: "org/app", Properties: map[string]string{"confidence": "medium"}}}},
	}
	f := finding.Finding{ResourceID: "r"}

	if got := assessSafety(context.Background(), p, noPath, f, p.seed, time.Now()); got.FixTarget != "repo:org/app" {
		t.Fatalf("FixTarget = %q, want the deploys_to repo", got.FixTarget)
	}
}

// A lookup error must not swallow the weaker-but-available answers.
func TestFixTargetOf_DefinedInErrorFallsThrough(t *testing.T) {
	p := fakeSafetyProvider{
		seed:   asset.Asset{AccountID: "111122223333"},
		outErr: errors.New("ch down"),
	}
	f := finding.Finding{ResourceID: "r"}

	if got := assessSafety(context.Background(), p, noPath, f, p.seed, time.Now()); got.FixTarget != "console:111122223333" {
		t.Fatalf("FixTarget = %q, want the console fallback", got.FixTarget)
	}
}

// The compact hint names a repo only on a link that is at least medium and
// held by one repo; the pick never depends on storage order; and a weak or
// tied link is never reported as "console" (no IaC owner), which is what a
// resource with no link at all gets.
func TestFixTargetOf_ByConfidenceRank(t *testing.T) {
	edge := func(repo, conf string, extra ...string) asset.Edge {
		p := map[string]string{}
		if conf != "" {
			p["confidence"] = conf
		}
		for i := 0; i+1 < len(extra); i += 2 {
			p[extra[i]] = extra[i+1]
		}
		return asset.Edge{SrcID: repo, DstID: repo, Properties: p}
	}
	seed := asset.Asset{AccountID: "111122223333", Region: "eu-west-1"}
	const console = "console:111122223333:eu-west-1"
	tests := []struct {
		name        string
		definedIn   []asset.Edge
		mentionedIn []asset.Edge
		deploysTo   []asset.Edge
		want        string
	}{
		{name: "no link at all: console", want: console},
		{name: "deploys_to medium", deploysTo: []asset.Edge{edge("org/app", "medium")}, want: "repo:org/app"},
		{
			name:      "deploys_to medium beats a low stored first",
			deploysTo: []asset.Edge{edge("org/aaa-name-only", "low", "evidence", "name_only"), edge("org/ghcr", "medium")},
			want:      "repo:org/ghcr",
		},
		{name: "deploys_to low name-only: unknown, not the repo and not console", deploysTo: []asset.Edge{edge("org/app", "low", "evidence", "name_only")}},
		{name: "deploys_to with no confidence: unknown", deploysTo: []asset.Edge{edge("org/app", "")}},
		{
			name:      "deploys_to tie on a shared short name: unknown",
			deploysTo: []asset.Edge{edge("org-b/api", "low", "ambiguous_repos", "2"), edge("org-a/api", "low", "ambiguous_repos", "2")},
		},
		{name: "deploys_to tie at medium: unknown", deploysTo: []asset.Edge{edge("org/b", "medium"), edge("org/a", "medium")}},
		{name: "defined_in high", definedIn: []asset.Edge{edge("org/tf", "high")}, want: "repo:org/tf"},
		{name: "defined_in lone low mention: unknown", definedIn: []asset.Edge{edge("org/mentions", "low", "match", "identifier_mention", "referencing_repos", "1")}},
		{name: "a mentioned_in edge: unknown, never the console", mentionedIn: []asset.Edge{edge("org/rules", "low", "match", "identifier_mention")}},
		{
			name:      "defined_in equal low mentions: unknown, not the alphabetically first",
			definedIn: []asset.Edge{edge("org/b", "low"), edge("org/a", "low")},
		},
		{
			name:      "a weak defined_in falls through to a medium deploys_to",
			definedIn: []asset.Edge{edge("org/mentions", "low")},
			deploysTo: []asset.Edge{edge("org/ghcr", "medium")},
			want:      "repo:org/ghcr",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := fakeSafetyProvider{
				seed: seed,
				out:  map[string][]asset.Edge{"defined_in": tt.definedIn, "mentioned_in": tt.mentionedIn},
				into: map[string][]asset.Edge{"deploys_to": tt.deploysTo},
			}
			got := fixTargetOf(context.Background(), p, finding.Finding{ResourceID: "r"}, seed)
			if got != tt.want {
				t.Fatalf("fixTargetOf = %q, want %q", got, tt.want)
			}
		})
	}
}

// The repo link never reaches the safety class: whatever deploys_to or
// defined_in says, at any confidence, the class is the one the dependents,
// presence, environment and exposure give.
func TestAssessSafety_RepoLinkNeverChangesTheClass(t *testing.T) {
	now := time.Now()
	seed := asset.Asset{AccountID: "1", LastSeen: now}
	f := finding.Finding{ResourceID: "r", ResourceType: "k8s_pod"}
	base := assessSafety(context.Background(), fakeSafetyProvider{seed: seed}, noPath, f, seed, now)
	for _, conf := range []string{"high", "medium", "low", ""} {
		p := fakeSafetyProvider{
			seed: seed,
			out:  map[string][]asset.Edge{"defined_in": {{DstID: "org/tf", Properties: map[string]string{"confidence": conf}}}},
			into: map[string][]asset.Edge{"deploys_to": {{SrcID: "org/app", Properties: map[string]string{"confidence": conf}}}},
		}
		got := assessSafety(context.Background(), p, noPath, f, seed, now)
		if got.Class != base.Class || got.Dependents != base.Dependents {
			t.Fatalf("confidence %q: class %q deps %d, want the no-link %q / %d", conf, got.Class, got.Dependents, base.Class, base.Dependents)
		}
	}
}
