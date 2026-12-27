package respond

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

func TestAssessImpact_Dependents(t *testing.T) {
	tests := []struct {
		name     string
		deps     []asset.Edge
		wantN    int
		wantWord string // substring expected in a signal line
	}{
		{
			name:     "no dependents",
			deps:     nil,
			wantN:    0,
			wantWord: "routes to or runs as this resource (0 dependents)",
		},
		{
			name: "dedups by source",
			deps: []asset.Edge{
				{SrcID: "dns-a"}, {SrcID: "dns-a"}, {SrcID: "role-user"},
			},
			wantN:    2,
			wantWord: "depend on this",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			imp := assessImpact(ContextPack{}, modelledSeed, tt.deps, true)
			require.Equal(t, tt.wantN, imp.Dependents)
			require.Contains(t, joinSignals(imp.Signals), tt.wantWord)
		})
	}
}

// The impact pass does not know the action, so its zero-dependents line states
// the measurement and never claims what "removing it" would do: a root MFA or
// package-upgrade fix removes nothing.
func TestAssessImpact_ZeroDependentsMakesNoActionClaim(t *testing.T) {
	imp := assessImpact(ContextPack{}, modelledSeed, nil, true)
	signals := joinSignals(imp.Signals)
	require.Contains(t, signals, "(0 dependents)")
	require.NotContains(t, signals, "remov")
}

// A failed dependents read is not "nothing depends on it": the signal says
// unknown, the prompt says unknown, and the "(0 dependents)" line never
// appears.
func TestAssessImpact_UnknownDependents(t *testing.T) {
	imp := assessImpact(ContextPack{Provenance: Provenance{AgeBucket: "stale"}}, asset.Asset{}, nil, false)
	require.False(t, imp.DependentsKnown)
	require.Contains(t, joinSignals(imp.Signals), "dependents unknown")
	require.NotContains(t, joinSignals(imp.Signals), "(0 dependents)")
	lines := imp.PromptLines()
	require.Contains(t, lines[0], "dependents=unknown")
	require.NotContains(t, lines[0], "dependents=0")
}

// A read that succeeded over edges the collector never emitted (a secret whose
// IAM policy was unreadable) is not "nothing depends on it" either, and a
// non-destructive fix on it never reaches the safe band.
func TestAssessImpact_UnreadSeedDependents(t *testing.T) {
	for _, tc := range []struct {
		known     string
		wantKnown bool
	}{
		{known: "false", wantKnown: false},
		{known: "true", wantKnown: true},
	} {
		t.Run("accessors_known="+tc.known, func(t *testing.T) {
			seed := asset.Asset{Type: "gcp_secret", Metadata: map[string]string{asset.MetaAccessorsKnown: tc.known, "inactive": "true"}}
			imp := assessImpact(ContextPack{}, seed, nil, true)
			require.Equal(t, tc.wantKnown, imp.DependentsKnown)
			if tc.wantKnown {
				require.Equal(t, SafetySafe, safetyBand(ClassModify, imp, ExposureFlags{}, Provenance{}))
				return
			}
			require.NotContains(t, joinSignals(imp.Signals), "(0 dependents)")
			require.Contains(t, imp.PromptLines()[0], "dependents=unknown")
			require.Equal(t, SafetyCaution, safetyBand(ClassModify, imp, ExposureFlags{}, Provenance{}))
		})
	}
}

// AWS depends on a service-linked role invisibly, so zero inbound edges is
// unknown, and a destructive fix on it is never banded safe.
func TestAssessImpact_ServiceLinkedRoleDependentsUnknown(t *testing.T) {
	for _, tc := range []struct {
		name      string
		seed      asset.Asset
		wantKnown bool
	}{
		{"service-linked by ARN", asset.Asset{ID: "arn:aws:iam::111122223333:role/aws-service-role/ecs.amazonaws.com/AWSServiceRoleForECS", Type: "iam_role"}, false},
		{"service-linked by path", asset.Asset{ID: "r", Type: "iam_role", Metadata: map[string]string{"path": "/aws-service-role/ecs.amazonaws.com/"}}, false},
		{"identity center by ARN", asset.Asset{ID: "arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef", Type: "iam_role"}, false},
		{"identity center by path", asset.Asset{ID: "r", Type: "iam_role", Metadata: map[string]string{"path": "/aws-reserved/sso.amazonaws.com/"}}, false},
		{"ordinary role", asset.Asset{ID: "arn:aws:iam::111122223333:role/deploy", Type: "iam_role", Metadata: map[string]string{"path": "/"}}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			imp := assessImpact(ContextPack{}, tc.seed, nil, true)
			require.Equal(t, tc.wantKnown, imp.DependentsKnown)
			if !tc.wantKnown {
				require.Contains(t, imp.PromptLines()[0], "dependents=unknown")
				require.Equal(t, SafetyRisky, safetyBand(ClassDestroy, imp, ExposureFlags{PeersKnown: true, EdgeKnown: true}, Provenance{}))
			}
		})
	}
}

// A load balancer that routes to the resource is a dependent.
func TestDependentsOf_CountsRoutesTo(t *testing.T) {
	svc := &Service{lineage: fakeTypedLineage{byType: map[string][]asset.Edge{
		"routes_to": {{SrcID: "alb", DstID: "svc", EdgeType: "routes_to"}},
	}}}
	edges, known := svc.dependentsOf(context.Background(), "svc")
	require.True(t, known)
	require.Equal(t, 1, assessImpact(ContextPack{}, asset.Asset{Type: "ecs_service"}, edges, known).Dependents)
}

// modelledSeed is a resource whose dependents the graph models, so a zero
// count read for it is a measurement.
var modelledSeed = asset.Asset{Type: "ecs_service"}

// A world-open security group with a running instance behind it: the instance
// is protected_by the group and a member of it (connected_via_sg). Tightening
// the rules can cut that instance off, so it is a dependent, counted once. Not
// every member type has an edge, so the count is a floor, and an empty group
// is unknown, never 0.
func TestDependentsOf_SecurityGroupMembersAreDependents(t *testing.T) {
	svc := &Service{lineage: fakeTypedLineage{byType: map[string][]asset.Edge{
		"protected_by":     {{SrcID: "i-0example", DstID: "sg-0example", EdgeType: "protected_by"}},
		"connected_via_sg": {{SrcID: "i-0example", DstID: "sg-0example", EdgeType: "connected_via_sg"}},
	}}}
	edges, known := svc.dependentsOf(context.Background(), "sg-0example")
	require.True(t, known)
	sg := asset.Asset{ID: "sg-0example", Type: "security_group"}
	imp := assessImpact(ContextPack{}, sg, edges, known)
	require.True(t, imp.DependentsKnown)
	require.True(t, imp.DependentsLowerBound)
	require.Equal(t, 1, imp.Dependents)
	require.Contains(t, joinSignals(imp.Signals), "at least 1 asset(s) depend on this")
	require.Contains(t, imp.PromptLines()[0], "dependents=at least 1")
	require.Equal(t, SafetyRisky, safetyBand(ClassDestroy, imp, ExposureFlags{PeersKnown: true, EdgeKnown: true}, Provenance{}))

	empty := assessImpact(ContextPack{}, sg, nil, true)
	require.False(t, empty.DependentsKnown, "a group with no member edge may still front a VPC endpoint")
	require.NotContains(t, joinSignals(empty.Signals), "(0 dependents)")
}

// An image some workloads run with no edge (an image-packaged Lambda, an EKS
// cluster with no workload inventory): the workloads it does show are at
// least that many, and none shown is unknown, never 0 and never safe.
func TestAssessImpact_ImageDependentsAreAFloor(t *testing.T) {
	img := asset.Asset{ID: "image/example:v1", Type: "container_image"}
	runners := []asset.Edge{{SrcID: "svc-a", EdgeType: "runs_image"}, {SrcID: "svc-b", EdgeType: "runs_image"}}
	imp := assessImpact(ContextPack{}, img, runners, true)
	require.True(t, imp.DependentsKnown)
	require.True(t, imp.DependentsLowerBound)
	require.Contains(t, joinSignals(imp.Signals), "at least 2 asset(s) depend on this")

	none := assessImpact(ContextPack{}, img, nil, true)
	require.False(t, none.DependentsKnown)
	require.NotEqual(t, SafetySafe, safetyBand(ClassModify, none, ExposureFlags{PeersKnown: true, EdgeKnown: true}, Provenance{}))
}

// A load balancer or public address is pointed at from DNS outside the
// connected zones, CDN origins and ingress hostnames, none of which carry an
// edge. An estate with one private zone read "0 dependents, known" on every
// internet-facing LB, and the reasoner wrote "nothing depends on it". Zero is
// unknown with the gap named; a positive count is a floor.
func TestAssessImpact_PublicAddressDependentsNeverAMeasuredZero(t *testing.T) {
	dns := []asset.Edge{{SrcID: "dns-a", EdgeType: "dns_points_to"}}
	for _, tc := range []struct {
		typ       string
		deps      []asset.Edge
		wantKnown bool
		wantLine  string
	}{
		{"load_balancer", nil, false, "dependents unknown — DNS records outside the connected zones, CDN origins (CloudFront)"},
		{"elastic_ip", nil, false, "Kubernetes ingress hostnames"},
		{"gcp_forwarding_rule", nil, false, "dependents unknown"},
		{"azure_public_ip", nil, false, "dependents unknown"},
		{"load_balancer", dns, true, "at least 1 asset(s) depend on this (a DNS record resolves to it), and more may: DNS records outside"},
		{"elastic_ip", dns, true, "at least 1 asset(s) depend on this"},
	} {
		t.Run(fmt.Sprintf("%s/%d", tc.typ, len(tc.deps)), func(t *testing.T) {
			imp := assessImpact(ContextPack{}, asset.Asset{ID: "lb-0example", Type: tc.typ}, tc.deps, true)
			require.Equal(t, tc.wantKnown, imp.DependentsKnown)
			require.Equal(t, tc.wantKnown, imp.DependentsLowerBound, "a known count is only ever a floor")
			signals := joinSignals(imp.Signals)
			require.Contains(t, signals, tc.wantLine)
			require.NotContains(t, signals, "(0 dependents)")
			require.NotContains(t, imp.PromptLines()[0], "dependents=0")
			require.NotEqual(t, SafetySafe, safetyBand(ClassModify, imp, ExposureFlags{PeersKnown: true, EdgeKnown: true}, Provenance{}))
		})
	}
	// A failed read keeps the generic unknown line, not the gap.
	failed := assessImpact(ContextPack{}, asset.Asset{ID: "lb-0example", Type: "load_balancer"}, nil, false)
	require.Empty(t, failed.DependentsUnknownReason)
}

// The dependents read stops at MaxDependentEdges+1 edges: a read that came
// back full was cut, so its count is a floor.
func TestAssessImpact_CappedDependentsAreAFloor(t *testing.T) {
	edges := make([]asset.Edge, graphschema.MaxDependentEdges+1)
	for i := range edges {
		edges[i] = asset.Edge{SrcID: fmt.Sprintf("pod-%d", i), EdgeType: "targets"}
	}
	imp := assessImpact(ContextPack{}, modelledSeed, edges, true)
	require.True(t, imp.DependentsKnown)
	require.True(t, imp.DependentsLowerBound)
	require.Contains(t, impactDepsFingerprint(imp), ">=")

	whole := assessImpact(ContextPack{}, modelledSeed, edges[:graphschema.MaxDependentEdges], true)
	require.False(t, whole.DependentsLowerBound)
}

// A type no dependent edge lands on (an instance behind a target group, a
// bucket an application reads) read zero edges because none are modelled: its
// dependents are unknown, never 0, and a fix on it is never banded safe.
func TestAssessImpact_UnmodelledTypeDependentsUnknown(t *testing.T) {
	for _, typ := range []string{"ec2_instance", "s3_bucket", "iam_user", ""} {
		t.Run(typ, func(t *testing.T) {
			imp := assessImpact(ContextPack{}, asset.Asset{ID: "r-0example", Type: typ}, nil, true)
			require.False(t, imp.DependentsKnown)
			require.Contains(t, joinSignals(imp.Signals), "dependents unknown")
			require.NotContains(t, joinSignals(imp.Signals), "(0 dependents)")
			require.Contains(t, imp.PromptLines()[0], "dependents=unknown")
			require.NotEqual(t, SafetySafe, safetyBand(ClassModify, imp, ExposureFlags{PeersKnown: true, EdgeKnown: true}, Provenance{}))
		})
	}
}

func TestAssessImpact_UnusedSignals(t *testing.T) {
	t.Run("stale is unused", func(t *testing.T) {
		imp := assessImpact(ContextPack{Provenance: Provenance{AgeBucket: "stale"}}, asset.Asset{}, nil, true)
		require.True(t, imp.Unused)
		require.Contains(t, joinSignals(imp.Signals), "stale")
	})

	t.Run("inactive IAM principal is unused", func(t *testing.T) {
		seed := asset.Asset{Metadata: map[string]string{"inactive": "true"}}
		imp := assessImpact(ContextPack{}, seed, nil, true)
		require.True(t, imp.Unused)
		require.Contains(t, joinSignals(imp.Signals), "inactive")
	})

	t.Run("password never used", func(t *testing.T) {
		seed := asset.Asset{Metadata: map[string]string{"password_last_used_days": "-1"}}
		imp := assessImpact(ContextPack{}, seed, nil, true)
		require.Contains(t, joinSignals(imp.Signals), "never been used")
	})

	t.Run("orphan workload flags evidence but is NOT promoted to unused", func(t *testing.T) {
		// A missing deploys_to edge is a correlation gap, not proof the workload is
		// unused — it must surface as evidence to check, not flip the band to safe.
		seed := asset.Asset{Type: "k8s_pod"}
		imp := assessImpact(ContextPack{Provenance: Provenance{}}, seed, nil, true)
		require.False(t, imp.Unused, "orphan workload must not be auto-marked unused")
		require.Contains(t, joinSignals(imp.Signals), "no repo deploys to this")
	})

	t.Run("workload with a source repo is not an orphan", func(t *testing.T) {
		seed := asset.Asset{Type: "k8s_pod"}
		imp := assessImpact(ContextPack{Provenance: Provenance{SourceRepo: "example/api", SourceCandidates: 1}}, seed, nil, true)
		require.False(t, imp.Unused)
		require.NotContains(t, joinSignals(imp.Signals), "no repo deploys to this")
	})

	t.Run("several equally linked repos: the deploying repo is unknown, not absent", func(t *testing.T) {
		seed := asset.Asset{Type: "k8s_pod"}
		prov := Provenance{SourceConfidence: "low", SourceReason: "name shared by 3 repos", SourceCandidates: 3, AccountID: "1234"}
		imp := assessImpact(ContextPack{Provenance: prov}, seed, nil, true)
		sig := joinSignals(imp.Signals)
		require.Contains(t, sig, "deploying repo unknown — 3 repos match this resource equally (low-confidence: name shared by 3 repos)")
		require.NotContains(t, sig, "no repo deploys to this", "a tie is not a missing link")
		require.Equal(t, FixUnknown, imp.FixLocation.Kind, "a tie must not fall back to the console")
		require.False(t, imp.Unused)
	})

	t.Run("a tie is surfaced when the resource has dependents too", func(t *testing.T) {
		prov := Provenance{SourceConfidence: "medium", SourceCandidates: 2}
		imp := assessImpact(ContextPack{Provenance: prov}, asset.Asset{Type: "k8s_pod"}, []asset.Edge{{SrcID: "dns-a"}}, true)
		require.Contains(t, joinSignals(imp.Signals), "deploying repo unknown — 2 repos match this resource equally (medium-confidence)")
	})

	t.Run("active service with dependents is used", func(t *testing.T) {
		seed := asset.Asset{Type: "k8s_pod"}
		imp := assessImpact(ContextPack{Provenance: Provenance{SourceRepo: "example/api", Environment: "prod"}}, seed, []asset.Edge{{SrcID: "dns-a"}}, true)
		require.False(t, imp.Unused)
		require.Equal(t, 1, imp.Dependents)
	})
}

func TestFixLocationOf(t *testing.T) {
	iacOwner := func(team, conf string) Provenance {
		return Provenance{Connector: "aws", AccountID: "1234", Region: "us-east-1",
			Routed: RoutedOwner{Team: team, Source: string(asset.OwnerSourceIaC), Confidence: conf}}
	}
	tests := []struct {
		name         string
		prov         Provenance
		resourceType string
		wantKind     string
		wantRepo     string
		wantHintIn   string
		wantHintOut  string
	}{
		{
			// Worded as the finding's owner line words the same link: a
			// low-confidence repository is never called the one that declares it.
			name: "a low-confidence linked repo is rebuilt there, not called the declaring repo",
			prov: iacOwner("repo:example/agent", "low"), resourceType: "container_image",
			wantKind: FixSourceRepo, wantRepo: "example/agent",
			wantHintIn:  "Rebuild it from example/agent, linked to it at low confidence, not established as the repository that declares it (verify it is the right repo), and redeploy what runs it",
			wantHintOut: "example/agent, the repository that declares it",
		},
		{
			name: "a high-confidence declaring repo has no caveat",
			prov: iacOwner("repo:example/agent", "high"), resourceType: "container_image",
			wantKind: FixSourceRepo, wantRepo: "example/agent", wantHintIn: "example/agent, the repository that declares it", wantHintOut: "verify",
		},
		{
			name: "an image with a deploying repo is rebuilt from it",
			prov: Provenance{SourceRepo: "example/build", SourceConfidence: "high", SourceCandidates: 1}, resourceType: "container_image",
			wantKind: FixSourceRepo, wantRepo: "example/build", wantHintIn: "Rebuild it from example/build",
		},
		{
			name: "an image with no repository is unknown, never the console",
			prov: Provenance{Connector: "aws", AccountID: "1234"}, resourceType: "container_image",
			wantKind: FixUnknown, wantHintIn: "Rebuild it", wantHintOut: "console",
		},
		{
			name: "a package routed to a team, not a repo, is unknown",
			prov: Provenance{AccountID: "1234", Routed: RoutedOwner{Team: "payments", Source: "tag"}}, resourceType: "package",
			wantKind: FixUnknown, wantHintOut: "console",
		},
		{
			name: "a cloud resource with an IaC owner but no deploying repo keeps the console",
			prov: iacOwner("repo:example/infra", "high"), resourceType: "s3_bucket",
			wantKind: FixCloudConsole, wantHintIn: "AWS console",
		},
		{
			name:       "high-confidence source repo",
			prov:       Provenance{SourceRepo: "example/payments-api", SourceConfidence: "high"},
			wantKind:   FixSourceRepo,
			wantRepo:   "example/payments-api",
			wantHintIn: "redeploy",
		},
		{
			name:       "medium-confidence source repo warns to verify",
			prov:       Provenance{SourceRepo: "example/guess", SourceConfidence: "medium"},
			wantKind:   FixSourceRepo,
			wantRepo:   "example/guess",
			wantHintIn: "verify it is the right repo",
		},
		{
			name:       "low-confidence source repo warns to verify and says why",
			prov:       Provenance{SourceRepo: "example/api", SourceConfidence: "low", SourceReason: "name-only match", SourceCandidates: 1},
			wantKind:   FixSourceRepo,
			wantRepo:   "example/api",
			wantHintIn: "(link is low-confidence: name-only match — verify it is the right repo)",
		},
		{
			name:       "a link with no confidence warns to verify",
			prov:       Provenance{SourceRepo: "example/legacy", SourceCandidates: 1},
			wantKind:   FixSourceRepo,
			wantRepo:   "example/legacy",
			wantHintIn: "(link is of unstated confidence — verify it is the right repo)",
		},
		{
			name:     "several equally linked repos: unknown, never the console",
			prov:     Provenance{Connector: "aws", AccountID: "1234", SourceConfidence: "low", SourceCandidates: 2},
			wantKind: FixUnknown,
		},
		{
			name:       "cloud console fallback when no repo",
			prov:       Provenance{Connector: "aws", AccountID: "1234", Region: "eu-west-1"},
			wantKind:   FixCloudConsole,
			wantHintIn: "AWS console",
		},
		{
			name:     "unknown when nothing to point at",
			prov:     Provenance{},
			wantKind: FixUnknown,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fl := fixLocationOf(tt.prov, tt.resourceType)
			require.Equal(t, tt.wantKind, fl.Kind)
			if tt.wantRepo != "" {
				require.Equal(t, tt.wantRepo, fl.Repo)
			}
			if tt.wantHintIn != "" {
				require.Contains(t, fl.Hint, tt.wantHintIn)
			}
			if tt.wantHintOut != "" {
				require.NotContains(t, fl.Hint, tt.wantHintOut)
			}
		})
	}
}

func TestSafetyBand(t *testing.T) {
	unusedNoDeps := ImpactAssessment{Dependents: 0, DependentsKnown: true, Unused: true}
	usedNoDeps := ImpactAssessment{Dependents: 0, DependentsKnown: true, Unused: false}
	withDeps := ImpactAssessment{Dependents: 3, DependentsKnown: true}
	// unusedUnknownDeps is a stale resource whose dependents read failed:
	// Dependents is 0 only because nothing was measured.
	unusedUnknownDeps := ImpactAssessment{Dependents: 0, DependentsKnown: false, Unused: true}

	prod := Provenance{Env: asset.EnvClassification{Env: asset.EnvProd, Source: "tag:env"}}
	staging := Provenance{Env: asset.EnvClassification{Env: asset.EnvStaging, Source: "tag:env"}}
	dev := Provenance{Env: asset.EnvClassification{Env: asset.EnvDev, Source: "account_id"}}
	unknown := Provenance{Env: asset.EnvClassification{Env: asset.EnvUnknown}}

	tests := []struct {
		name   string
		action ActionClass
		imp    ImpactAssessment
		exp    ExposureFlags
		prov   Provenance
		want   string
	}{
		{"observe is always safe", ClassObserve, withDeps, ExposureFlags{InternetFacing: true}, prod, SafetySafe},
		{"remediate on unused unreferenced is safe", ClassRemediate, unusedNoDeps, ExposureFlags{}, staging, SafetySafe},
		{"modify on unused unreferenced is safe", ClassModify, unusedNoDeps, ExposureFlags{}, staging, SafetySafe},
		{"non-destructive ignores environment", ClassRemediate, unusedNoDeps, ExposureFlags{}, unknown, SafetySafe},
		{"remediate on used active is caution", ClassRemediate, usedNoDeps, ExposureFlags{}, staging, SafetyCaution},
		{"remediate with dependents is caution", ClassRemediate, withDeps, ExposureFlags{}, staging, SafetyCaution},
		{"destroy with dependents is risky", ClassDestroy, withDeps, ExposureFlags{PeersKnown: true, EdgeKnown: true}, staging, SafetyRisky},
		{"isolate on prod is risky", ClassIsolate, usedNoDeps, ExposureFlags{PeersKnown: true, EdgeKnown: true}, prod, SafetyRisky},
		{"destroy on internet-facing is risky", ClassDestroy, usedNoDeps, ExposureFlags{PeersKnown: true, EdgeKnown: true, InternetFacing: true}, staging, SafetyRisky},
		{"destroy on used staging with a complete negative peer read is caution", ClassDestroy, usedNoDeps, ExposureFlags{PeersKnown: true, EdgeKnown: true}, staging, SafetyCaution},
		{"destroy with the exposure-edge read unmeasured is risky", ClassDestroy, unusedNoDeps, ExposureFlags{PeersKnown: true}, staging, SafetyRisky},
		{"destroy on possibly internet-reachable is risky", ClassDestroy, unusedNoDeps, ExposureFlags{PeersKnown: true, EdgeKnown: true, EdgeTier: asset.PublicAccessPossible}, staging, SafetyRisky},
		{"isolate on possibly internet-reachable is risky", ClassIsolate, unusedNoDeps, ExposureFlags{PeersKnown: true, EdgeKnown: true, EdgeTier: asset.PublicAccessPossible}, dev, SafetyRisky},
		{"modify on possibly internet-reachable is not risky", ClassModify, unusedNoDeps, ExposureFlags{PeersKnown: true, EdgeKnown: true, EdgeTier: asset.PublicAccessPossible}, dev, SafetySafe},
		{"destroy on unused isolated staging is not risky", ClassDestroy, unusedNoDeps, ExposureFlags{PeersKnown: true, EdgeKnown: true}, staging, SafetySafe},
		{"destroy on unused isolated dev is not risky", ClassDestroy, unusedNoDeps, ExposureFlags{PeersKnown: true, EdgeKnown: true}, dev, SafetySafe},
		// Fail-closed: a destructive fix on an asset we cannot place is rated
		// as if it were production, never as safe.
		{"destroy on unknown environment is risky", ClassDestroy, unusedNoDeps, ExposureFlags{PeersKnown: true, EdgeKnown: true}, unknown, SafetyRisky},
		{"destroy with a zero-value environment is risky", ClassDestroy, unusedNoDeps, ExposureFlags{PeersKnown: true, EdgeKnown: true}, Provenance{}, SafetyRisky},
		{"the raw label alone does not escape prod caution", ClassIsolate, unusedNoDeps, ExposureFlags{PeersKnown: true, EdgeKnown: true}, Provenance{Environment: "dev"}, SafetyRisky},
		// Fail-closed on unknown dependents: never safe, and a destructive fix
		// is rated as if something depended on it.
		{"remediate on unused with unknown dependents is caution", ClassRemediate, unusedUnknownDeps, ExposureFlags{PeersKnown: true, EdgeKnown: true}, staging, SafetyCaution},
		{"modify on unused with unknown dependents is caution", ClassModify, unusedUnknownDeps, ExposureFlags{PeersKnown: true, EdgeKnown: true}, dev, SafetyCaution},
		{"destroy on unused with unknown dependents is risky", ClassDestroy, unusedUnknownDeps, ExposureFlags{PeersKnown: true, EdgeKnown: true}, dev, SafetyRisky},
		{"zero-value impact is never safe", ClassRemediate, ImpactAssessment{}, ExposureFlags{}, staging, SafetyCaution},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, safetyBand(tt.action, tt.imp, tt.exp, tt.prov))
		})
	}
}

func TestWorstSafetyBand(t *testing.T) {
	require.Equal(t, SafetyRisky, WorstSafetyBand(SafetySafe, SafetyRisky))
	require.Equal(t, SafetyRisky, WorstSafetyBand(SafetyRisky, SafetyCaution))
	require.Equal(t, SafetyCaution, WorstSafetyBand(SafetySafe, SafetyCaution))
	require.Equal(t, SafetySafe, WorstSafetyBand("", SafetySafe), "empty is unknown, does not override a known band")
	require.Equal(t, SafetySafe, WorstSafetyBand(SafetySafe, ""), "empty does not downgrade a known band")
}

// TestBuildContextPack_PopulatesImpact confirms the dependents lookup runs across
// the inbound edge types and lands on pack.Impact.
func TestBuildContextPack_PopulatesImpact(t *testing.T) {
	svc := packSvc()
	svc.lineage = fakeTypedLineage{byType: map[string][]asset.Edge{
		"dns_points_to":    {{SrcID: "dns-a"}},
		"executes_as":      {{SrcID: "workload-x"}},
		"federated_access": {{SrcID: "repo-y"}},
	}}
	br := asset.BlastRadius{Assets: []asset.Asset{{ID: "arn:role/x", Type: "iam_role"}}}
	pack := svc.buildContextPack(context.Background(), finding.Finding{ID: "f1", ResourceID: "arn:role/x"}, br, true, nil, false)
	require.Equal(t, 3, pack.Impact.Dependents)
}

func TestBuildContextPack_NilLineage_DependentsUnknown(t *testing.T) {
	br := asset.BlastRadius{Assets: []asset.Asset{{ID: "arn:role/x", Type: "iam_role"}}}
	pack := packSvc().buildContextPack(context.Background(), finding.Finding{ID: "f1", ResourceID: "arn:role/x"}, br, true, nil, false)
	require.Equal(t, 0, pack.Impact.Dependents)
	require.False(t, pack.Impact.DependentsKnown, "no lineage seam measured nothing — unknown, not zero")
}

// The failure the flag exists for: the dependents read errors on a stale
// resource. Before, that read as "nothing depends on it" + unused, and a
// destroy plan was banded safe.
func TestBuildContextPack_DependentsReadError_NeverSafe(t *testing.T) {
	svc := packSvc()
	svc.lineage = erroringLineage{}
	br := asset.BlastRadius{Assets: []asset.Asset{{ID: "arn:role/x", Type: "iam_role", Metadata: map[string]string{"inactive": "true"}}}}
	pack := svc.buildContextPack(context.Background(), finding.Finding{ID: "f1", ResourceID: "arn:role/x"}, br, true, nil, false)
	require.False(t, pack.Impact.DependentsKnown)
	require.True(t, pack.Impact.Unused)
	require.Equal(t, SafetyCaution, SafetyBandFor(ClassRemediate, pack), "the read path must not band unknown dependents safe")
	require.Equal(t, SafetyRisky, SafetyBandFor(ClassDestroy, pack))
}

func TestFingerprintExtra_DependentsChangeFlipsHash(t *testing.T) {
	base := ContextPack{Impact: ImpactAssessment{Dependents: 0, DependentsKnown: true}}
	changed := ContextPack{Impact: ImpactAssessment{Dependents: 2, DependentsKnown: true}}
	unknown := ContextPack{Impact: ImpactAssessment{}}
	require.NotEqual(t, base.fingerprintExtra(), changed.fingerprintExtra(),
		"a change in dependents must re-reason")
	require.NotEqual(t, base.fingerprintExtra(), unknown.fingerprintExtra(),
		"a plan reasoned with unknown dependents must not be reused once they are measured as zero")
}

func TestFingerprintExtra_FactorsUnknownFlipsHash(t *testing.T) {
	measured := ContextPack{FactorsKnown: true}
	unknown := ContextPack{}
	require.NotEqual(t, measured.fingerprintExtra(), unknown.fingerprintExtra(),
		"a plan reasoned while the score factors were unreadable must not be reused once they are read")
	require.Contains(t, unknown.fingerprintExtra(), "factors:unknown")
	require.NotContains(t, measured.fingerprintExtra(), "factors:unknown",
		"a measured pack's fingerprint must not change")
}

// erroringLineage fails every read, standing in for a ClickHouse error.
type erroringLineage struct{}

func (erroringLineage) EdgesInto(context.Context, string, string) ([]asset.Edge, error) {
	return nil, errors.New("clickhouse: timeout")
}

func (erroringLineage) EdgesIntoTypes(context.Context, string, []string) ([]asset.Edge, error) {
	return nil, errors.New("clickhouse: timeout")
}

func (erroringLineage) ExposureAssessByID(context.Context, string) (string, asset.ExposureUnknown, error) {
	return asset.ExposureTierUnknown, asset.ExposureUnknownReadFailed, errors.New("clickhouse: timeout")
}

func (erroringLineage) EdgesOut(context.Context, string, string) ([]asset.Edge, error) {
	return nil, errors.New("clickhouse: timeout")
}

// fakeTypedLineage returns different edges per edge type, unlike fakeLineage.
type fakeTypedLineage struct{ byType map[string][]asset.Edge }

// ExposureAssessByID stands in for a fresh sweep that drew no exposure.
func (fakeTypedLineage) ExposureAssessByID(context.Context, string) (string, asset.ExposureUnknown, error) {
	return asset.PublicAccessNone, "", nil
}

func (f fakeTypedLineage) EdgesOut(context.Context, string, string) ([]asset.Edge, error) {
	return nil, nil
}

func (f fakeTypedLineage) EdgesInto(_ context.Context, _ string, edgeType string) ([]asset.Edge, error) {
	return f.byType[edgeType], nil
}

func (f fakeTypedLineage) EdgesIntoTypes(_ context.Context, _ string, edgeTypes []string) ([]asset.Edge, error) {
	var out []asset.Edge
	for _, t := range edgeTypes {
		out = append(out, f.byType[t]...)
	}
	return out, nil
}

func joinSignals(s []string) string {
	out := ""
	for _, l := range s {
		out += l + "\n"
	}
	return out
}

// TestDependentEdgeTypesMatchTheSharedDeclaration pins that the reasoner's
// dependents question is the SAME question enrich asks for safety_class.
//
// They diverged once and it was documented rather than fixed: enrich widened to
// ten edge types, this file kept the original three, and the product showed a
// role with 40 dependents next to a remediation plan generated from a prompt that
// said nothing depended on it. Respond is the domain that mutates cloud state, so
// it was the one with the wrong number. The alignment moves a large share of
// resources carrying open findings from "nothing depends on this" to a real
// count in the reasoner prompt.
//
// This fails if anyone re-localizes the list here rather than editing
// graphschema.DependentEdgeTypes.
func TestDependentEdgeTypesMatchTheSharedDeclaration(t *testing.T) {
	require.Equal(t, graphschema.DependentEdgeTypes, dependentEdgeTypes,
		"respond and enrich must ask one question: edit graphschema.DependentEdgeTypes, not a local copy")
	require.Greater(t, len(dependentEdgeTypes), 3,
		"the original three ({dns_points_to, executes_as, federated_access}) scored every IAM role, "+
			"k8s Role and Service-fronted pod as having zero dependents")
}

// The dependents signal says how they rely on the resource, from the edge
// types actually read: a package an image ships is not "DNS or OIDC access".
func TestAssessImpact_DependentReasonsFollowEdgeTypes(t *testing.T) {
	tests := []struct {
		name string
		deps []asset.Edge
		want string
	}{
		{"image dependency", []asset.Edge{{SrcID: "img", EdgeType: "runs_package"}}, "1 asset(s) depend on this (an image ships it) — confirm"},
		{"workloads running an image", []asset.Edge{
			{SrcID: "svc-a", EdgeType: "runs_image"}, {SrcID: "svc-b", EdgeType: "runs_container"},
		}, "2 asset(s) depend on this (a workload runs it) — confirm"},
		{"dns and workload, registry order", []asset.Edge{
			{SrcID: "pod", EdgeType: "executes_as"}, {SrcID: "rec", EdgeType: "dns_points_to"},
		}, "2 asset(s) depend on this (a DNS record resolves to it; a workload runs as it) — confirm"},
		{"repeated type named once", []asset.Edge{
			{SrcID: "a", EdgeType: "routes_to"}, {SrcID: "b", EdgeType: "routes_to"},
		}, "2 asset(s) depend on this (a load balancer or ingress forwards to it) — confirm"},
		{"unknown edge type adds no reason", []asset.Edge{{SrcID: "x", EdgeType: "mystery"}}, "1 asset(s) depend on this — confirm"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			imp := assessImpact(ContextPack{}, modelledSeed, tt.deps, true)
			require.Contains(t, joinSignals(imp.Signals), tt.want)
		})
	}
}

// Every dependent edge type has a phrase, so a type added to the registry is
// not silently described as nothing.
func TestDependentReasonCoversRegistry(t *testing.T) {
	for _, et := range dependentEdgeTypes {
		require.NotEmpty(t, dependentReason[et], "dependent edge type %q has no reason phrase", et)
	}
	require.Len(t, dependentReason, len(dependentEdgeTypes))
}

func (erroringLineage) ExposureClaims(context.Context, []string) (map[string]string, error) {
	return nil, nil
}

func (fakeTypedLineage) ExposureClaims(context.Context, []string) (map[string]string, error) {
	return nil, nil
}
