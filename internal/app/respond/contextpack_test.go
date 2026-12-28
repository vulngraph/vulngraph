package respond

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
)

var provNow = time.Date(2026, 6, 14, 0, 0, 0, 0, time.UTC)

func packSvc() *Service { return &Service{now: func() time.Time { return provNow }} }

func TestCVEFixRequiresAdvisoryEvidence(t *testing.T) {
	f := finding.Finding{Source: "supply_chain", CheckID: "CVE-2026-1234", Remediation: "No fixed version published yet; review the advisory."}
	build := func() ContextPack {
		return packSvc().buildContextPack(context.Background(), f, asset.BlastRadius{}, true, nil, false)
	}
	unknown := build()
	require.Empty(t, unknown.CVE.FixedVersion)
	f.Metadata = map[string]string{"fixed_version": "3.1", "fixed_package": "openssl"}
	known := build()
	require.Equal(t, "3.1", known.CVE.FixedVersion)
	require.Equal(t, "openssl 3.1", known.CVE.FixTarget())
	require.NotEqual(t, known.fingerprintExtra(), unknown.fingerprintExtra())
	f.Metadata["fixed_package"] = "openssl-libs"
	require.NotEqual(t, known.fingerprintExtra(), build().fingerprintExtra())
	f.Source = "other"
	require.Empty(t, build().CVE.FixedVersion)
}

func TestAgeBucket(t *testing.T) {
	tests := []struct {
		name       string
		discovered time.Time
		lastSeen   time.Time
		want       string
	}{
		{"zero discovered => unknown", time.Time{}, provNow, ""},
		{"recently discovered => new", provNow.Add(-2 * 24 * time.Hour), provNow, "new"},
		{"long-lived, fresh => established", provNow.Add(-90 * 24 * time.Hour), provNow.Add(-time.Hour), "established"},
		{"not seen in weeks => stale", provNow.Add(-90 * 24 * time.Hour), provNow.Add(-30 * 24 * time.Hour), "stale"},
		{"stale beats new", provNow.Add(-2 * 24 * time.Hour), provNow.Add(-30 * 24 * time.Hour), "stale"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := asset.Asset{DiscoveredAt: tt.discovered, LastSeen: tt.lastSeen}
			require.Equal(t, tt.want, ageBucket(provNow, a))
		})
	}
}

// TestAgeBucket_PrefersFirstDiscoveredAt pins the actual regression: before
// this fix, ageBucket read DiscoveredAt, which every collector re-stamps to
// `now` on every sweep — so a long-established resource whose old
// ReplacingMergeTree versions had merged away quickly was reported "new"
// again on its very next re-collection. A resource
// re-collected seconds ago (DiscoveredAt fresh) but first observed 90 days
// ago (FirstDiscoveredAt old) must read as "established", not "new".
func TestAgeBucket_PrefersFirstDiscoveredAt(t *testing.T) {
	a := asset.Asset{
		FirstDiscoveredAt: provNow.Add(-90 * 24 * time.Hour),
		DiscoveredAt:      provNow, // re-stamped by this sweep's collector
		LastSeen:          provNow,
	}
	require.Equal(t, "established", ageBucket(provNow, a))
}

// TestAgeBucket_FallsBackToDiscoveredAtWhenFirstUnset covers a pre-migration
// row (or a hand-built Asset) that has never had FirstDiscoveredAt pinned —
// DiscoveredAt is still the best available signal, not "unknown".
func TestAgeBucket_FallsBackToDiscoveredAtWhenFirstUnset(t *testing.T) {
	a := asset.Asset{DiscoveredAt: provNow.Add(-2 * 24 * time.Hour), LastSeen: provNow}
	require.Equal(t, "new", ageBucket(provNow, a))
}

func TestProvenanceOf_FromSeedAsset(t *testing.T) {
	seed := asset.Asset{
		AccountID: "1234", Region: "eu-west-1",
		Tags:         map[string]string{"owner": "payments-team", "env": "prod"},
		Metadata:     map[string]string{"prov_connector_type": "aws"},
		DiscoveredAt: provNow.Add(-90 * 24 * time.Hour),
		LastSeen:     provNow,
	}
	p := packSvc().provenanceOf(seed)
	require.Equal(t, "aws", p.Connector)
	require.Equal(t, "1234", p.AccountID)
	require.Equal(t, "eu-west-1", p.Region)
	require.Equal(t, "payments-team", p.Owner)
	require.Equal(t, "prod", p.Environment)
	require.Equal(t, asset.EnvClassification{Env: asset.EnvProd, Source: "tag:env"}, p.Env)
	require.Equal(t, "established", p.AgeBucket)

	// An untagged seed is classified unknown, not left as a blank prod/non-prod.
	require.Equal(t, asset.EnvUnknown, packSvc().provenanceOf(asset.Asset{AccountID: "1234"}).Env.Env)
}

func TestBuildContextPack_DerivesProvenanceFromSeed(t *testing.T) {
	br := asset.BlastRadius{Assets: []asset.Asset{{
		ID: "i-1", AccountID: "9", Metadata: map[string]string{"prov_connector_type": "gcp"},
		Tags: map[string]string{"team": "infra"}, DiscoveredAt: provNow.Add(-time.Hour), LastSeen: provNow,
	}}}
	pack := packSvc().buildContextPack(context.Background(), finding.Finding{ID: "f1", ResourceID: "i-1"}, br, true, nil, false)
	require.Equal(t, "gcp", pack.Provenance.Connector)
	require.Equal(t, "infra", pack.Provenance.Owner)
	require.Equal(t, "new", pack.Provenance.AgeBucket)
}

func TestBuildContextPack_NoSeed_EmptyProvenance(t *testing.T) {
	pack := packSvc().buildContextPack(context.Background(), finding.Finding{ID: "f1"}, asset.BlastRadius{}, true, nil, false)
	require.Equal(t, Provenance{}, pack.Provenance, "no seed asset => empty provenance, graceful degrade")
}

// fakeLineage answers inbound reads with edges and EdgesOut with out, or with
// outErr when set. Its exposure is assessed over out, unknown for why when
// no edge draws it.
type fakeLineage struct {
	edges   []asset.Edge
	out     []asset.Edge
	outErr  error
	intoErr error
	why     asset.ExposureUnknown
}

func (f fakeLineage) ExposureAssessByID(context.Context, string) (string, asset.ExposureUnknown, error) {
	if f.outErr != nil {
		return asset.ExposureTierUnknown, asset.ExposureUnknownReadFailed, f.outErr
	}
	return fakeAssess(f.out, f.why)
}

// fakeAssess is asset.Service.ExposureAssess over edges: a drawn tier is an
// answer, and without one the tier is unknown for why, or none.
func fakeAssess(edges []asset.Edge, why asset.ExposureUnknown) (string, asset.ExposureUnknown, error) {
	if tier := asset.ExposureEdgesTier(edges); tier != asset.PublicAccessNone {
		return tier, "", nil
	}
	if why != "" {
		return asset.ExposureTierUnknown, why, nil
	}
	return asset.PublicAccessNone, "", nil
}

func (f fakeLineage) EdgesOut(context.Context, string, string) ([]asset.Edge, error) {
	return f.out, f.outErr
}

func (f fakeLineage) EdgesInto(context.Context, string, string) ([]asset.Edge, error) {
	return f.edges, f.intoErr
}

func TestSourceCandidatesKnownOnlyWhenRead(t *testing.T) {
	for _, tc := range []struct {
		src   *fakeLineage
		known bool
	}{
		{nil, false},
		{&fakeLineage{intoErr: errors.New("unavailable")}, false},
		{&fakeLineage{}, true},
	} {
		svc := packSvc()
		if tc.src != nil {
			svc.lineage = *tc.src
		} else {
			svc.lineage = nil
		}
		p := Provenance{}
		svc.addSourceRepo(context.Background(), finding.Finding{ResourceID: "resource"}, &p)
		require.Equal(t, tc.known, p.SourceCandidatesKnown)
	}
}

func (f fakeLineage) EdgesIntoTypes(context.Context, string, []string) ([]asset.Edge, error) {
	return f.edges, nil
}

func TestBuildContextPack_SurfacesSourceRepo_PrefersHighConfidence(t *testing.T) {
	svc := packSvc()
	svc.lineage = fakeLineage{edges: []asset.Edge{
		{SrcID: "example/guess", Properties: map[string]string{"confidence": "medium"}},
		{SrcID: "example/payments-api", Properties: map[string]string{"confidence": "high"}},
	}}
	br := asset.BlastRadius{Assets: []asset.Asset{{ID: "prod/pod/x", Type: "k8s_pod"}}}
	pack := svc.buildContextPack(context.Background(), finding.Finding{ID: "f1", ResourceID: "prod/pod/x"}, br, true, nil, false)
	require.Equal(t, "example/payments-api", pack.Provenance.SourceRepo, "high-confidence link wins")
	require.Equal(t, "high", pack.Provenance.SourceConfidence)
}

func deployedBy(repo, conf string, extra ...string) asset.Edge {
	p := map[string]string{}
	if conf != "" {
		p["confidence"] = conf
	}
	for i := 0; i+1 < len(extra); i += 2 {
		p[extra[i]] = extra[i+1]
	}
	return asset.Edge{SrcID: repo, EdgeType: "deploys_to", Properties: p}
}

// The deploying repo is chosen by confidence, never by storage order, and a
// tie at the top names no repo at all.
func TestBuildContextPack_SourceRepoByConfidenceRank(t *testing.T) {
	tests := []struct {
		name       string
		edges      []asset.Edge
		wantRepo   string
		wantConf   string
		wantReason string
		candidates int
	}{
		{name: "no edges"},
		{name: "high", edges: []asset.Edge{deployedBy("org/a", "high")}, wantRepo: "org/a", wantConf: "high", candidates: 1},
		{
			name:     "medium beats a low stored first",
			edges:    []asset.Edge{deployedBy("org/name-only", "low", "evidence", "name_only"), deployedBy("org/ghcr", "medium")},
			wantRepo: "org/ghcr", wantConf: "medium", candidates: 1,
		},
		{
			name:     "low beats an edge with no confidence stored first",
			edges:    []asset.Edge{deployedBy("org/legacy", ""), deployedBy("org/named", "low", "evidence", "name_only")},
			wantRepo: "org/named", wantConf: "low", wantReason: "name-only match", candidates: 1,
		},
		{name: "absent confidence alone", edges: []asset.Edge{deployedBy("org/legacy", "")}, wantRepo: "org/legacy", candidates: 1},
		{
			name: "a short name shared by several repos names none of them",
			edges: []asset.Edge{
				deployedBy("org-b/api", "low", "evidence", "name_only", "ambiguous_repos", "2"),
				deployedBy("org-a/api", "low", "evidence", "name_only", "ambiguous_repos", "2"),
			},
			wantConf: "low", wantReason: "name shared by 2 repos", candidates: 2,
		},
		{
			name:     "two medium links tie",
			edges:    []asset.Edge{deployedBy("org/b", "medium"), deployedBy("org/a", "medium")},
			wantConf: "medium", candidates: 2,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := packSvc()
			svc.lineage = fakeLineage{edges: tt.edges}
			br := asset.BlastRadius{Assets: []asset.Asset{{ID: "prod/pod/x", Type: "k8s_pod"}}}
			p := svc.buildContextPack(context.Background(), finding.Finding{ID: "f1", ResourceID: "prod/pod/x"}, br, true, nil, false).Provenance
			require.Equal(t, tt.wantRepo, p.SourceRepo)
			require.Equal(t, tt.wantConf, p.SourceConfidence)
			require.Equal(t, tt.wantReason, p.SourceReason)
			require.Equal(t, tt.candidates, p.SourceCandidates)
		})
	}
}

// A pod with several executes_as edges of differing backing: the identity
// chain names the best-backed role whatever order the blast walk returned them
// in. An annotation the cloud side refuses is a claims_identity edge, which
// names no identity at all — alone or beside a backed one.
func TestBuildIdentityLinks_ExecutesAsByConfidenceRank(t *testing.T) {
	executesAs := func(role, conf string) asset.Edge {
		return asset.Edge{SrcID: "pod", DstID: role, EdgeType: "executes_as", Properties: map[string]string{"confidence": conf}}
	}
	refusedClaim := asset.Edge{SrcID: "pod", DstID: "role/refused", EdgeType: "claims_identity",
		Properties: map[string]string{"confidence": "low", "basis": "annotation_not_trusted"}}
	tests := []struct {
		name  string
		edges []asset.Edge
		want  string
	}{
		{"a refused claim beside a trusted role", []asset.Edge{refusedClaim, executesAs("role/trusted", "high")}, "role/trusted"},
		{"high after low", []asset.Edge{executesAs("role/refused", "low"), executesAs("role/trusted", "high")}, "role/trusted"},
		{"medium after low", []asset.Edge{executesAs("role/refused", "low"), executesAs("role/unverified", "medium")}, "role/unverified"},
		{"equal rank is deterministic", []asset.Edge{executesAs("role/z", "medium"), executesAs("role/a", "medium")}, "role/a"},
		{"a cloud-configured role with no confidence", []asset.Edge{{SrcID: "pod", DstID: "role/lambda", EdgeType: "executes_as"}}, "role/lambda"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			links := packSvc().buildIdentityLinks(context.Background(), "pod", asset.BlastRadius{Edges: tt.edges})
			require.NotNil(t, links)
			require.Equal(t, tt.want, links.ExecutesAsID)
		})
	}

	require.Nil(t, packSvc().buildIdentityLinks(context.Background(), "pod", asset.BlastRadius{Edges: []asset.Edge{refusedClaim}}),
		"a refused claim alone names no identity")
}

func TestBuildContextPack_NoLineage_NoSourceRepo(t *testing.T) {
	br := asset.BlastRadius{Assets: []asset.Asset{{ID: "prod/pod/x", Type: "k8s_pod"}}}
	pack := packSvc().buildContextPack(context.Background(), finding.Finding{ID: "f1", ResourceID: "prod/pod/x"}, br, true, nil, false)
	require.Empty(t, pack.Provenance.SourceRepo, "nil lineage seam => no source repo")
}

func TestBuildContextPack_NonWorkloadSeed_SkipsLineageLookup(t *testing.T) {
	svc := packSvc()
	svc.lineage = fakeLineage{edges: []asset.Edge{
		{SrcID: "example/whatever", Properties: map[string]string{"confidence": "high"}},
	}}
	// A non-workload seed (an S3 bucket) must not trigger the inbound-edge lookup,
	// even though the fake would return a match — deploys_to only points at workloads.
	br := asset.BlastRadius{Assets: []asset.Asset{{ID: "arn:s3:bucket", Type: "s3_bucket"}}}
	pack := svc.buildContextPack(context.Background(), finding.Finding{ID: "f1", ResourceID: "arn:s3:bucket"}, br, true, nil, false)
	require.Empty(t, pack.Provenance.SourceRepo, "non-workload seed => lineage lookup skipped (off the CH hot path)")
}

func TestFingerprintExtra_IdentityChangeFlipsHash(t *testing.T) {
	withRoleA := ContextPack{Identity: &IdentityLinks{ExecutesAsID: "arn:role-a"}}
	withRoleB := ContextPack{Identity: &IdentityLinks{ExecutesAsID: "arn:role-b"}}
	require.NotEqual(t, withRoleA.fingerprintExtra(), withRoleB.fingerprintExtra(),
		"different execution identity must change fingerprint")
}

func TestFingerprintExtra_SupplyChainRepoSwapFlipsHash(t *testing.T) {
	sc1 := ContextPack{SupplyChain: &SupplyChainPath{RepoIDs: []string{"github.com/org/repo-a"}}}
	sc2 := ContextPack{SupplyChain: &SupplyChainPath{RepoIDs: []string{"github.com/org/repo-b"}}}
	require.NotEqual(t, sc1.fingerprintExtra(), sc2.fingerprintExtra(),
		"different repo (same count) must change fingerprint — count-only would miss this")
}

func TestFingerprintExtra_ProvenanceChangeFlipsHash(t *testing.T) {
	base := ContextPack{Provenance: Provenance{Connector: "aws", Owner: "team-a", Environment: "prod", AgeBucket: "established"}}
	ownerChanged := base
	ownerChanged.Provenance.Owner = "team-b"
	require.NotEqual(t, base.fingerprintExtra(), ownerChanged.fingerprintExtra(),
		"owner change must change the fingerprint inputs")

	// A bucketed age is stable across a within-bucket timestamp tick: same bucket => same extra.
	same := base
	require.Equal(t, base.fingerprintExtra(), same.fingerprintExtra())
}

// erroringPeers always fails List — simulates the peer-findings query error
// path that must leave ExposureFlags.PeersKnown false, not silently
// indistinguishable from a query that found zero peers.
type erroringPeers struct{ err error }

func (p erroringPeers) List(context.Context, finding.Filter) ([]finding.Finding, error) {
	return nil, p.err
}

// TestBuildContextPack_PeersQueryErrorLeavesPeersUnknown: a failed peer-findings query must set
// Exposure.PeersKnown=false, not leave InternetFacing/Privileged at their
// zero value with no way to tell "queried, found nothing" apart from "never
// successfully queried at all".
func TestBuildContextPack_PeersQueryErrorLeavesPeersUnknown(t *testing.T) {
	svc := &Service{now: func() time.Time { return provNow }, peers: erroringPeers{err: errors.New("ch down")}}
	pack := svc.buildContextPack(context.Background(), finding.Finding{ID: "f1", ResourceID: "i-1"}, asset.BlastRadius{}, true, nil, false)
	require.False(t, pack.Exposure.PeersKnown, "a failed peer query must leave PeersKnown false")
	require.False(t, pack.Exposure.InternetFacing, "no exposure claim can be made on an unmeasured peer set")
}

// The mirror case: a SUCCESSFUL query that simply finds no peers is real
// evidence, not an unmeasured state, so PeersKnown must be true.
func TestBuildContextPack_NoPeersFoundIsKnown(t *testing.T) {
	svc := &Service{now: func() time.Time { return provNow }, peers: erroringPeers{err: nil}}
	pack := svc.buildContextPack(context.Background(), finding.Finding{ID: "f1", ResourceID: "i-1"}, asset.BlastRadius{}, true, nil, false)
	require.True(t, pack.Exposure.PeersKnown, "a successful query that found nothing IS a measurement")
}

// TestContext_PeersQueryErrorLeavesPeersUnknown is the peers-known
// fix: TestBuildContextPack_PeersQueryErrorLeavesPeersUnknown
// above exercises buildContextPack directly, but the REAL, ONLY production
// caller is Service.Context (internal/jobs/adjudicate.go calls it, never
// buildContextPack directly) — and Context used to normalize a failed peer
// query into an empty-but-non-nil slice before handing it to
// buildContextPack as prefetchedPeers, which made buildContextPack default
// peersKnown=true regardless of what actually happened. This test would
// have passed even with that bug present if it only checked
// buildContextPack; it must go through Context() itself.
func TestContext_PeersQueryErrorLeavesPeersUnknown(t *testing.T) {
	svc := NewReadService(fakeBlast{n: 3}, erroringPeers{err: errors.New("ch down")}, nil)
	pack, err := svc.Context(context.Background(), finding.Finding{ID: "f1", ResourceID: "i-1"})
	require.NoError(t, err)
	require.False(t, pack.Exposure.PeersKnown,
		"a failed peer query inside Context must leave PeersKnown false, not a successful-empty result")
}

// The mirror case at the Context level: a successful empty query IS known.
func TestContext_NoPeersFoundIsKnown(t *testing.T) {
	svc := NewReadService(fakeBlast{n: 3}, erroringPeers{err: nil}, nil)
	pack, err := svc.Context(context.Background(), finding.Finding{ID: "f1", ResourceID: "i-1"})
	require.NoError(t, err)
	require.True(t, pack.Exposure.PeersKnown)
}

// panickingPeers always panics inside List — simulates a nil-map dereference
// or a driver panic, as opposed to erroringPeers' clean error return.
type panickingPeers struct{}

func (panickingPeers) List(context.Context, finding.Filter) ([]finding.Finding, error) {
	panic("simulated peer-findings panic")
}

// TestContext_PeersPanicLeavesPeersUnknown is the regression test for a gap
// where Context's peersKnown starts true
// (correct for "the peers goroutine never even ran" — s.peers nil or no
// ResourceID) and the peers goroutine's recover() logged a panic but never
// set peersKnown=false, so a panic fell through to the SAME true default
// meant for "nothing to know" — reading a genuine panic as "successfully
// queried, found nothing", the exact known-ness gap the error branch two
// lines away exists to close. The blast goroutine never had this gap:
// blastKnown's zero value is false, so a panic there already defaulted safe.
func TestContext_PeersPanicLeavesPeersUnknown(t *testing.T) {
	svc := NewReadService(fakeBlast{n: 3}, panickingPeers{}, nil)
	pack, err := svc.Context(context.Background(), finding.Finding{ID: "f1", ResourceID: "i-1"})
	require.NoError(t, err, "a panic in the peers goroutine must not propagate out of Context")
	require.False(t, pack.Exposure.PeersKnown, "a panicked peer query must leave PeersKnown false, not a successful-empty result")
}

func TestFindingContextRequiresCurrentPublicAccessEvidence(t *testing.T) {
	svc := &Service{now: func() time.Time { return provNow }}
	subject := finding.Finding{ID: "subject", ResourceID: "bucket"}
	witness := finding.Finding{ID: "peer", ResourceID: subject.ResourceID, Source: "cspm",
		Type: "exposure", CheckID: "aws-s3-public-bucket", Severity: finding.SeverityHigh}
	possible, moved, closed := witness, witness, witness
	possible.Severity = finding.SeverityMedium
	moved.ResourceID = "elsewhere"
	closed.ResolvedAt = time.Now()
	for _, tc := range []struct {
		name             string
		subject          finding.Finding
		peers            []finding.Finding
		facing, complete bool
	}{
		{"missing guardrail", subject, []finding.Finding{possible}, false, true},
		{"confirmed access", subject, []finding.Finding{witness}, true, true},
		{"moved or closed", subject, []finding.Finding{moved, closed}, false, true},
		{"subject is the witness", witness, []finding.Finding{witness}, true, true},
		{"page boundary", subject, make([]finding.Finding, finding.DefaultLimit), false, false},
		{"positive in incomplete page", subject, append([]finding.Finding{witness}, make([]finding.Finding, finding.DefaultLimit-1)...), true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pack := svc.buildContextPack(t.Context(), tc.subject, asset.BlastRadius{}, false, tc.peers, true)
			require.Equal(t, tc.facing, pack.Exposure.InternetFacing)
			require.Equal(t, tc.complete, pack.Exposure.PeersKnown)
		})
	}
}

func TestContextNoPeerReaderCannotClearObservedAccess(t *testing.T) {
	svc := NewReadService(fakeBlast{n: 0}, nil, nil)
	f := finding.Finding{ID: "bucket-check", ResourceID: "bucket", Source: "cspm",
		Type: "exposure", CheckID: "aws-s3-public-bucket", Severity: finding.SeverityHigh}
	pack, err := svc.Context(t.Context(), f)
	require.NoError(t, err)
	facing, privileged := pack.Exposure.Observations()
	require.Equal(t, "true", facing)
	require.Equal(t, "unknown", privileged)
	require.False(t, pack.Exposure.PeersKnown)
}

// The provenance owner reads the operator's OWNER_TAG_KEYS, so the reasoner
// names the owner alerts route to; without them an unknown key reads as no owner.
func TestProvenanceOwner_UsesConfiguredTagKeys(t *testing.T) {
	custom := asset.OwnerTagKeys([]string{"cost-center"})
	tests := []struct {
		name string
		tags map[string]string
		keys []string
		want string
	}{
		{name: "custom key configured", tags: map[string]string{"cost-center": "cc-42"}, keys: custom, want: "cc-42"},
		{name: "custom key not configured", tags: map[string]string{"cost-center": "cc-42"}, keys: nil, want: ""},
		{name: "custom key outranks the defaults", tags: map[string]string{"cost-center": "cc-42", "owner": "payments"}, keys: custom, want: "cc-42"},
		{name: "default key with custom keys configured", tags: map[string]string{"owner": "payments"}, keys: custom, want: "payments"},
		{name: "default key unchanged by default config", tags: map[string]string{"team": "infra"}, keys: nil, want: "infra"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := packSvc().WithOwnerTagKeys(tt.keys)
			require.Equal(t, tt.want, svc.provenanceOf(asset.Asset{Tags: tt.tags}).Owner)
		})
	}
}

// A public repository is a reasoning input of its own: it moves the change
// fingerprint, and leaves every other finding's fingerprint as it was.
func TestFingerprintExtra_PublicRepositoryOnlyWhenSet(t *testing.T) {
	var p ContextPack
	before := p.fingerprintExtra()
	for _, e := range before {
		require.NotContains(t, e, "public_repo", "an unset flag adds nothing, so no other finding re-reasons")
	}
	p.Exposure.PublicRepository = true
	require.Contains(t, p.fingerprintExtra(), "exp:public_repo=true")
}

// A public repository discloses source: the github-public-repo finding, on
// the finding itself or as a peer, is the public_repository signal and never
// internet exposure, so an IaC finding in a public repo is not internet-facing.
func TestBuildContextPack_PublicRepositoryIsNotInternetFacing(t *testing.T) {
	const repoID = "org/zmij"
	public := finding.Finding{ID: "pub", Source: "cspm", Type: "exposure", CheckID: "github-public-repo", ResourceID: repoID, Severity: finding.SeverityMedium}
	iac := finding.Finding{ID: "iac-1", Source: "iac", ResourceType: "github_repo", ResourceID: repoID}
	svc := &Service{now: func() time.Time { return provNow }}
	for name, tc := range map[string]struct {
		f     finding.Finding
		peers []finding.Finding
	}{
		"as a peer":      {iac, []finding.Finding{iac, public}},
		"as the finding": {public, []finding.Finding{public}},
	} {
		t.Run(name, func(t *testing.T) {
			pack := svc.buildContextPack(context.Background(), tc.f, asset.BlastRadius{}, true, tc.peers, true)
			require.False(t, pack.Exposure.InternetFacing)
			require.True(t, pack.Exposure.PublicRepository)
		})
	}
}

func exposedEdge(props map[string]string) asset.Edge {
	return asset.Edge{SrcID: "svc", DstID: "internet", EdgeType: "exposed_to_internet", Properties: props}
}

// A service behind an internet-facing load balancer carries an
// exposed_to_internet edge and no exposure finding. The pack must read it as
// exposed, and must never state "not internet-facing" when the edge read failed.
func TestBuildContextPack_ExposureFromGraphEdge(t *testing.T) {
	confirmed := map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessConfirmed}
	possible := map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessPossible}
	none := map[string]string{asset.EdgePropPublicAccess: asset.PublicAccessNone}
	tests := []struct {
		name       string
		lineage    Lineage
		resourceID string
		wantFacing bool
		wantTier   string
		wantKnown  bool
		wantRender string
	}{
		{"confirmed edge, no exposure finding", fakeLineage{out: []asset.Edge{exposedEdge(confirmed)}}, "svc", true, asset.PublicAccessConfirmed, true, "true"},
		{"untiered edge is possible, not confirmed", fakeLineage{out: []asset.Edge{exposedEdge(nil)}}, "svc", false, asset.PublicAccessPossible, true, "possible"},
		{"possible tier is not confirmed", fakeLineage{out: []asset.Edge{exposedEdge(possible)}}, "svc", false, asset.PublicAccessPossible, true, "possible"},
		{"strongest tier wins", fakeLineage{out: []asset.Edge{exposedEdge(possible), exposedEdge(confirmed)}}, "svc", true, asset.PublicAccessConfirmed, true, "true"},
		{"observed none tier", fakeLineage{out: []asset.Edge{exposedEdge(none)}}, "svc", false, asset.PublicAccessNone, true, "false"},
		{"read, no edge", fakeLineage{}, "svc", false, asset.PublicAccessNone, true, "false"},
		// Without a fresh exposure sweep the edges have aged out of every
		// read: none of them is no answer, as asset.ExposureTier decides it.
		{"no edge, no fresh sweep", fakeLineage{why: asset.ExposureUnknownNoSweep}, "svc", false, "", false, "unknown"},
		{"observed none tier, no fresh sweep", fakeLineage{out: []asset.Edge{exposedEdge(none)}, why: asset.ExposureUnknownNoSweep}, "svc", false, "", false, "unknown"},
		{"a drawn edge is evidence without a fresh sweep", fakeLineage{out: []asset.Edge{exposedEdge(confirmed)}, why: asset.ExposureUnknownNoSweep}, "svc", true, asset.PublicAccessConfirmed, true, "true"},
		// Every other reason asset.ExposureTier is unknown is unknown here too.
		{"type no rule evaluates", fakeLineage{why: asset.ExposureUnknownNotEvaluated}, "svc", false, "", false, "unknown"},
		{"metadata claims exposure", fakeLineage{why: asset.ExposureUnknownClaimed}, "svc", false, "", false, "unknown"},
		{"dead ephemeral asset", fakeLineage{why: asset.ExposureUnknownEphemeralGone}, "svc", false, "", false, "unknown"},
		{"first seen after the sweep's view", fakeLineage{why: asset.ExposureUnknownNewAsset}, "svc", false, "", false, "unknown"},
		{"collected again after the sweep's view", fakeLineage{why: asset.ExposureUnknownRewritten}, "svc", false, "", false, "unknown"},
		{"no asset row", fakeLineage{why: asset.ExposureUnknownNotInInventory}, "svc", false, "", false, "unknown"},
		{"edge read failed", fakeLineage{outErr: errors.New("clickhouse: timeout")}, "svc", false, "", false, "unknown"},
		{"no lineage seam", nil, "svc", false, "", false, "unknown"},
		{"no resource has nothing to read", nil, "", false, asset.PublicAccessNone, true, "false"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := &Service{now: func() time.Time { return provNow }, lineage: tt.lineage}
			pack := svc.buildContextPack(context.Background(), finding.Finding{ID: "f1", ResourceID: tt.resourceID}, asset.BlastRadius{}, true, []finding.Finding{}, true)
			require.Equal(t, tt.wantFacing, pack.Exposure.InternetFacing)
			require.Equal(t, tt.wantTier, pack.Exposure.EdgeTier)
			require.Equal(t, tt.wantKnown, pack.Exposure.EdgeKnown)
			facing, _ := pack.Exposure.Observations()
			require.Equal(t, tt.wantRender, facing)
		})
	}
}

func TestExposureFlags_Observations(t *testing.T) {
	tests := []struct {
		name       string
		flags      ExposureFlags
		wantFacing string
		wantPriv   string
	}{
		{"peers read, edge unread, none seen", ExposureFlags{PeersKnown: true}, "unknown", "false"},
		{"edge read, peers unread, none seen", ExposureFlags{EdgeKnown: true}, "unknown", "unknown"},
		{"both read, none seen", ExposureFlags{PeersKnown: true, EdgeKnown: true}, "false", "false"},
		{"positive stands when evidence is partial", ExposureFlags{InternetFacing: true, PrivescPeer: true}, "true", "true"},
		{"possible edge", ExposureFlags{EdgeKnown: true, EdgeTier: asset.PublicAccessPossible}, "possible", "unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			facing, priv := tt.flags.Observations()
			require.Equal(t, tt.wantFacing, facing)
			require.Equal(t, tt.wantPriv, priv)
		})
	}
}

// An unmeasured or possible exposure is a different reasoning context from a
// measured "none": the cached plan must not be reused across them.
func TestFingerprintExtra_TracksExposureEdgeState(t *testing.T) {
	measured := ContextPack{Exposure: ExposureFlags{PeersKnown: true, EdgeKnown: true, EdgeTier: asset.PublicAccessNone}}
	unread := ContextPack{Exposure: ExposureFlags{PeersKnown: true}}
	possible := ContextPack{Exposure: ExposureFlags{PeersKnown: true, EdgeKnown: true, EdgeTier: asset.PublicAccessPossible}}
	require.NotEqual(t, measured.fingerprintExtra(), unread.fingerprintExtra())
	require.NotEqual(t, measured.fingerprintExtra(), possible.fingerprintExtra())
}

func (fakeLineage) ExposureClaims(context.Context, []string) (map[string]string, error) {
	return nil, nil
}
