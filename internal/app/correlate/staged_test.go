package correlate

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
)

type stagedFakeLoader struct {
	fakeLoader
	snapshot       *stagedFile
	failAfterInput error
}

func (f *stagedFakeLoader) StageView(_ context.Context, types []string, limits StagedViewLimits) (stagedView, error) {
	s, err := newStagedFile(limits)
	if err != nil {
		return nil, err
	}
	f.snapshot = s
	for _, a := range f.assets {
		if !slices.Contains(types, a.Type) {
			continue
		}
		if err := s.appendInput(s.input, a); err != nil {
			return s, err
		}
	}
	if f.failAfterInput != nil {
		return s, f.failAfterInput
	}
	s.stats.SourceQueries = 1
	s.stats.SourceComplete = true
	return s, nil
}

func (f *stagedFakeLoader) StageRows(_ context.Context, view stagedView, types, ids []string) error {
	s := view.(*stagedFile)
	add := s.appendInput
	if ids != nil {
		add = s.appendDistinct
	}
	for _, a := range f.assets {
		if !slices.Contains(types, a.Type) || (ids != nil && !slices.Contains(ids, a.ID)) {
			continue
		}
		if err := add(s.input, a); err != nil {
			return err
		}
	}
	s.stats.SourceQueries++
	return nil
}

// StageReferencing selects rows by the rules' own parsing, so it is exact
// where the repository's source conditions may select more.
func (f *stagedFakeLoader) StageReferencing(_ context.Context, view stagedView, types []string, ref stagedReference) error {
	s := view.(*stagedFile)
	for _, a := range f.assets {
		if !slices.Contains(types, a.Type) || !fakeReferences(a, ref) {
			continue
		}
		if err := s.appendDistinct(s.input, a); err != nil {
			return err
		}
	}
	s.stats.SourceQueries++
	return nil
}

func fakeReferences(a asset.Asset, ref stagedReference) bool {
	switch ref.kind {
	case refValue:
		for _, key := range ref.keys {
			if slices.Contains(ref.ids, a.Metadata[key]) {
				return true
			}
		}
	case refList:
		for _, key := range ref.keys {
			for _, id := range splitValues(a.Metadata[key]) {
				if slices.Contains(ref.ids, id) {
					return true
				}
			}
		}
	case refPodServiceAccount:
		id, ok := serviceAccountIDFor(a)
		return ok && slices.Contains(ref.ids, id)
	case refAccount:
		return slices.Contains(ref.ids, a.AccountID)
	case refDNSValue:
		for _, key := range dnsTargetKeys(a) {
			if slices.Contains(ref.ids, key) {
				return true
			}
		}
	}
	return false
}

// LoadByIDs returns only the requested seeds, as the real repository does.
func (f *stagedFakeLoader) LoadByIDs(_ context.Context, ids []string) ([]asset.Asset, error) {
	var out []asset.Asset
	for _, a := range f.assets {
		if slices.Contains(ids, a.ID) {
			out = append(out, a)
		}
	}
	return out, f.err
}

func stagedFixture() []asset.Asset {
	role := "arn:aws:iam::222222222222:role/shared"
	rows := []asset.Asset{
		{ID: role, Type: "iam_role", AccountID: "222222222222"},
		{ID: "serviceAccount:shared@p2.iam.gserviceaccount.com", Type: "gcp_service_account", AccountID: "p2"},
		{ID: "dns-cross-account", Type: "dns_record", AccountID: "dns-account", Metadata: map[string]string{"values": "203.0.113.2"}},
		{ID: "declared-tf", Type: "declared_tf_resource", Metadata: map[string]string{"repo": "org/repo", "target_id": "vm-07"}},
		{ID: "org/repo", Type: "github_repo", Name: "repo"},
	}
	for i := 0; i < 40; i++ {
		rows = append(rows, asset.Asset{ID: fmt.Sprintf("vm-%02d", i), Type: "ec2_instance", AccountID: "111111111111", PublicIP: "203.0.113.2", Metadata: map[string]string{"iam_role_arn": role, "security_groups": "sg-shared"}})
		rows = append(rows, asset.Asset{ID: fmt.Sprintf("gce-%02d", i), Type: "gce_instance", AccountID: fmt.Sprintf("p%d", i%2+1), Metadata: map[string]string{"exec_role": "serviceAccount:shared@p2.iam.gserviceaccount.com", "network": "default", "network_tags": "worker"}})
	}
	for _, project := range []string{"p1", "p2"} {
		rows = append(rows, asset.Asset{ID: "fw-" + project, Type: "gcp_firewall", AccountID: project, Metadata: map[string]string{"network": "default", "target_tags": "worker", "source_tags": "worker", "direction": "INGRESS", "allowed": "tcp:443"}})
	}
	return rows
}

func TestStagedRuleParityAndCrossScope(t *testing.T) {
	for _, rule := range allRules {
		t.Run(fmt.Sprintf("%T", rule), func(t *testing.T) {
			rows := stagedFixture()
			expected := &fakeWriter{}
			_, err := NewService(fakeLoader{assets: rows}, expected, []Rule{rule}).Correlate(context.Background())
			require.NoError(t, err)
			loader := &stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}
			got := &fakeWriter{}
			limits := DefaultStagedViewLimits()
			limits.PageRows = 3
			_, err = NewService(loader, got, []Rule{rule}).WithStagedViews(limits).Correlate(context.Background())
			require.NoError(t, err)
			require.ElementsMatch(t, expected.got, got.got)
			require.ElementsMatch(t, expected.annotations, got.annotations)
			_, err = os.Stat(loader.snapshot.input.Name())
			require.ErrorIs(t, err, os.ErrNotExist)
			_, err = os.Stat(loader.snapshot.output.Name())
			require.ErrorIs(t, err, os.ErrNotExist)
			if _, ok := rule.(DNSPointsTo); ok {
				require.Len(t, got.got, maxDNSTargetsPerValue, "global target cap must not restart per page")
			}
			if _, ok := rule.(EC2InstanceProfile); ok {
				require.Len(t, got.got, 40, "cross-account role survives context partitioning")
			}
		})
	}
}

func TestStagedBudgetsAndPartialSourcePublishNothing(t *testing.T) {
	for _, tc := range []struct {
		name      string
		adjust    func(*StagedViewLimits)
		sourceErr error
	}{
		{name: "source_rows", adjust: func(l *StagedViewLimits) { l.Rows = 2 }},
		{name: "index", adjust: func(l *StagedViewLimits) { l.IndexBytes = 100 }},
		{name: "disk", adjust: func(l *StagedViewLimits) { l.DiskBytes = 100 }},
		{name: "complete_context", adjust: func(l *StagedViewLimits) { l.ContextBytes = 1000 }},
		{name: "output_rows", adjust: func(l *StagedViewLimits) { l.OutputRows = 2 }},
		{name: "output_bytes", adjust: func(l *StagedViewLimits) { l.OutputBytes = 100 }},
		{name: "late_source_error", sourceErr: errors.New("source interrupted after rows")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			loader := &stagedFakeLoader{fakeLoader: fakeLoader{assets: stagedFixture()}, failAfterInput: tc.sourceErr}
			writer := &fakeWriter{}
			limits := DefaultStagedViewLimits()
			if tc.adjust != nil {
				tc.adjust(&limits)
			}
			_, err := NewService(loader, writer, []Rule{EC2InstanceProfile{}, DNSPointsTo{}}).WithStagedViews(limits).Correlate(context.Background())
			if tc.sourceErr != nil {
				require.ErrorIs(t, err, tc.sourceErr)
			} else {
				require.ErrorIs(t, err, ErrStagedBudget)
			}
			require.Empty(t, writer.got)
			require.Empty(t, writer.annotations)
			_, err = os.Stat(loader.snapshot.input.Name())
			require.ErrorIs(t, err, os.ErrNotExist)
		})
	}
}

func TestStagedStatefulEmptySweepResets(t *testing.T) {
	rule := &CIAccess{}
	rows := []asset.Asset{declaredCIAccessAsset("r", "aws", "ci.yml", map[string]string{"target_arn": "arn:aws:iam::999999999999:role/missing", "account_id": "999999999999"})}
	loader := &stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}
	service := NewService(loader, &fakeWriter{}, []Rule{rule}).WithStagedViews(DefaultStagedViewLimits())
	_, err := service.Correlate(context.Background())
	require.NoError(t, err)
	require.NotEmpty(t, rule.PendingLiveVerify())
	loader.assets = nil
	_, err = service.Correlate(context.Background())
	require.NoError(t, err)
	require.Empty(t, rule.PendingLiveVerify())
}

func TestStagedIndexedReplayAndConfidenceDedupe(t *testing.T) {
	limits := DefaultStagedViewLimits()
	limits.PageRows = 2
	s, err := newStagedFile(limits)
	require.NoError(t, err)
	defer func() { require.NoError(t, s.Close()) }()
	for i := 0; i < 30; i++ {
		require.NoError(t, s.appendInput(s.input, asset.Asset{ID: fmt.Sprint(i), Type: "gce_instance", AccountID: fmt.Sprint(i % 3)}))
	}
	for _, account := range s.Accounts([]string{"gce_instance"}) {
		count := 0
		require.NoError(t, s.Read(context.Background(), []string{"gce_instance"}, &account, 2, 1<<20, func(page []asset.Asset) error { count += len(page); return nil }))
		require.Equal(t, 10, count)
	}
	require.EqualValues(t, 30, s.Stats().ReplayRows, "project reads must not scan other projects")
	require.Equal(t, 3, s.Stats().ReplayPasses, "one indexed replay per project, not one rescan per page")
	low := asset.Edge{SrcID: "a", DstID: "b", EdgeType: "x", Properties: map[string]string{"confidence": "low"}}
	high := low
	high.Properties = map[string]string{"confidence": "high"}
	require.NoError(t, s.StageEdges([]asset.Edge{low, high, low}))
	var got []asset.Edge
	n, err := s.Publish(context.Background(), func(page []asset.Edge) error { got = append(got, page...); return nil }, func([]asset.Annotation) error { return nil })
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.Equal(t, []asset.Edge{high}, got)
	info, err := s.input.Stat()
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0600), info.Mode().Perm())
}

func TestStagedPartialLoadsChangedRowsAndPreservesCrossScope(t *testing.T) {
	rows := stagedFixture()
	loader := &stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}
	writer := &fakeWriter{}
	limits := DefaultStagedViewLimits()
	limits.PageRows = 3
	_, err := NewService(loader, writer, []Rule{EC2InstanceProfile{}, ExecutesAs{}}).WithStagedViews(limits).PartialCorrelate(context.Background(), []string{"vm-01"})
	require.NoError(t, err)
	require.Len(t, writer.got, 1, "only the changed instance is replayed")
	require.Equal(t, "vm-01", writer.got[0].SrcID)
	require.Equal(t, "arn:aws:iam::222222222222:role/shared", writer.got[0].DstID, "cross-account role survives a changed-rows load")
	require.Equal(t, 2, loader.snapshot.Stats().SourceRows, "the role context and the changed instance")
}

// A partial run may load less than a full sweep but must agree with it: it
// invents no edge, and it produces every edge of the full sweep that touches a
// changed asset.
func TestStagedPartialAgreesWithFullSweep(t *testing.T) {
	rows := partialReferenceFixture()
	limits := DefaultStagedViewLimits()
	limits.PageRows = 3
	// Properties are part of the comparison: a partial run that reaches the
	// same edge with a different confidence or basis has not agreed.
	key := func(e asset.Edge) string {
		return fmt.Sprintf("%s|%s|%s|%v", e.SrcID, e.EdgeType, e.DstID, e.Properties)
	}
	for _, rule := range allRules {
		full := &fakeWriter{}
		_, err := NewService(&stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}, full, []Rule{rule}).WithStagedViews(limits).Correlate(context.Background())
		require.NoError(t, err)
		fullKeys := make(map[string]bool, len(full.got))
		for _, e := range full.got {
			fullKeys[key(e)] = true
		}
		for _, changed := range [][]string{
			{"vm-01"}, {"vm-39"}, {"gce-03", "gce-04"}, {"vm-07", "gce-10"},
			{"arn:aws:iam::222222222222:role/shared"}, {"serviceAccount:shared@p2.iam.gserviceaccount.com"},
			{"dns-cross-account"}, {"fw-p1"}, {"org/repo"}, {"declared-tf"}, {"vm-02", "fw-p2"},
			{narrowRole}, {narrowRole, "vm-01"}, {"sg-shared"}, {"sg-narrow"}, {"sg-narrow", "vm-narrow"},
			{narrowSA}, {"prod/namespace/payments/serviceaccount/api"}, {defaultSA, "prod/pod/payments/api-1"},
			{"declared-tf-narrow"}, {"declared-tf-gce", "fn-narrow"}, {"azure-ip-1"}, {"prod/service/payments/api"},
			{"fw-web-p1"}, {"gce-public-p2"}, {"gce-public-p1", "gce-04"},
			{"z-lb"}, {"eip-multi"}, {"vm-00", "z-lb"}, {"dns-shared"}, {"dns-shared", "vm-39"},
			{"image/sha256:ccc"}, {"image/sha256:fff", "org/deploy"}, {"declared_image_build:org/repo:eu.gcr.io/example-project/web"},
			{"staging/deployment/payments/api"},
		} {
			t.Run(fmt.Sprintf("%T/%v", rule, changed), func(t *testing.T) {
				partial := &fakeWriter{}
				_, err := NewService(&stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}, partial, []Rule{rule}).WithStagedViews(limits).PartialCorrelate(context.Background(), changed)
				require.NoError(t, err)
				active := false
				for _, a := range rows {
					active = active || (slices.Contains(changed, a.ID) && slices.Contains(rule.InterestedIn(), a.Type))
				}
				got := make(map[string]bool, len(partial.got))
				for _, e := range partial.got {
					got[key(e)] = true
					require.True(t, fullKeys[key(e)], "partial run produced an edge the full sweep does not: %s", key(e))
				}
				if !active {
					require.Empty(t, partial.got)
					return
				}
				for _, e := range full.got {
					if slices.Contains(changed, e.SrcID) || slices.Contains(changed, e.DstID) {
						require.True(t, got[key(e)], "partial run missed an edge of a changed asset: %s", key(e))
					}
				}
			})
		}
	}
}

func TestPartialScope(t *testing.T) {
	changed := func(types ...string) map[string]bool {
		set := make(map[string]bool)
		for _, kind := range types {
			set[kind] = true
		}
		return set
	}
	tests := []struct {
		name        string
		rules       []Rule
		changed     map[string]bool
		full        []string
		changedOnly []string
		anchored    map[string][]string
		referenced  []partialReference
		dnsByValue  bool
	}{
		{name: "changed page row keeps the page type narrow", rules: []Rule{EC2InstanceProfile{}}, changed: changed("ec2_instance"),
			full: []string{"iam_role"}, changedOnly: []string{"ec2_instance"}},
		{name: "changed context row loads the page rows that name it", rules: []Rule{EC2InstanceProfile{}}, changed: changed("iam_role"),
			full: []string{"iam_role"}, changedOnly: []string{"ec2_instance"},
			referenced: []partialReference{{context: "iam_role", types: []string{"ec2_instance"}, kind: refValue, keys: []string{"iam_role_arn"}}}},
		{name: "changed context row without an exact reference loads the page types in full", rules: []Rule{K8sServiceTargets{}}, changed: changed("k8s_service"),
			full: []string{"k8s_deployment", "k8s_pod", "k8s_service"}},
		{name: "one rule needing a type in full wins over another", rules: []Rule{K8sPodServiceAccount{}, K8sServiceTargets{}}, changed: changed("k8s_service_account", "k8s_service"),
			full: []string{"k8s_deployment", "k8s_pod", "k8s_service", "k8s_service_account"}},
		{name: "a reference covers only the page types that read the context", rules: []Rule{InternetReachability{}}, changed: changed("security_group"),
			full: []string{"azure_public_ip", "azure_vm", "gcp_effective_firewalls", "gcp_firewall", "security_group"}, changedOnly: reachabilityPagesExcept("azure_vm"),
			referenced: []partialReference{{context: "security_group", types: []string{"ec2_instance", "ecs_service", "load_balancer"}, kind: refList, keys: []string{"security_groups"}}}},
		{name: "a context type no page row reads loads nothing more", rules: []Rule{InternetReachability{}}, changed: changed("azure_public_ip"),
			full: []string{"azure_public_ip", "gcp_effective_firewalls", "gcp_firewall", "security_group"}, changedOnly: reachabilityPagesExcept()},
		{name: "a declaration names the rows to load", rules: []Rule{TFOwnership{}}, changed: changed("declared_tf_resource"),
			full: []string{"declared_tf_resource"}, changedOnly: tfOwnershipPages(),
			referenced: []partialReference{{context: "declared_tf_resource", types: tfOwnershipPages(), kind: refDeclaredTarget}}},
		{name: "a rule without context loads all its types", rules: []Rule{SecurityGroupAllows{}}, changed: changed("security_group"),
			full: []string{"ec2_instance", "security_group"}},
		{name: "DNS targets load in full only when a record changed and records exist", rules: []Rule{DNSPointsTo{}}, changed: changed("ec2_instance", "dns_record"),
			full: []string{"dns_record"}, changedOnly: []string{"azure_public_ip", "azure_vm", "ec2_instance", "elastic_ip", "gce_instance", "gcp_forwarding_rule", "load_balancer"},
			anchored: map[string][]string{"dns_record": {"azure_public_ip", "azure_vm", "ec2_instance", "elastic_ip", "gce_instance", "gcp_forwarding_rule", "load_balancer"}}},
		{name: "DNS resolves by value while no record changed", rules: []Rule{DNSPointsTo{}}, changed: changed("ec2_instance"),
			full: []string{"dns_record"}, changedOnly: []string{"azure_public_ip", "azure_vm", "ec2_instance", "elastic_ip", "gce_instance", "gcp_forwarding_rule", "load_balancer"},
			dnsByValue: true},
		{name: "GCP instances load for the changed projects only when firewalls exist", rules: []Rule{GCPFirewallApplies{}}, changed: changed("gce_instance"),
			full: []string{"gcp_firewall"}, changedOnly: []string{"gce_instance", "vpc_network"},
			anchored: map[string][]string{"gcp_firewall": {"gce_instance", "vpc_network"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			scope := partialScopeFor(tt.rules, tt.changed)
			require.Equal(t, tt.full, scope.full)
			require.Equal(t, tt.changedOnly, scope.changedOnly)
			if tt.anchored == nil {
				tt.anchored = map[string][]string{}
			}
			require.Equal(t, tt.anchored, scope.anchored)
			require.Equal(t, tt.referenced, scope.referenced)
			require.Equal(t, tt.dnsByValue, scope.dnsByValue)
		})
	}
}

func reachabilityPagesExcept(excluded ...string) []string {
	var pages []string
	for _, kind := range (InternetReachability{}).InterestedIn() {
		if !slices.Contains([]string{"security_group", "gcp_firewall", "gcp_effective_firewalls", "azure_public_ip"}, kind) && !slices.Contains(excluded, kind) {
			pages = append(pages, kind)
		}
	}
	slices.Sort(pages)
	return pages
}

func tfOwnershipPages() []string {
	var pages []string
	for kind := range tfOwnershipSafeLiveTypes {
		pages = append(pages, kind)
	}
	slices.Sort(pages)
	return pages
}

type stagedCostObserver struct{ costs []StagedViewStats }

func (*stagedCostObserver) ObserveCorrelateView(int, int)         {}
func (o *stagedCostObserver) ObserveStagedView(s StagedViewStats) { o.costs = append(o.costs, s) }

func TestStagedFailedSourceRetainsCostsAndClosesFiles(t *testing.T) {
	loader := &stagedFakeLoader{fakeLoader: fakeLoader{assets: stagedFixture()}, failAfterInput: errors.New("late read failure")}
	writer := &fakeWriter{}
	observer := &stagedCostObserver{}
	_, err := NewService(loader, writer, []Rule{ExecutesAs{}}).WithViewMetrics(observer).WithStagedViews(DefaultStagedViewLimits()).Correlate(context.Background())
	require.ErrorIs(t, err, loader.failAfterInput)
	require.Empty(t, writer.got)
	require.Len(t, observer.costs, 1)
	require.False(t, observer.costs[0].SourceComplete)
	require.Positive(t, observer.costs[0].SpoolBytes)
	require.Positive(t, observer.costs[0].SourceRows)
	_, err = os.Stat(loader.snapshot.input.Name())
	require.ErrorIs(t, err, os.ErrNotExist)
}

func TestStagedContextBudgetBeforeDecodingAndAnonymousFiles(t *testing.T) {
	s, err := newStagedFile(DefaultStagedViewLimits())
	require.NoError(t, err)
	defer func() { require.NoError(t, s.Close()) }()
	_, err = os.Stat(s.input.Name())
	require.ErrorIs(t, err, os.ErrNotExist, "no crash residue path")
	for i := 0; i < 20; i++ {
		require.NoError(t, s.appendInput(s.input, asset.Asset{ID: fmt.Sprint(i), Type: "iam_role"}))
	}
	require.ErrorIs(t, s.CheckContext([]string{"iam_role"}, nil, 20, 1<<20, true), ErrStagedBudget)
	require.ErrorIs(t, s.CheckContext([]string{"iam_role"}, nil, 100, 10, true), ErrStagedBudget)
	require.Zero(t, s.Stats().ReplayRows, "reject incomplete context before decoding any page")
	require.NoError(t, s.CheckContext([]string{"iam_role"}, nil, 100, 1<<20, true))
}
