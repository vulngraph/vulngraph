package correlate

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

const (
	narrowRole    = "arn:aws:iam::222222222222:role/narrow"
	narrowSA      = "prod/namespace/payments/serviceaccount/batch"
	defaultSA     = "prod/namespace/default/serviceaccount/default"
	worldOpenHTTP = `[{"protocol":"tcp","from_port":443,"to_port":443,"cidrs":["0.0.0.0/0"]}]`
)

// partialReferenceFixture is ruleParityFixture plus context rows that only a
// few page rows read, so a load narrowed to those rows is visibly smaller than
// the page population.
func partialReferenceFixture() []asset.Asset {
	return append(ruleParityFixture(),
		asset.Asset{ID: narrowRole, Type: "iam_role", AccountID: "222222222222"},
		asset.Asset{ID: "sg-narrow", Type: "security_group", Metadata: map[string]string{"ingress": worldOpenHTTP}},
		// The list is padded the way splitValues tolerates, and names a group
		// that is not in inventory.
		asset.Asset{ID: "vm-narrow", Type: "ec2_instance", AccountID: "111111111111", PublicIP: "203.0.113.9",
			Metadata: map[string]string{"iam_role_arn": narrowRole, "security_groups": "sg-absent, sg-narrow"}},
		// A longer ID that contains the group's: an element match must not select it.
		asset.Asset{ID: "vm-near", Type: "ec2_instance", AccountID: "111111111111", PublicIP: "203.0.113.10",
			Metadata: map[string]string{"iam_role_arn": narrowRole + "-2", "security_groups": "sg-narrow-2"}},
		asset.Asset{ID: "fn-narrow", Type: "lambda_function", Name: "fn-narrow", Metadata: map[string]string{"exec_role": narrowRole}},
		asset.Asset{ID: "azure-vm-1", Type: "azure_vm", PublicIP: "198.51.100.7", Metadata: map[string]string{"nsg_ids": "sg-narrow"}},
		asset.Asset{ID: "azure-ip-1", Type: "azure_public_ip", PublicIP: "198.51.100.8"},
		asset.Asset{ID: narrowSA, Type: "k8s_service_account", Metadata: map[string]string{"namespace": "payments"}},
		asset.Asset{ID: "prod/pod/payments/batch-1", Type: "k8s_pod", Metadata: map[string]string{"namespace": "payments", "service_account": "batch"}},
		// No namespace or service account: both default.
		asset.Asset{ID: defaultSA, Type: "k8s_service_account"},
		asset.Asset{ID: "prod/pod/default/bare", Type: "k8s_pod"},
		asset.Asset{ID: "declared-tf-narrow", Type: "declared_tf_resource", Metadata: map[string]string{"repo": "org/repo", "target_arn": "fn-narrow"}},
		// One project's world-open firewall and a public instance in each
		// project on the same network name and tag.
		asset.Asset{ID: "fw-web-p1", Type: "gcp_firewall", AccountID: "p1", Metadata: map[string]string{
			"network": "default", "target_tags": "web", "source_ranges": "0.0.0.0/0", "direction": "INGRESS", "allowed": "tcp:443"}},
		webGCE("gce-public-p1", "p1"), webGCE("gce-public-p2", "p2"),
		// The balancer's domain differs from the record's value in case and
		// trailing dot; the address is one of two.
		asset.Asset{ID: "dns-shared", Type: "dns_record", Metadata: map[string]string{"values": "shared.example.com, 203.0.113.51"}},
		asset.Asset{ID: "z-lb", Type: "load_balancer", Domain: "Shared.Example.com."},
		asset.Asset{ID: "eip-multi", Type: "elastic_ip", PublicIP: "203.0.113.50, 203.0.113.51"},
	)
}

// sharedDomainBuckets carry the domain of z-lb and sort before it, enough of
// them to fill the cap on their own.
func sharedDomainBuckets() []asset.Asset {
	rows := make([]asset.Asset, 0, maxDNSTargetsPerValue)
	for i := range maxDNSTargetsPerValue {
		rows = append(rows, asset.Asset{ID: fmt.Sprintf("a-bucket-%02d", i), Type: "s3_bucket", Domain: "shared.example.com"})
	}
	return rows
}

func webGCE(id, project string) asset.Asset {
	return asset.Asset{ID: id, Type: "gce_instance", AccountID: project, PublicIP: "198.51.100.20", PrivateIP: "10.0.0.5",
		Metadata: map[string]string{"network": "default", "network_tags": "web", "firewall_rules_complete": "true"}}
}

func countAccount(rows []asset.Asset, kind, account string) int {
	n := 0
	for _, a := range rows {
		if a.Type == kind && a.AccountID == account {
			n++
		}
	}
	return n
}

func countTypes(rows []asset.Asset, types ...string) int {
	n := 0
	for _, a := range rows {
		if slices.Contains(types, a.Type) {
			n++
		}
	}
	return n
}

func edgeKey(e asset.Edge) string { return e.SrcID + "|" + e.EdgeType + "|" + e.DstID }

// A changed context row loads the page rows that read it and no others.
func TestStagedPartialLoadsOnlyRowsReadingAChangedContextRow(t *testing.T) {
	rows := partialReferenceFixture()
	principals := []string{"iam_role", "gcp_service_account", "azure_service_principal", "azure_managed_identity"}
	reachabilityContext := []string{"security_group", "gcp_firewall", "azure_public_ip"}
	tests := []struct {
		name    string
		rule    Rule
		changed string
		context []string
		pages   int
		edges   []string
	}{
		{name: "instance profile role", rule: EC2InstanceProfile{}, changed: narrowRole, context: []string{"iam_role"}, pages: 1,
			edges: []string{"vm-narrow|has_role|" + narrowRole}},
		{name: "execution role", rule: ExecutesAs{}, changed: narrowRole, context: append(slices.Clone(principals), "k8s_service_account", "eks_cluster"), pages: 1,
			edges: []string{"fn-narrow|executes_as|" + narrowRole}},
		{name: "security group membership", rule: SharedSecurityGroup{}, changed: "sg-narrow", context: []string{"security_group"}, pages: 2,
			edges: []string{"vm-narrow|connected_via_sg|sg-narrow", "azure-vm-1|connected_via_sg|sg-narrow"}},
		// Azure VMs have no exact reference and load in full.
		{name: "security group exposure", rule: InternetReachability{}, changed: "sg-narrow", context: reachabilityContext, pages: 1 + countTypes(rows, "azure_vm"),
			edges: []string{"vm-narrow|exposed_to_internet|internet", "azure-vm-1|exposed_to_internet|internet", "azure-ip-1|exposed_to_internet|internet"}},
		{name: "public IP is read by no page row", rule: InternetReachability{}, changed: "azure-ip-1", context: reachabilityContext, pages: 0,
			edges: []string{"azure-ip-1|exposed_to_internet|internet"}},
		{name: "pod service account", rule: K8sPodServiceAccount{}, changed: narrowSA, context: []string{"k8s_service_account"}, pages: 1,
			edges: []string{"prod/pod/payments/batch-1|executes_as|" + narrowSA}},
		{name: "defaulted pod service account", rule: K8sPodServiceAccount{}, changed: defaultSA, context: []string{"k8s_service_account"}, pages: 1,
			edges: []string{"prod/pod/default/bare|executes_as|" + defaultSA}},
		{name: "terraform declaration", rule: TFOwnership{}, changed: "declared-tf-narrow", context: []string{"declared_tf_resource"}, pages: 1,
			edges: []string{"fn-narrow|defined_in|org/repo"}},
		// No exact reference: label and tag matching keep the complete load.
		{name: "service selector", rule: K8sServiceTargets{}, changed: "prod/service/payments/api", context: []string{"k8s_service"},
			pages: countTypes(rows, "k8s_pod", "k8s_deployment"), edges: []string{"prod/service/payments/api|targets|prod/pod/payments/api-1"}},
		{name: "firewall exposure", rule: InternetReachability{}, changed: "fw-web-p1", context: reachabilityContext,
			pages: countAccount(rows, "gce_instance", "p1"), edges: []string{"gce-public-p1|exposed_to_internet|internet"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			loader := &stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}
			writer := &fakeWriter{}
			limits := DefaultStagedViewLimits()
			limits.PageRows = 3
			_, err := NewService(loader, writer, []Rule{tt.rule}).WithStagedViews(limits).PartialCorrelate(context.Background(), []string{tt.changed})
			require.NoError(t, err)
			require.Equal(t, countTypes(rows, tt.context...)+tt.pages, loader.snapshot.Stats().SourceRows, "the complete context plus the rows that read the changed one")
			got := make([]string, 0, len(writer.got))
			for _, e := range writer.got {
				got = append(got, edgeKey(e))
			}
			for _, want := range tt.edges {
				require.Contains(t, got, want)
			}
		})
	}
}

// Past one query's worth of changed context rows the reference query would
// repeat its server-side aggregation, so the page types load once in full.
func TestStagedPartialLoadsPagesInFullForManyChangedContextRows(t *testing.T) {
	rows := partialReferenceFixture()
	var changed []string
	for i := range stagedRowIDsPerQuery + 1 {
		id := fmt.Sprintf("arn:aws:iam::222222222222:role/bulk-%03d", i)
		rows = append(rows, asset.Asset{ID: id, Type: "iam_role"})
		changed = append(changed, id)
	}
	loader := &stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}
	_, err := NewService(loader, &fakeWriter{}, []Rule{EC2InstanceProfile{}}).WithStagedViews(DefaultStagedViewLimits()).PartialCorrelate(context.Background(), changed)
	require.NoError(t, err)
	require.Equal(t, countTypes(rows, "iam_role", "ec2_instance"), loader.snapshot.Stats().SourceRows)
}

// A row selected by more than one narrowed load reaches the rules once.
func TestStagedPartialStagesARowSelectedTwiceOnce(t *testing.T) {
	rows := partialReferenceFixture()
	loader := &stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}
	_, err := NewService(loader, &fakeWriter{}, []Rule{EC2InstanceProfile{}, SharedSecurityGroup{}}).WithStagedViews(DefaultStagedViewLimits()).
		PartialCorrelate(context.Background(), []string{narrowRole, "sg-narrow", "vm-narrow"})
	require.NoError(t, err)
	require.Equal(t, 1, loader.snapshot.Count([]string{"ec2_instance"}), "vm-narrow is changed, names the role and names the group")
}

// Both firewall rules link a firewall to instances of its own project only, so
// a partial run loads and evaluates the projects of the changed rows and
// reproduces exactly the full sweep's edges of those projects.
func TestStagedPartialEvaluatesFirewallRulesForChangedProjectsOnly(t *testing.T) {
	rows := partialReferenceFixture()
	project := make(map[string]string, len(rows))
	for _, a := range rows {
		project[a.ID] = a.AccountID
	}
	limits := DefaultStagedViewLimits()
	limits.PageRows = 3
	for _, rule := range []Rule{GCPFirewallApplies{}, GCPFirewallReachability{}} {
		full := &fakeWriter{}
		_, err := NewService(&stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}, full, []Rule{rule}).WithStagedViews(limits).Correlate(context.Background())
		require.NoError(t, err)
		for _, tt := range []struct {
			name     string
			with     []Rule
			changed  []string
			projects []string
			rows     int
		}{
			{name: "instance", changed: []string{"gce-03"}, projects: []string{"p2"},
				rows: countTypes(rows, "gcp_firewall") + countAccount(rows, "gce_instance", "p2")},
			{name: "firewall", changed: []string{"fw-p1"}, projects: []string{"p1"},
				rows: countTypes(rows, "gcp_firewall") + countAccount(rows, "gce_instance", "p1")},
			{name: "both projects", changed: []string{"fw-p1", "gce-03"}, projects: []string{"p1", "p2"},
				rows: countTypes(rows, "gcp_firewall", "gce_instance")},
			// A changed record makes DNSPointsTo load every instance. The other
			// project is then complete in the snapshot and still not evaluated.
			{name: "instance with every instance loaded", with: []Rule{DNSPointsTo{}}, changed: []string{"gce-03", "dns-cross-account"}, projects: []string{"p2"},
				rows: countTypes(rows, append([]string{"gcp_firewall"}, DNSPointsTo{}.InterestedIn()...)...)},
		} {
			t.Run(fmt.Sprintf("%T/%s", rule, tt.name), func(t *testing.T) {
				loader := &stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}
				partial := &fakeWriter{}
				_, err := NewService(loader, partial, append([]Rule{rule}, tt.with...)).WithStagedViews(limits).PartialCorrelate(context.Background(), tt.changed)
				require.NoError(t, err)
				require.Equal(t, tt.rows, loader.snapshot.Stats().SourceRows)
				var want, got []asset.Edge
				for _, e := range full.got {
					if slices.Contains(tt.projects, project[e.SrcID]) {
						want = append(want, e)
					}
				}
				for _, e := range partial.got {
					if e.EdgeType != EdgeDNSPointsTo {
						got = append(got, e)
					}
				}
				require.NotEmpty(t, want)
				require.ElementsMatch(t, want, got)
			})
		}
	}
}

// While no record changed, DNS resolution loads the changed targets, then every
// row sharing a wanted value with one of them, and resolves those values with
// the full sweep's cap.
func TestStagedPartialResolvesDNSForChangedTargetValuesOnly(t *testing.T) {
	plain := partialReferenceFixture()
	crowded := append(partialReferenceFixture(), sharedDomainBuckets()...)
	records := countTypes(plain, "dns_record")
	sharedIP := countTypes(plain, "ec2_instance") - 2 // every instance but vm-narrow and vm-near
	for _, tt := range []struct {
		name    string
		rows    []asset.Asset
		changed []string
		loaded  int
		edges   []string
		absent  []string
	}{
		{name: "target within the cap", rows: plain, changed: []string{"vm-01"}, loaded: records + sharedIP,
			edges: []string{"dns-cross-account|dns_points_to|vm-01", "dns-cross-account|dns_points_to|vm-24"}},
		{name: "target beyond the cap", rows: plain, changed: []string{"vm-39"}, loaded: records + sharedIP,
			edges: []string{"dns-cross-account|dns_points_to|vm-24"}, absent: []string{"dns-cross-account|dns_points_to|vm-39"}},
		{name: "target without a value", rows: plain, changed: []string{"gce-03"}, loaded: records + 1},
		{name: "target with a value no record wants", rows: plain, changed: []string{"vm-narrow"}, loaded: records + 1},
		{name: "one of several addresses", rows: plain, changed: []string{"eip-multi"}, loaded: records + 1,
			edges: []string{"dns-shared|dns_points_to|eip-multi"}},
		{name: "domain differing in case and trailing dot", rows: plain, changed: []string{"z-lb"}, loaded: records + 1,
			edges: []string{"dns-shared|dns_points_to|z-lb"}},
		// The cap ranks target types only: buckets sharing the value, which
		// this rule never links to, are neither loaded nor given a slot.
		{name: "other types take no slot under the cap", rows: crowded, changed: []string{"z-lb"}, loaded: records + 1,
			edges: []string{"dns-shared|dns_points_to|z-lb"}},
		{name: "changed record loads every target type", rows: plain, changed: []string{"dns-shared"},
			loaded: records + countTypes(plain, DNSPointsTo{}.InterestedIn()[1:]...),
			edges:  []string{"dns-shared|dns_points_to|eip-multi", "dns-cross-account|dns_points_to|vm-01"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			limits := DefaultStagedViewLimits()
			limits.PageRows = 3
			full := &fakeWriter{}
			_, err := NewService(&stagedFakeLoader{fakeLoader: fakeLoader{assets: tt.rows}}, full, []Rule{DNSPointsTo{}}).WithStagedViews(limits).Correlate(context.Background())
			require.NoError(t, err)
			fullKeys := make([]string, 0, len(full.got))
			for _, e := range full.got {
				fullKeys = append(fullKeys, edgeKey(e))
			}
			loader := &stagedFakeLoader{fakeLoader: fakeLoader{assets: tt.rows}}
			partial := &fakeWriter{}
			_, err = NewService(loader, partial, []Rule{DNSPointsTo{}}).WithStagedViews(limits).PartialCorrelate(context.Background(), tt.changed)
			require.NoError(t, err)
			require.Equal(t, tt.loaded, loader.snapshot.Stats().SourceRows)
			got := make([]string, 0, len(partial.got))
			for _, e := range partial.got {
				got = append(got, edgeKey(e))
				require.Contains(t, fullKeys, edgeKey(e), "partial run produced an edge the full sweep does not")
			}
			for _, want := range tt.edges {
				require.Contains(t, fullKeys, want)
				require.Contains(t, got, want)
			}
			for _, absent := range tt.absent {
				require.NotContains(t, fullKeys, absent)
				require.NotContains(t, got, absent)
			}
			if len(tt.edges) == 0 {
				require.Empty(t, got)
			}
		})
	}
}

// contextMutation is one change to a context row: the store before it, the
// store after it, and the changed IDs a partial run is told about.
type contextMutation struct {
	name          string
	before, after []asset.Asset
	changed       []string
}

func contextMutations() []contextMutation {
	after := partialReferenceFixture()
	without := func(ids ...string) []asset.Asset {
		return slices.DeleteFunc(slices.Clone(after), func(a asset.Asset) bool { return slices.Contains(ids, a.ID) })
	}
	with := func(id string, metadata map[string]string) []asset.Asset {
		rows := slices.Clone(after)
		for i := range rows {
			if rows[i].ID == id {
				rows[i].Metadata = metadata
			}
		}
		return rows
	}
	readdressed := func(id, publicIP, domain string) []asset.Asset {
		rows := slices.Clone(after)
		for i := range rows {
			if rows[i].ID == id {
				rows[i].PublicIP, rows[i].Domain = publicIP, domain
			}
		}
		return rows
	}
	const sharedSA = "serviceAccount:shared@p2.iam.gserviceaccount.com"
	return []contextMutation{
		{name: "target gains a record's address", before: readdressed("eip-multi", "203.0.113.50", ""), after: after, changed: []string{"eip-multi"}},
		{name: "target enters a capped value", before: without("vm-00"), after: after, changed: []string{"vm-00"}},
		{name: "target appears under a record's domain", before: without("z-lb"), after: after, changed: []string{"z-lb"}},
		{name: "record appears", before: without("dns-shared"), after: after, changed: []string{"dns-shared"}},
		{name: "role appears", before: without(narrowRole), after: after, changed: []string{narrowRole}},
		{name: "shared role appears", before: without("arn:aws:iam::222222222222:role/shared"), after: after, changed: []string{"arn:aws:iam::222222222222:role/shared"}},
		{name: "gcp service account appears", before: without(sharedSA), after: after, changed: []string{sharedSA}},
		{name: "security group appears", before: without("sg-narrow"), after: after, changed: []string{"sg-narrow"}},
		{name: "security group opens", before: with("sg-narrow", map[string]string{"ingress_rules": "0"}), after: after, changed: []string{"sg-narrow"}},
		{name: "security group closes", before: after, after: with("sg-narrow", map[string]string{"ingress_rules": "0"}), changed: []string{"sg-narrow"}},
		{name: "shared security group closes", before: after, after: with("sg-shared", map[string]string{"ingress_rules": "0"}), changed: []string{"sg-shared"}},
		{name: "k8s service account appears", before: without(narrowSA), after: after, changed: []string{narrowSA}},
		{name: "default k8s service account appears", before: without(defaultSA), after: after, changed: []string{defaultSA}},
		{name: "terraform declaration appears", before: without("declared-tf-narrow"), after: after, changed: []string{"declared-tf-narrow"}},
		{name: "terraform declaration retargets", before: with("declared-tf-narrow", map[string]string{"repo": "org/repo", "target_id": "gce-01"}), after: after, changed: []string{"declared-tf-narrow"}},
		{name: "world firewall appears", before: without("fw-web-p1"), after: after, changed: []string{"fw-web-p1"}},
		{name: "world firewall closes", before: after, after: with("fw-web-p1", map[string]string{
			"network": "default", "target_tags": "web", "source_ranges": "10.0.0.0/8", "direction": "INGRESS", "allowed": "tcp:443"}), changed: []string{"fw-web-p1"}},
		{name: "firewall appears", before: without("fw-p2"), after: after, changed: []string{"fw-p2"}},
		{name: "instance joins a firewall's tag", before: with("gce-00", map[string]string{"network": "default", "network_tags": "idle"}), after: after, changed: []string{"gce-00"}},
		{name: "instances of two projects change", before: without("gce-00", "gce-01"), after: after, changed: []string{"gce-00", "gce-01"}},
		{name: "image build appears", before: without("image/sha256:ddd"), after: after, changed: []string{"image/sha256:ddd"}},
		{name: "second repo declares an image", before: without("declared_image_build:org/deploy:eu.gcr.io/example-project/api"), after: after,
			changed: []string{"declared_image_build:org/deploy:eu.gcr.io/example-project/api"}},
		{name: "workload appears in a second cluster", before: without("staging/deployment/payments/api"), after: after, changed: []string{"staging/deployment/payments/api"}},
		{name: "role and its instance change together", before: without(narrowRole, "vm-narrow"), after: after, changed: []string{narrowRole, "vm-narrow"}},
		{name: "role and group change together", before: without(narrowRole, "sg-narrow"), after: after, changed: []string{narrowRole, "sg-narrow"}},
	}
}

// Agreement on the edges touching a changed asset says nothing about a context
// row, whose change alters edges between other assets (an instance's exposure
// when its security group opens). So compare two stores: every edge the full
// sweep emits after the change that it did not emit identically before must
// come out of the partial run, and the partial run invents nothing.
func TestStagedPartialEmitsEveryEdgeAContextChangeAlters(t *testing.T) {
	limits := DefaultStagedViewLimits()
	limits.PageRows = 3
	sweep := func(t *testing.T, rules []Rule, rows []asset.Asset, changed []string) map[string]asset.Edge {
		writer := &fakeWriter{}
		service := NewService(&stagedFakeLoader{fakeLoader: fakeLoader{assets: rows}}, writer, rules).WithStagedViews(limits)
		var err error
		if changed == nil {
			_, err = service.Correlate(context.Background())
		} else {
			_, err = service.PartialCorrelate(context.Background(), changed)
		}
		require.NoError(t, err)
		edges := make(map[string]asset.Edge, len(writer.got))
		for _, e := range writer.got {
			edges[edgeKey(e)] = e
		}
		return edges
	}
	ruleSets := map[string][]Rule{"every rule together": allRules}
	for _, rule := range allRules {
		ruleSets[fmt.Sprintf("%T", rule)] = []Rule{rule}
	}
	for _, mutation := range contextMutations() {
		for name, rules := range ruleSets {
			t.Run(mutation.name+"/"+name, func(t *testing.T) {
				before := sweep(t, rules, mutation.before, nil)
				after := sweep(t, rules, mutation.after, nil)
				partial := sweep(t, rules, mutation.after, mutation.changed)
				for key := range partial {
					require.Contains(t, after, key, "partial run produced an edge the full sweep does not")
				}
				for key, edge := range after {
					if previous, existed := before[key]; existed && assert.ObjectsAreEqual(previous, edge) {
						continue
					}
					require.Contains(t, partial, key, "partial run missed an edge the change altered")
					if len(rules) == 1 {
						require.Equal(t, edge, partial[key])
					}
				}
			})
		}
	}
}

func TestStagedReferenceConditionsBindEveryPlaceholder(t *testing.T) {
	ids := []string{"a", "b", "c"}
	for _, tt := range []struct {
		kind stagedRefKind
		keys []string
		args int
	}{
		{kind: refValue, keys: []string{"exec_role"}, args: 3 + len(ids)},
		{kind: refList, keys: []string{"security_groups", "nsg_ids"}, args: 2 * (3 + len(ids))},
		{kind: refPodServiceAccount, args: len(ids)},
		{kind: refAccount, args: len(ids)},
	} {
		cond, args, err := stagedReferenceCond(tt.kind, tt.keys, ids)
		require.NoError(t, err)
		require.Len(t, args, tt.args)
		require.Equal(t, len(args), strings.Count(cond, "?"))
		query := fmt.Sprintf(loadStagedReferencingQuery([]string{"ec2_instance"}), metadataKeyPlaceholders, "?", cond)
		require.NotContains(t, query, "%!", "every format verb is filled")
		require.Equal(t, len(metadataKeyArgs)+1+len(args), strings.Count(query, "?"))
	}
	keySelect := fmt.Sprintf(selectDNSTargetIDs, "?, ?", "?, ?, ?")
	require.NotContains(t, keySelect, "%!")
	require.Equal(t, 2+2*3, strings.Count(keySelect, "?"), "types once, keys twice")
	for _, kind := range []stagedRefKind{refFull, refDeclaredTarget, refDNSValue} {
		_, _, err := stagedReferenceCond(kind, nil, ids)
		require.Error(t, err)
	}
	_, _, err := stagedReferenceCond(refList, nil, ids)
	require.Error(t, err)
}

// K8sManifestOwnership grades a match by the number of clusters holding one
// and flags drift when no cluster does, so a live workload's edges depend on
// the other live workloads and the rule must keep reading its input at once.
// ruleParityFixture holds the two-cluster case that a split would get wrong.
func TestManifestOwnershipReadsItsInputAtOnce(t *testing.T) {
	_, contextTypes, _ := stagedRuleInput(K8sManifestOwnership{})
	require.Nil(t, contextTypes)
}
