package compliance

import (
	"context"
	"errors"
	"maps"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/ciem"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/checks"
)

func controlStateOf(t *testing.T, cov Coverage, id string) string {
	t.Helper()
	for _, st := range cov.Controls {
		if st.Control.ID == id {
			return st.State
		}
	}
	t.Fatalf("control %s missing", id)
	return ""
}

// A cloud with a configured connector is in scope whether or not it has
// produced inventory yet — the requirements rollup's rule. Its checks are not
// assessed (unknown), never out of scope, so a two-cloud control cannot pass
// on the other cloud alone.
func TestCompute_ConfiguredCloudWithoutInventoryIsNotAssessed(t *testing.T) {
	reg := checks.Default()
	awsDNS := evaluableSample(t, "dns-cname-takeover-risk")
	compute := func(conns *fakeConnectors, samples ...asset.Asset) Coverage {
		t.Helper()
		conns.conns = append(conns.conns, freshFor(samples).conns...)
		cov, err := NewService(fakeFindings{}, &fakeInventory{samples: samples}, reg, conns).Compute(context.Background())
		require.NoError(t, err)
		return cov
	}
	gcp := conn(connector.TypeGCP, &syncedAt)
	disabled := gcp
	disabled.Enabled = false

	cov := compute(&fakeConnectors{}, awsDNS)
	require.Equal(t, StatePassing, controlStateOf(t, cov, "SEC-DNS-1.1"), "no GCP connector or inventory: out of scope")

	cov = compute(&fakeConnectors{conns: []connector.Connector{gcp}}, awsDNS)
	require.Equal(t, StatePartial, controlStateOf(t, cov, "SEC-DNS-1.1"), "GCP is configured: its check is unknown, not out of scope")
	require.Equal(t, StateNotAssessed, controlStateOf(t, cov, "CIS-GCP-4.1"))
	require.Equal(t, StateNotAssessed, controlStateOf(t, cov, "SOC2-CC6.3-GCP"), "CIEM scope follows the same rule")

	cov = compute(&fakeConnectors{conns: []connector.Connector{disabled}}, awsDNS)
	require.Equal(t, StatePassing, controlStateOf(t, cov, "SEC-DNS-1.1"), "a disabled connector configures nothing, as in the rollup")
}

func TestCompute_ConnectorSourceErrorIsAnError(t *testing.T) {
	_, err := NewService(fakeFindings{}, fullInventory(), checks.Default(), &fakeConnectors{err: errors.New("pg down")}).Compute(context.Background())
	require.ErrorContains(t, err, "pg down", "unreadable connectors must not read as 'nothing configured'")

	_, err = NewService(fakeFindings{}, fullInventory(), checks.Default(), nil).Compute(context.Background())
	require.Error(t, err, "no connector source: scope is unknown")
}

// The inventory read is projected onto every key evaluability reads — each
// mapped check's RequiredKeys and what ciem.Graded reads — so samples split
// on those values and the assessment cannot depend on which member of a
// group ClickHouse read first.
func TestCompute_SamplesProjectOntoEvidenceKeys(t *testing.T) {
	inv := fullInventory()
	_, err := NewService(fakeFindings{}, inv, checks.Default(), &fakeConnectors{}).Compute(context.Background())
	require.NoError(t, err)
	reg := checks.Default()
	for _, c := range controls {
		for _, id := range c.CheckIDs {
			if chk, ok := reg.ByID(id); ok {
				for _, k := range chk.RequiredKeys {
					require.Contains(t, inv.spec.Keys, k, id)
				}
			}
		}
	}
	for _, k := range ciemEvidenceKeys {
		require.Contains(t, inv.spec.Keys, k)
	}
	require.IsIncreasing(t, inv.spec.Keys, "sorted and deduplicated")
}

// sgRuleLists are AWS security group rule lists on both sides of
// sgRulesDecodable: ones it collapses and ones it must leave raw.
var sgRuleLists = []string{
	"", "[]", "null", "[null]", "{not json",
	`[{"protocol":"tcp","from_port":22,"to_port":22,"cidrs":["0.0.0.0/0"]}]`,
	`[{"protocol":"-1","from_port":0,"to_port":0,"cidrs":["10.0.0.0/8",null]}]`,
	`[{"from_port":"22"}]`, `[{"From_Port":22}]`, `[{"from_port":1.5}]`,
	`[{"from_port":99999999999}]`, `[{"cidrs":[1]}]`, `[{"cidrs":"0.0.0.0/0"}]`,
	`[{"from_port":22,"from_port":"x"}]`, `[1]`, `{}`,
}

// evidenceCorpus is, for every mapped registry check, assets of its type with
// every subset of its RequiredKeys present under several value assignments,
// plus CIEM principals across tiers and permission-key presence: the shapes
// whose evaluability the sample reduction must preserve.
func evidenceCorpus() []asset.Asset {
	reg := checks.Default()
	var out []asset.Asset
	seen := map[string]bool{}
	for _, c := range controls {
		for _, id := range c.CheckIDs {
			chk, ok := reg.ByID(id)
			if !ok || seen[id] {
				continue
			}
			seen[id] = true
			typ := chk.AssetType
			if typ == "" {
				typ = "k8s_role_binding"
			}
			values := append(append([]string{}, chk.ProbeValues...), "observed", "")
			if slices.Contains(chk.RequiredKeys, "ingress") || slices.Contains(chk.RequiredKeys, "egress") {
				values = append(values, sgRuleLists...)
			}
			n := len(chk.RequiredKeys)
			for mask := 0; mask < 1<<n; mask++ {
				for vi := range values {
					md := map[string]string{}
					for ki, k := range chk.RequiredKeys {
						if mask&(1<<ki) != 0 {
							md[k] = values[(vi+ki)%len(values)]
						}
					}
					out = append(out, asset.Asset{Provider: chk.Provider, Type: typ, Metadata: md})
				}
			}
		}
	}
	for _, sc := range ciemScopes {
		for _, typ := range sc.types {
			for _, tier := range []string{"", ciem.TierUnknown, ciem.TierStandard, "admin"} {
				for mask := 0; mask < 8; mask++ {
					md := map[string]string{}
					if tier != "" {
						md[ciem.MetaPrivilegeTier] = tier
					}
					for ki, k := range []string{"policies", "permissions", "role_grants"} {
						if mask&(1<<ki) != 0 {
							md[k] = `[{"doc":` + strconv.Itoa(mask) + `}]`
						}
					}
					out = append(out, asset.Asset{Provider: sc.provider, Type: typ, Metadata: md})
				}
			}
		}
	}
	return out
}

func allMappedIDs() []string {
	var ids []string
	for _, c := range controls {
		ids = append(ids, c.CheckIDs...)
	}
	return ids
}

// The sample reduction keeps exactly what evaluability reads: on every corpus
// asset, every mapped check's Evaluable and ciem.Graded answer the same on the
// reduced asset as on the raw one. So grouping on the reduced evidence puts
// only identically-answering assets together, whichever is read first.
func TestReduceEvidence_PreservesEvaluability(t *testing.T) {
	reg := checks.Default()
	svc := NewService(fakeFindings{}, &fakeInventory{}, reg, &fakeConnectors{})
	spec := svc.evidenceSpec(allMappedIDs())
	for _, a := range evidenceCorpus() {
		r := reduceEvidence(spec, a)
		require.Equalf(t, ciem.Graded(a), ciem.Graded(r), "Graded on %v → %v", a.Metadata, r.Metadata)
		for _, id := range allMappedIDs() {
			chk, ok := reg.ByID(id)
			if !ok || !chk.AppliesTo(a) {
				continue
			}
			require.Equalf(t, chk.Evaluable(a), chk.Evaluable(r), "%s on %s/%s %v → %v", id, a.Provider, a.Type, a.Metadata, r.Metadata)
		}
	}
}

// The reduction is what keeps the read small: values nothing reads collapse.
func TestSampleByEvidence_CollapsesValuesEvaluabilityDoesNotRead(t *testing.T) {
	svc := NewService(fakeFindings{}, &fakeInventory{}, checks.Default(), &fakeConnectors{})
	// aws-eip-unassociated is no control's check any more (cost hygiene, not
	// posture); it stays here as the multi-key probe example.
	spec := svc.evidenceSpec(append(allMappedIDs(), "aws-eip-unassociated"))
	for _, k := range ciemEvidenceValueKeys {
		require.Contains(t, spec.ValueKeys, k)
	}
	require.NotContains(t, spec.ValueKeys, "policies", "AWS grading still needs policy presence only")
	var probeKeys []string
	for _, p := range spec.Probes {
		require.Greater(t, len(p.Keys), 1, "single-key checks need no probe set")
		probeKeys = append(probeKeys, p.Keys...)
	}
	require.Contains(t, probeKeys, "association_id")
	require.NotContains(t, probeKeys, "ingress")

	var sgs, users, eips, unassociated []asset.Asset
	for i := 0; i < 50; i++ {
		n := strconv.Itoa(i)
		sgs = append(sgs, asset.Asset{Provider: asset.ProviderAWS, Type: "security_group", Metadata: map[string]string{
			"ingress": `[{"protocol":"tcp","from_port":` + n + `,"to_port":` + n + `,"cidrs":["10.0.0.` + n + `/32"]}]`,
		}})
		users = append(users, asset.Asset{Provider: asset.ProviderAWS, Type: "iam_user", Metadata: map[string]string{
			ciem.MetaPrivilegeTier: ciem.TierStandard, "policies": `[{"arn":"` + n + `"}]`,
		}})
		eips = append(eips, asset.Asset{Provider: asset.ProviderAWS, Type: "elastic_ip", Metadata: map[string]string{
			"association_id": "eipassoc-" + n, "instance_id": "i-" + n, "network_interface_id": "eni-" + n,
		}})
		unassociated = append(unassociated, asset.Asset{Provider: asset.ProviderAWS, Type: "elastic_ip", Metadata: map[string]string{
			"instance_id": "i-" + n, "network_interface_id": "eni-" + n,
		}})
	}
	require.Len(t, sampleByEvidence(spec, sgs), 1, "decodable rule lists are one shape")
	require.Len(t, sampleByEvidence(spec, users), 1, "policy documents are read for presence only")
	require.Len(t, sampleByEvidence(spec, eips), 1, "a fully-present probe set is not probed")
	require.Len(t, sampleByEvidence(spec, unassociated), 50, "a partly-present probe set is probed over the present values")
	bad := append(append([]asset.Asset{}, sgs...), asset.Asset{Provider: asset.ProviderAWS, Type: "security_group", Metadata: map[string]string{"ingress": "{not json"}})
	require.Len(t, sampleByEvidence(spec, bad), 2, "an undecodable rule list is its own shape")
}

// keySetSamples is the old grouping: one arbitrary member per key set.
func keySetSamples(assets []asset.Asset) []asset.Asset {
	seen := map[string]bool{}
	var out []asset.Asset
	for _, a := range assets {
		keys := make([]string, 0, len(a.Metadata))
		for k := range a.Metadata {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		k := string(a.Provider) + "/" + a.Type + "/" + strings.Join(keys, ",")
		if !seen[k] {
			seen[k] = true
			out = append(out, a)
		}
	}
	return out
}

func allStates(t *testing.T, inv *fakeInventory) map[string]string {
	t.Helper()
	cov, err := NewService(fakeFindings{}, inv, checks.Default(), freshFor(inv.samples)).Compute(context.Background())
	require.NoError(t, err)
	out := map[string]string{}
	for _, st := range cov.Controls {
		out[st.Control.ID] = st.State
	}
	return out
}

// The assessment is the same in every read order. The fake groups as the
// real read does and keeps the first member of each group, so a grouping
// that let members disagree would show here — and the old one (any member
// per key set) does, which is what this test is for.
func TestCompute_AssessmentIsReadOrderIndependent(t *testing.T) {
	corpus := evidenceCorpus()
	rng := rand.New(rand.NewPCG(1, 2))
	shuffled := func() []asset.Asset {
		out := append([]asset.Asset(nil), corpus...)
		rng.Shuffle(len(out), func(a, b int) { out[a], out[b] = out[b], out[a] })
		return out
	}

	want := allStates(t, &fakeInventory{samples: corpus})
	for i := 0; i < 20; i++ {
		order := shuffled()
		require.Equalf(t, want, allStates(t, &fakeInventory{samples: order}), "order %d", i)
	}

	oldWant := allStates(t, &fakeInventory{samples: keySetSamples(corpus)})
	diverged := false
	for i := 0; i < 20 && !diverged; i++ {
		got := allStates(t, &fakeInventory{samples: keySetSamples(shuffled())})
		diverged = !maps.Equal(oldWant, got)
	}
	require.True(t, diverged, "the corpus must catch key-set-only grouping's order dependence")
}

// A pod check's evidence is sampled from CronJob templates too, since it runs
// on them (checks.Check.AssetTypes).
func TestEvidenceSpec_PodChecksSamplePodTemplates(t *testing.T) {
	reg := checks.Default()
	chk, ok := reg.ByID("k8s-privileged-container")
	require.True(t, ok)
	spec := NewService(fakeFindings{}, &fakeInventory{}, reg, &fakeConnectors{}).evidenceSpec([]string{chk.ID})
	require.Contains(t, spec.Types, "k8s_pod")
	require.Contains(t, spec.Types, "k8s_cronjob")
}

// An Oracle event check whose rule delivery is unconfirmed is not evaluable,
// and the reduction keeps the values that say so.
func TestReduceEvidence_KeepsOCIEventDeliveryValues(t *testing.T) {
	reg := checks.Default()
	chk, ok := reg.ByID("oci-no-idp-change-notification")
	require.True(t, ok)
	svc := NewService(fakeFindings{}, &fakeInventory{}, reg, &fakeConnectors{})
	spec := svc.evidenceSpec([]string{chk.ID})
	for _, k := range chk.RequiredKeys {
		require.Contains(t, spec.ValueKeys, k)
	}
	const idp = "com.oraclecloud.identitycontrolplane.createidentityprovider,com.oraclecloud.identitycontrolplane.deleteidentityprovider,com.oraclecloud.identitycontrolplane.updateidentityprovider"
	unknown := asset.Asset{Provider: asset.ProviderOCI, Type: "oci_tenancy", Metadata: map[string]string{"event_notification_types": "", "event_notification_unconfirmed_types": idp}}
	require.False(t, chk.Evaluable(unknown))
	require.False(t, chk.Evaluable(reduceEvidence(spec, unknown)))
	settled := asset.Asset{Provider: asset.ProviderOCI, Type: "oci_tenancy", Metadata: map[string]string{"event_notification_types": idp, "event_notification_unconfirmed_types": ""}}
	require.True(t, chk.Evaluable(reduceEvidence(spec, settled)))
}

// Every key an evaluability hook reads reaches the sample with its value. A
// hook can read keys its Violates does not, and a sample projected to
// RequiredKeys alone hands the hook an asset stripped of the evidence it judges.
func TestEvidenceSpecKeepsEveryHookKey(t *testing.T) {
	reg := checks.Default()
	svc := NewService(fakeFindings{}, &fakeInventory{}, reg, &fakeConnectors{})
	hooks := 0
	for _, chk := range reg.All() {
		if chk.Conclusive == nil && chk.Settles == nil {
			continue
		}
		hooks++
		require.NotEmptyf(t, chk.HookKeys, "%s: hook keys were not derived", chk.ID)
		spec := svc.evidenceSpec([]string{chk.ID})
		for _, k := range chk.HookKeys {
			require.Containsf(t, spec.Keys, k, "%s", chk.ID)
			require.Containsf(t, spec.ValueKeys, k, "%s", chk.ID)
		}
	}
	require.Positive(t, hooks)
}

// hookEvidence seeds, per hooked check, the evidence keys and the values that
// drive its hooks into their different answers. It is written by hand from the
// checks' source, not from the derived key sets, so a key the derivation
// misses is still put on the asset here: the projected sample then loses it
// and disagrees with the full asset.
var hookEvidence = map[string]map[string][]string{
	"aws-elb-http-no-https-redirect": {
		"type":                                  {"application", "network"},
		"http_listeners_without_https_redirect": {"none", "80", ""},
	},
	"aws-elbv2-listener-no-fips-tls": elbv2Evidence,
	"aws-elbv2-listener-no-pqc-tls":  elbv2Evidence,
	"aws-cloudfront-no-pqc-tls": {
		"default_certificate":      {"true", "false"},
		"minimum_protocol_version": {"TLSv1.3_2025", "TLSv1.2_2021", "TLSv1", "TLSv9_unknown"},
	},
	"gcp-cloudrun-unauthenticated": {
		"public":         {"true", "false"},
		"public_access":  {asset.PublicAccessConfirmed, asset.PublicAccessPossible, asset.PublicAccessNone, "unknown"},
		"invoker_public": {"true", "false", "unknown"},
	},
	"gcp-cloudsql-public-ip": {
		"public":                    {"true", "false"},
		"public_access":             {asset.PublicAccessPossible, asset.PublicAccessNone, "unknown"},
		"authorized_networks_world": {"true", "false"},
	},
	"cloudflare-access-bypass-everyone": cloudflarePolicyEvidence,
	"cloudflare-access-allow-everyone":  cloudflarePolicyEvidence,
	"cloudflare-access-no-policies":     cloudflarePolicyEvidence,
	"cloudflare-tunnel-hostname-no-access-application": {
		"ingress": {`[{"hostname":"app.example.test","service":"http://localhost:80","access_coverage":"none"}]`,
			`[{"hostname":"app.example.test","service":"http://localhost:80","access_coverage":"full"}]`, `[]`, `not json`},
	},
	"aws-backup-vault-policy-public":              publicPolicyEvidence,
	"aws-dynamodb-table-policy-public":            publicPolicyEvidence,
	"aws-efs-policy-public":                       publicPolicyEvidence,
	"aws-eventbridge-bus-policy-public":           publicPolicyEvidence,
	"aws-kms-key-policy-public":                   publicPolicyEvidence,
	"aws-sqs-queue-policy-public":                 publicPolicyEvidence,
	"aws-sns-topic-policy-public":                 publicPolicyEvidence,
	"aws-ecr-repository-policy-public":            publicPolicyEvidence,
	"aws-secretsmanager-resource-policy-public":   publicPolicyEvidence,
	"aws-lambda-public-access":                    publicPolicyEvidence,
	"oci-no-idp-change-notification":              ociEventEvidence,
	"oci-no-idp-group-mapping-notification":       ociEventEvidence,
	"oci-no-group-change-notification":            ociEventEvidence,
	"oci-no-policy-change-notification":           ociEventEvidence,
	"oci-no-user-change-notification":             ociEventEvidence,
	"oci-no-vcn-change-notification":              ociEventEvidence,
	"oci-no-route-table-change-notification":      ociEventEvidence,
	"oci-no-security-list-change-notification":    ociEventEvidence,
	"oci-no-nsg-change-notification":              ociEventEvidence,
	"oci-no-network-gateway-change-notification":  ociEventEvidence,
	"oci-no-local-login-notification":             ociEventEvidence,
	"oci-cloud-guard-problem-events-missing":      ociCloudGuardEvidence,
	"dns-cname-takeover-risk":                     dnsTakeoverEvidence,
	"dns-wildcard-cname-takeover-risk":            dnsTakeoverEvidence,
	"gcp-dns-cname-takeover-risk":                 dnsTakeoverEvidence,
	"gcp-dns-wildcard-cname-takeover-risk":        dnsTakeoverEvidence,
	"cloudflare-dns-cname-takeover-risk":          dnsTakeoverEvidence,
	"cloudflare-dns-wildcard-cname-takeover-risk": dnsTakeoverEvidence,
}

// dnsTakeoverEvidence drives dnsTakeoverConclusive: every verdict the DNS
// target stamp writes, against record types and values that do and do not
// join the inventory.
var dnsTakeoverEvidence = map[string][]string{
	"takeover_target": {"live", "missing", "unknown", "none"},
	"type":            {"A", "CNAME", "ALIAS", "TXT"},
	"values":          {"203.0.113.10", "d111111abcdef8.cloudfront.net", "old-app.herokuapp.com"},
}

// hookEvidenceExempt are hooked checks with no hookEvidence seed, each with a
// reason. TestHookEvidenceCoversEveryHookedCheck holds the two lists to the
// registry.
var hookEvidenceExempt = map[string]string{}

// publicPolicyEvidence drives publicAccessObserved: a read policy settles the
// check, an unread or undecodable one does not.
var publicPolicyEvidence = map[string][]string{
	"public_access": {asset.PublicAccessConfirmed, asset.PublicAccessPossible, asset.PublicAccessNone, "unknown"},
}

// ociEventTypes are an Events rule's watched types: none, every type, and one
// no control asks for. A wildcard in the unconfirmed rules only is unknown.
var ociEventTypes = []string{"", "*", "com.oraclecloud.unrelated.event"}

var ociEventEvidence = map[string][]string{
	"event_notification_types":             ociEventTypes,
	"event_notification_unconfirmed_types": ociEventTypes,
}

var ociCloudGuardEvidence = map[string][]string{
	"cloud_guard_event_types":             ociEventTypes,
	"cloud_guard_event_unconfirmed_types": ociEventTypes,
}

var elbv2Evidence = map[string][]string{
	"type": {"application", "network", "gateway", "classic", "unknown"},
	"tls_listener_policies": {"", "HTTPS:443=ELBSecurityPolicy-2016-08",
		"HTTPS:443=ELBSecurityPolicy-TLS13-1-0-FIPS-PQ-2025-09", "HTTPS:443=ELBSecurityPolicy-TLS13-1-0-PQ-2025-09",
		"HTTPS:443=ELBSecurityPolicy-TLS13-1-0-FIPS-2023-04", "HTTPS:443=Not-A-Policy",
		"HTTPS:443=ELBSecurityPolicy-TLS13-1-0-FIPS-PQ-2025-09,TLS:8443=Not-A-Policy"},
}

var cloudflarePolicyEvidence = map[string][]string{
	"policies": {`[{"decision":"bypass","include":["everyone"]}]`, `[{"decision":"allow","include":["everyone"]}]`,
		`[{"decision":"allow","include":["group"]}]`, `[]`, `not json`},
}

// Every hooked check is seeded in hookEvidence or exempted with a reason, and
// every seeded or exempted ID is a registered hooked check.
func TestHookEvidenceCoversEveryHookedCheck(t *testing.T) {
	reg := checks.Default()
	hooked := map[string]bool{}
	for _, chk := range reg.All() {
		if chk.Conclusive == nil && chk.Settles == nil {
			continue
		}
		hooked[chk.ID] = true
		_, seeded := hookEvidence[chk.ID]
		_, exempt := hookEvidenceExempt[chk.ID]
		require.Truef(t, seeded != exempt, "%s: seed it in hookEvidence or exempt it with a reason, not both or neither", chk.ID)
	}
	for id := range hookEvidence {
		require.Truef(t, hooked[id], "hookEvidence seeds %s, which is not a registered hooked check", id)
	}
	for id, reason := range hookEvidenceExempt {
		require.Truef(t, hooked[id], "hookEvidenceExempt names %s, which is not a registered hooked check", id)
		require.NotEmptyf(t, reason, "%s: an exemption needs a reason", id)
	}
}

// For every check with an evaluability hook, the compliance sample answers
// Evaluable as the full asset does, over every combination of its evidence
// keys absent or set to a seeded value, a probe value or a public_access
// grade. The keys are the derived ones and hookEvidence's hand-written ones,
// so a derivation that misses a key a hook reads fails here. Cloud Run
// {public:true, public_access:possible, invoker_public:unknown} is unevaluable
// in the runner and was evaluable once projected, before HookKeys.
func TestReducedEvidenceAgreesWithTheFullAsset(t *testing.T) {
	reg := checks.Default()
	svc := NewService(fakeFindings{}, &fakeInventory{}, reg, &fakeConnectors{})
	grades := []string{"true", "false", asset.PublicAccessConfirmed, asset.PublicAccessPossible, asset.PublicAccessNone, "unknown"}
	for _, chk := range reg.All() {
		if chk.Conclusive == nil && chk.Settles == nil {
			continue
		}
		t.Run(chk.ID, func(t *testing.T) {
			spec := svc.evidenceSpec([]string{chk.ID})
			seeded := hookEvidence[chk.ID]
			var keys []string
			for _, k := range slices.Concat(chk.RequiredKeys, chk.HookKeys, slices.Sorted(maps.Keys(seeded))) {
				if !slices.Contains(keys, k) {
					keys = append(keys, k)
				}
			}
			valuesFor := func(k string) []string {
				vs := []string{""}
				for _, v := range slices.Concat(seeded[k], chk.ProbeValues, grades) {
					if !slices.Contains(vs, v) {
						vs = append(vs, v)
					}
				}
				return vs
			}
			values := make([][]string, len(keys))
			combos := 1
			for i, k := range keys {
				values[i] = valuesFor(k)
				combos *= len(values[i]) + 1 // the extra index is an absent key
			}
			require.LessOrEqual(t, combos, 1<<17, "too many combinations for %d keys", len(keys))
			evaluable := 0
			for i := 0; i < combos; i++ {
				meta := map[string]string{}
				n := i
				for j, k := range keys {
					if v := n % (len(values[j]) + 1); v < len(values[j]) {
						meta[k] = values[j][v]
					}
					n /= len(values[j]) + 1
				}
				full := asset.Asset{Provider: chk.Provider, Type: chk.AssetType, Metadata: meta}
				want := chk.Evaluable(full)
				if want {
					evaluable++
				}
				require.Equalf(t, want, chk.Evaluable(reduceEvidence(spec, full)), "%s on %v", chk.ID, meta)
			}
			if seeded != nil {
				require.Positive(t, evaluable, "the seeded evidence must reach an evaluable asset")
				require.Less(t, evaluable, combos, "the seeded evidence must reach an unevaluable asset")
			}
		})
	}
	run, ok := reg.ByID("gcp-cloudrun-unauthenticated")
	require.True(t, ok)
	repro := asset.Asset{Provider: asset.ProviderGCP, Type: "cloudrun_service",
		Metadata: map[string]string{"public": "true", "public_access": asset.PublicAccessPossible, "invoker_public": "unknown"}}
	require.False(t, run.Evaluable(repro))
	require.False(t, run.Evaluable(reduceEvidence(svc.evidenceSpec([]string{run.ID}), repro)))
}

// A Cloud SQL instance returned without its IP configuration is recorded
// public=false beside public_access=unknown: the public-IP control has no
// evidence for it, so compliance must not count it as evaluated.
func TestCloudSQLUnknownExposureIsUnevaluated(t *testing.T) {
	reg := checks.Default()
	const id = "gcp-cloudsql-public-ip"
	svc := NewService(fakeFindings{}, &fakeInventory{}, reg, &fakeConnectors{})
	spec := svc.evidenceSpec([]string{id})
	instance := func(meta map[string]string) asset.Asset {
		return reduceEvidence(spec, asset.Asset{Provider: asset.ProviderGCP, Type: "cloudsql_instance", Metadata: meta})
	}
	unknown := instance(map[string]string{"public": "false", "public_access": "unknown"})
	require.Equal(t, evUnevaluated, svc.classify(id, []asset.Asset{unknown}))
	private := instance(map[string]string{"public": "false", "public_access": asset.PublicAccessNone, "authorized_networks_world": "false"})
	require.Equal(t, evEvaluated, svc.classify(id, []asset.Asset{private}))
}
