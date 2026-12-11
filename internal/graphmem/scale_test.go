package graphmem

import (
	"fmt"
	"math/rand/v2"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// scaleNodes is the 430k-node ceiling NodeBudget is sized for, split across
// labels roughly as a large estate is.
var scaleNodes = map[string]int{
	graphschema.NodeAsset:        293_494,
	graphschema.NodeIamRole:      60_000,
	graphschema.NodeK8sWorkload:  45_000,
	graphschema.NodePackage:      20_000,
	graphschema.NodeRepo:         6_000,
	graphschema.NodeSubnet:       4_000,
	graphschema.NodeCloudAccount: 200,
	graphschema.NodeSSOGroup:     1_000,
	graphschema.NodeSSOPermSet:   300,
	graphschema.NodeDataClass:    6,
}

const scaleEdges = 500_000

// scaleRelWeight skews the 500k edges towards the high-volume rels; every
// other loaded rel gets weight 1.
var scaleRelWeight = map[string]int{
	"Accesses": 30, "ConnectedViaSG": 10, "AllowsFrom": 10, "CanAssume": 10, "RunsImage": 10,
	"ProtectedBy": 8, "HasRole": 8, "ExecutesAs": 8, "ExecutesAsK8sWorkload": 5, "Binds": 5,
	"BindsK8sWorkload": 5, "ExposedToInternet": 3, "DnsPointsTo": 3, "MemberOf": 2,
}

var (
	scaleTypes     = []string{"ec2_instance", "s3_bucket", "security_group", "lambda_function", "rds_instance", "load_balancer", "k8s_service", "dns_record", "container_image", "gce_instance"}
	scaleProviders = []string{"aws", "gcp", "azure", "kubernetes", "github"}
	scaleRegions   = []string{"", "us-east-1", "us-west-2", "eu-west-1", "eu-central-1", "ap-southeast-2", "us-central1", "westeurope"}
	scaleVia       = []string{"", "sg_rule", "iam_policy", "trust_policy", "k8s_rbac", "correlate", "collector", "dns"}
	scaleTrust     = []string{"", "public", "federated", "cross_account", "same_account", "service"}
)

// scaleValue fills one column the way the loader does: strings drawn from
// small vocabularies where the real column is categorical, unique where it
// is a name, empty (NULL) where the real column is usually unset.
func scaleValue(rng *rand.Rand, p graphschema.Prop, label string, row int) Value {
	pick := func(vs []string) Value { return mustCopy(vs[rng.IntN(len(vs))]) }
	switch p.Name {
	case "name":
		return mustCopy(fmt.Sprintf("%s-resource-%d", label, row))
	case "type":
		return pick(scaleTypes)
	case "provider":
		return pick(scaleProviders)
	case "region":
		return pick(scaleRegions)
	case "account_id":
		return mustCopy(fmt.Sprintf("%012d", rng.IntN(200)))
	case "trust_entry":
		return pick(scaleTrust)
	case "expires_at", "cve_id", "zone_id":
		if rng.IntN(50) == 0 {
			return mustCopy("2027-03-01T00:00:00Z")
		}
		return Null()
	case "score", "max_score":
		return Int(int32(rng.IntN(101))) //nolint:gosec // 0-100
	case "internet_hops":
		return Int(int32(rng.IntN(6)) - 2) //nolint:gosec // -2..3
	case "encrypted":
		return Int(2)
	}
	switch p.Type {
	case graphschema.PropString:
		return mustCopy(fmt.Sprintf("%s-%d", p.Name, rng.IntN(1000)))
	case graphschema.PropFloat:
		return Float(rng.Float64())
	case graphschema.PropFlag:
		return Int(int32(rng.IntN(20) / 19)) //nolint:gosec // 0 or 1
	}
	return Int(int32(rng.IntN(5))) //nolint:gosec // small
}

func mustCopy(s string) Value {
	v, err := CopyValue(s)
	if err != nil {
		panic(err)
	}
	return v
}

func scaleID(label string, row int) string {
	return fmt.Sprintf("arn:aws:%s:us-east-1:%012d:resource/%s-%017x", label, row%200, label, row)
}

func buildScaleGraph(t *testing.T) *Snapshot {
	t.Helper()
	rng := rand.New(rand.NewPCG(1, 2)) //nolint:gosec // deterministic test data
	b := NewBuilder()
	for _, l := range graphschema.NodeLabels {
		lid, _ := LabelByName(l.Name)
		vals := make([]Value, len(lid.Props()))
		for row := range scaleNodes[l.Name] {
			vals[0] = Str(scaleID(l.Name, row))
			for i := 1; i < len(vals); i++ {
				vals[i] = scaleValue(rng, lid.Props()[i], l.Name, row)
			}
			require.NoError(t, b.AddNode(l.Name, vals))
		}
	}
	require.NoError(t, b.MergeNode(graphschema.NodeAsset, "internet", map[string]Value{"name": Str("internet"), "type": Str("internet"), "score": Int(0)}))

	total := 0
	for _, r := range graphschema.LoadedRels() {
		total += max(scaleRelWeight[r.Name], 1)
	}
	for _, r := range graphschema.LoadedRels() {
		rid, _ := RelByName(r.Name)
		from, to := rid.Endpoints()
		nFrom, nTo := scaleNodes[from.Name()], scaleNodes[to.Name()]
		props := make([]Value, len(rid.Props()))
		for range scaleEdges * max(scaleRelWeight[r.Name], 1) / total {
			src := scaleID(from.Name(), rng.IntN(nFrom))
			dst := "internet"
			if r.Name != "ExposedToInternet" {
				dst = scaleID(to.Name(), rng.IntN(nTo))
			}
			for i, p := range rid.Props() {
				props[i] = mustCopy(scaleVia[rng.IntN(len(scaleVia))])
				if p.Name == "permissions" {
					props[i] = mustCopy(`{"contents":"write"}`)
				}
			}
			require.NoError(t, b.AddRel(r.Name, src, dst, props))
		}
	}
	snap, err := b.Build()
	require.NoError(t, err)
	return snap
}

func heapInUse() uint64 {
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return m.HeapAlloc
}

// TestScale430k builds the 430k-node / 500k-edge ceiling, measures its
// footprint and build time, and walks every adjacency in both directions.
// The per-node ceiling is the plan's "well under 1 KiB" (Ladybug holds about
// 23 KiB per node at this size).
func TestScale430k(t *testing.T) {
	if testing.Short() {
		t.Skip("scale test")
	}
	before := heapInUse()
	start := time.Now()
	snap := buildScaleGraph(t)
	buildDur := time.Since(start)
	heap := heapInUse() - before

	nodes, edges := 0, 0
	for _, n := range snap.NodeCounts() {
		nodes += int(n)
	}
	for _, n := range snap.RelCounts() {
		edges += int(n)
	}
	require.GreaterOrEqual(t, nodes, 430_000)
	require.GreaterOrEqual(t, edges, 490_000)

	start = time.Now()
	walked, probes := 0, 0
	for r := range RelCount() {
		rid := RelID(r) //nolint:gosec // small
		from, to := rid.Endpoints()
		for n := range snap.LabelScan(from) {
			probes++
			for range snap.Expand(n, rid, Out) {
				walked++
			}
		}
		for n := range snap.LabelScan(to) {
			probes++
			for range snap.Expand(n, rid, In) {
				walked++
			}
		}
	}
	expandDur := time.Since(start)
	require.Equal(t, 2*edges, walked, "every edge is walked once per direction")

	est := snap.MemoryBytes()
	t.Logf("nodes=%d edges=%d build=%s", nodes, edges, buildDur.Round(time.Millisecond))
	t.Logf("heap=%.1f MiB (%.0f B/node) MemoryBytes=%.1f MiB (%.0f B/node)",
		float64(heap)/(1<<20), float64(heap)/float64(nodes), float64(est)/(1<<20), float64(est)/float64(nodes))
	t.Logf("expand: %d edge visits from %d node expansions in %s (%.1f M edges/s, %.0f ns/expansion)",
		walked, probes, expandDur.Round(time.Millisecond), float64(walked)/expandDur.Seconds()/1e6,
		float64(expandDur.Nanoseconds())/float64(probes))

	assert.Less(t, float64(heap)/float64(nodes), 1024.0, "bytes per node")
	assert.InEpsilon(t, float64(heap), float64(est), 0.35, "MemoryBytes tracks the measured heap")
	runtime.KeepAlive(snap)
}
