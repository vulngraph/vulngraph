package graphstore

import (
	"fmt"
	"math/rand/v2"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// syntheticAssetTypes are generic Asset-label types the synthetic graph uses.
var syntheticAssetTypes = []string{
	"ec2_instance", "s3_bucket", "security_group", "load_balancer", "lambda_function",
	"rds_instance", "secretsmanager_secret", "github_workflow", "ecs_service", "vpc",
}

// syntheticGraph is a seeded random graph over every label and every edge
// type of the registry, with endpoints typed for each rel table the edge
// type can route to. Rows the loader refuses are refused the same way for
// both engines.
func syntheticGraph(seed uint64, perType, edgesPerRel int) ([]asset.Asset, []asset.Edge, map[string]NodeSignals) {
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	byLabel := map[string][]asset.Asset{}
	var assets []asset.Asset
	add := func(label, typ string, i int) {
		a := asset.Asset{
			ID:   fmt.Sprintf("%s-%d", typ, i),
			Name: fmt.Sprintf("%s %d", typ, rng.IntN(perType)), Type: typ,
			Provider:  asset.Provider([]string{"aws", "gcp", "azure", "github", ""}[rng.IntN(5)]),
			Region:    []string{"eu-west-1", "us-east-1", ""}[rng.IntN(3)],
			AccountID: []string{"111", "222", ""}[rng.IntN(3)],
			RiskScore: uint8(rng.IntN(101)),
			Metadata:  map[string]string{"ecosystem": "npm", "version": fmt.Sprintf("1.%d", rng.IntN(5))},
		}
		if rng.IntN(10) == 0 {
			a.Name = ""
		}
		assets = append(assets, a)
		byLabel[label] = append(byLabel[label], a)
	}
	for _, l := range graphschema.NodeLabels {
		types := l.AssetTypes
		if l.Name == NodeAsset {
			types = syntheticAssetTypes
		}
		if len(types) == 0 || l.Name == NodeDataClass {
			continue
		}
		for i := range perType {
			add(l.Name, types[i%len(types)], i)
		}
	}
	var edges []asset.Edge
	pick := func(label string) (asset.Asset, bool) {
		if label == NodeDataClass {
			id := dataClassSentinelIDs[rng.IntN(len(dataClassSentinelIDs))]
			return asset.Asset{ID: id, Type: "data_class"}, true
		}
		pool := byLabel[label]
		if len(pool) == 0 {
			return asset.Asset{}, false
		}
		return pool[rng.IntN(len(pool))], true
	}
	props := func() map[string]string {
		p := map[string]string{}
		for _, k := range []string{"via", "confidence", "provenance", "classification", "trust_type", "subject", "evidence", "coverage", "execution", "permissions", "condition", "scope", "image_ref", "path", "category"} {
			if rng.IntN(2) == 0 {
				p[k] = []string{"high", "low", "gh_workflow", "pii", "oidc", ""}[rng.IntN(6)]
			}
		}
		return p
	}
	for _, et := range graphschema.EdgeTypes {
		for _, relName := range append([]string{et.Rel}, et.Reroutes...) {
			rel, ok := graphschema.RelByName(relName)
			if !ok || !rel.Loaded {
				continue
			}
			for range edgesPerRel {
				src, ok1 := pick(rel.From)
				dst, ok2 := pick(rel.To)
				if !ok1 || !ok2 {
					continue
				}
				if et.Type == "exposed_to_internet" {
					dst = asset.Asset{ID: InternetNodeID, Type: "internet"}
				}
				edges = append(edges, asset.Edge{SrcID: src.ID, SrcType: src.Type, DstID: dst.ID, DstType: dst.Type, EdgeType: et.Type, Properties: props()})
			}
		}
	}
	sigs := map[string]NodeSignals{}
	for _, a := range assets {
		if rng.IntN(4) == 0 {
			sigs[a.ID] = NodeSignals{HasKEV: rng.IntN(2) == 0, Exploitable: rng.IntN(2) == 0, MaxScore: rng.IntN(101), PrivescCount: rng.IntN(3)}
		}
	}
	return assets, edges, sigs
}
