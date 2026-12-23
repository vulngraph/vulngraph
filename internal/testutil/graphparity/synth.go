// Package graphparity is test support for ADR 101's differential harness: a
// seeded synthetic graph over every label and loaded rel of the registry, and
// a seeded, schema-aware generator of read-only Cypher over the supported
// subset. graphstore's parity tests and cmd/graph's detection-key test share
// it, which is why it is not a _test file.
package graphparity

import (
	"fmt"
	"math/rand/v2"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// Signal is one resource's signal rollup, the fields of graphstore's
// NodeSignals the synthetic graph sets.
type Signal struct {
	HasKEV, Exploitable    bool
	MaxScore, PrivescCount int
}

// syntheticAssetTypes are generic Asset-label types the synthetic graph uses.
var syntheticAssetTypes = []string{
	"ec2_instance", "s3_bucket", "security_group", "load_balancer", "lambda_function",
	"rds_instance", "secretsmanager_secret", "github_workflow", "ecs_service", "vpc",
}

// InternetNodeID is graphstore's internet sentinel id.
const InternetNodeID = "internet"

// dataClassIDs are the DataClass sentinel ids the loader seeds.
func dataClassIDs() []string {
	l, _ := graphschema.NodeLabelByName(graphschema.NodeDataClass)
	for _, p := range l.Props {
		if p.Name == "id" {
			return p.Values
		}
	}
	return nil
}

// SyntheticGraph is a seeded random graph over every label and every edge
// type of the registry, with endpoints typed for each rel table the edge type
// can route to: perType assets per label (per asset type on Asset) and
// edgesPerRel edges per rel table. Rows the loader refuses are refused the
// same way by every engine.
func SyntheticGraph(seed uint64, perType, edgesPerRel int) ([]asset.Asset, []asset.Edge, map[string]Signal) {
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
		if l.Name == graphschema.NodeAsset {
			types = syntheticAssetTypes
		}
		if len(types) == 0 || l.Name == graphschema.NodeDataClass {
			continue
		}
		for i := range perType {
			add(l.Name, types[i%len(types)], i)
		}
	}
	sentinels := dataClassIDs()
	var edges []asset.Edge
	pick := func(label string) (asset.Asset, bool) {
		if label == graphschema.NodeDataClass {
			return asset.Asset{ID: sentinels[rng.IntN(len(sentinels))], Type: "data_class"}, true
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
	exposures := 0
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
				p := props()
				if et.Type == "exposed_to_internet" {
					// Alternate the tiers so the graph carries both; the choice does
					// not touch the rng, so every other edge stays as it was.
					exposures++
					p[asset.EdgePropPublicAccess] = asset.PublicAccessConfirmed
					if exposures%2 == 0 {
						p[asset.EdgePropPublicAccess] = asset.PublicAccessPossible
					}
				}
				edges = append(edges, asset.Edge{SrcID: src.ID, SrcType: src.Type, DstID: dst.ID, DstType: dst.Type, EdgeType: et.Type, Properties: p})
			}
		}
	}
	sigs := map[string]Signal{}
	for _, a := range assets {
		if rng.IntN(4) == 0 {
			sigs[a.ID] = Signal{HasKEV: rng.IntN(2) == 0, Exploitable: rng.IntN(2) == 0, MaxScore: rng.IntN(101), PrivescCount: rng.IntN(3)}
		}
	}
	return assets, edges, sigs
}

// Rescore returns a copy of assets with every tenth non-zero risk score moved
// (a zero score decides whether the asset loads at all), and
// nothing else, so a second sync takes the in-place score refresh rather
// than a rebuild.
func Rescore(assets []asset.Asset) []asset.Asset {
	out := make([]asset.Asset, len(assets))
	for i, a := range assets {
		if i%10 == 0 && a.RiskScore > 0 {
			a.RiskScore = uint8((int(a.RiskScore)+17)%100 + 1)
		}
		out[i] = a
	}
	return out
}

// Resignal returns a seeded rollup over assets that differs from the
// synthetic graph's: some resources gain signals, some lose them.
func Resignal(seed uint64, assets []asset.Asset) map[string]Signal {
	rng := rand.New(rand.NewPCG(seed, seed^0x27d4eb2f))
	out := map[string]Signal{}
	for _, a := range assets {
		if rng.IntN(8) == 0 {
			out[a.ID] = Signal{HasKEV: rng.IntN(2) == 0, Exploitable: rng.IntN(3) == 0, MaxScore: rng.IntN(101), PrivescCount: rng.IntN(4)}
		}
	}
	return out
}
