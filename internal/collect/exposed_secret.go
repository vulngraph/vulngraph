package collect

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// AddExposedSecrets turns every workload that names plaintext credential
// variables (the plaintext_secret_env metadata key) into graph structure: one
// exposed_secret asset per variable, linked by a holds_secret edge, so the
// credential raises the holder's risk score and answers "which workloads carry
// a credential" in the graph engine.
//
// The node carries the variable's name and the holder's id, never the value:
// its id is a hash of both, scoped to the holder, so two workloads that share a
// variable name stay separate nodes. A workload whose key is absent (environment
// unreadable) or empty (read, clean) adds nothing.
func AddExposedSecrets(res *Result) {
	n := len(res.Assets)
	for _, w := range res.Assets[:n] {
		for _, name := range strings.Split(w.Metadata["plaintext_secret_env"], ",") {
			if name == "" {
				continue
			}
			sum := sha256.Sum256([]byte(w.ID + "\x00" + name))
			id := "exposed_secret:" + hex.EncodeToString(sum[:8])
			res.Assets = append(res.Assets, asset.Asset{
				ID:           id,
				Name:         name,
				Type:         "exposed_secret",
				Provider:     w.Provider,
				Region:       w.Region,
				AccountID:    w.AccountID,
				Metadata:     map[string]string{"location": "environment", "variable": name, "holder_type": w.Type},
				DiscoveredAt: w.DiscoveredAt,
				LastSeen:     w.LastSeen,
			})
			res.Edges = append(res.Edges, asset.Edge{
				SrcID: w.ID, SrcType: w.Type,
				DstID: id, DstType: "exposed_secret",
				EdgeType: "holds_secret",
			})
		}
	}
	sort.SliceStable(res.Assets[n:], func(i, j int) bool { return res.Assets[n+i].ID < res.Assets[n+j].ID })
}
