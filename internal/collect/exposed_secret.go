package collect

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// secretSource is a metadata key a collector stamps with the credentials a
// workload carries, and where they live. An entry is a variable name
// (environment) or "rule:fingerprint" (a scanned script); never a value.
var secretSources = []struct{ key, location string }{
	{"plaintext_secret_env", "environment"},
	{"userdata_secrets", "user_data"},
	{"metadata_secrets", "instance_metadata"},
	{"config_secrets", "build_config"},
}

// AddExposedSecrets turns every workload that carries credentials into graph
// structure: one exposed_secret asset per credential, linked by a holds_secret
// edge, so the credential raises the holder's risk score and answers "which
// workloads carry a credential" in the graph engine.
//
// The node's id is a hash of the holder, location and entry, so two workloads
// sharing a variable name stay separate nodes. A workload whose key is absent
// (unreadable) or empty (read, clean) adds nothing.
func AddExposedSecrets(res *Result) {
	n := len(res.Assets)
	for _, w := range res.Assets[:n] {
		for _, src := range secretSources {
			for _, entry := range strings.Split(w.Metadata[src.key], ",") {
				if entry == "" {
					continue
				}
				sum := sha256.Sum256([]byte(w.ID + "\x00" + src.location + "\x00" + entry))
				id := "exposed_secret:" + hex.EncodeToString(sum[:8])
				name, rule := entry, ""
				if src.location != "environment" {
					rule, _, _ = strings.Cut(entry, ":")
					name = rule
				}
				res.Assets = append(res.Assets, asset.Asset{
					ID: id, Name: name, Type: "exposed_secret",
					Provider: w.Provider, Region: w.Region, AccountID: w.AccountID,
					Metadata:     map[string]string{"location": src.location, "rule": rule, "holder_type": w.Type},
					DiscoveredAt: w.DiscoveredAt, LastSeen: w.LastSeen,
				})
				res.Edges = append(res.Edges, asset.Edge{
					SrcID: w.ID, SrcType: w.Type, DstID: id, DstType: "exposed_secret", EdgeType: "holds_secret",
				})
			}
		}
	}
	sort.SliceStable(res.Assets[n:], func(i, j int) bool { return res.Assets[n+i].ID < res.Assets[n+j].ID })
}
