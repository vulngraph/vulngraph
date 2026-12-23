package collect

import (
	"fmt"
	"hash/fnv"
	"sort"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// secretSource is a metadata key a collector stamps with the credentials a
// workload carries, and where they live. An entry is a variable name
// (environment) or "rule:fingerprint" (a scanned script); never a value.
var secretSources = []struct{ key, location string }{
	{asset.MetaPlaintextEnv, "environment"},
	{asset.MetaUserDataSecrets, "user_data"},
	{asset.MetaMetadataSecrets, "instance_metadata"},
	{asset.MetaConfigSecrets, "build_config"},
	{asset.MetaDiskSecrets, "disk"},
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
	have := make(map[string]bool, n)
	for _, a := range res.Assets {
		have[a.ID] = true
	}
	for _, w := range res.Assets[:n] {
		for _, src := range secretSources {
			for _, entry := range strings.Split(w.Metadata[src.key], ",") {
				if entry == "" {
					continue
				}
				h := fnv.New64a()
				_, _ = h.Write([]byte(w.ID + "\x00" + src.location + "\x00" + entry))
				id := fmt.Sprintf("exposed_secret:%016x", h.Sum64())
				name, rule, path := entry, "", ""
				if src.location != "environment" {
					var rest string
					rule, rest, _ = strings.Cut(entry, ":")
					name = rule
					_, path, _ = strings.Cut(rest, ":")
				}
				if have[id] {
					continue
				}
				have[id] = true
				res.Assets = append(res.Assets, asset.Asset{
					ID: id, Name: name, Type: "exposed_secret",
					Provider: w.Provider, Region: w.Region, AccountID: w.AccountID,
					Metadata:     exposedSecretMeta(src.location, rule, path, w.Type),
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

func exposedSecretMeta(location, rule, path, holderType string) map[string]string {
	m := map[string]string{"location": location, "rule": rule, "holder_type": holderType}
	if path != "" {
		m["path"] = path
	}
	return m
}
