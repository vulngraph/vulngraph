package aws

import "github.com/vulngraph/vulngraph/internal/app/asset"

// globalScope stamps assets as read by the global services scope
// (asset.MetaReadScope). Every asset collectGlobalServices returns passes
// through it, so the stamp is the collector's own record of what it lists
// globally, whatever region the resource sits in.
func globalScope(assets []asset.Asset) []asset.Asset {
	stampReadScope(assets, asset.ReadScopeGlobal)
	return assets
}

// stampRegionScope stamps every asset not already stamped as read by its
// region's scope: what the global services scope did not return.
func stampRegionScope(assets []asset.Asset) {
	stampReadScope(assets, asset.ReadScopeRegion)
}

func stampReadScope(assets []asset.Asset, scope string) {
	for i := range assets {
		if assets[i].Metadata == nil {
			assets[i].Metadata = map[string]string{}
		}
		if assets[i].Metadata[asset.MetaReadScope] == "" {
			assets[i].Metadata[asset.MetaReadScope] = scope
		}
	}
}
