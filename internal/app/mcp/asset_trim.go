package mcp

import (
	"cmp"
	"slices"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// Metadata budgets of one asset: a row of list_assets, and the asset block of
// get_asset_context and investigate_resource. An IAM role's inline policies
// can make one asset's metadata larger than maxResultBytes, which made the
// asset unreadable by any tool and stopped list_assets paging at its row.
const (
	rowMetadataBudget    = 16 << 10
	detailMetadataBudget = 32 << 10
)

// metadataOmittedNote says what metadata_omitted lists, in the descriptions.
const metadataOmittedNote = "metadata_omitted names the metadata keys left out because the asset's metadata was over the response budget (largest values first); the rest of the asset is complete."

// trimMetadata returns m without its largest values until the rest fits in
// budget bytes, and the keys it left out (sorted). m is not modified.
func trimMetadata(m map[string]string, budget int) (map[string]string, []string) {
	size := 0
	for k, v := range m {
		size += len(k) + len(v)
	}
	if size <= budget {
		return m, nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b string) int {
		return cmp.Or(cmp.Compare(len(m[b]), len(m[a])), cmp.Compare(a, b))
	})
	var omitted []string
	for _, k := range keys {
		if size <= budget {
			break
		}
		size -= len(k) + len(m[k])
		omitted = append(omitted, k)
	}
	out := make(map[string]string, len(m)-len(omitted))
	for k, v := range m {
		if !slices.Contains(omitted, k) {
			out[k] = v
		}
	}
	slices.Sort(omitted)
	return out, omitted
}

// assetPage is list_assets' result: the Assets page, with the metadata keys
// each over-budget row left out, by asset id.
type assetPage struct {
	asset.AssetListResponse
	MetadataOmitted map[string][]string `json:"metadata_omitted,omitempty"`
	// ScanPartialNote says, on a short page the bounded scan cut, that the
	// list is not over: an empty page with scan_partial read as "no prod assets".
	ScanPartialNote string `json:"scan_partial_note,omitempty"`
	// CollectionGap says, on a list of a Kubernetes type or provider, which
	// managed clusters no Kubernetes connector reads inside: their assets
	// were never collected, so an empty page there is not "none".
	CollectionGap string `json:"collection_gap,omitempty"`
}

// scanPartialNote is ScanPartialNote's text.
const scanPartialNote = "the environment or owner filter is applied to a bounded scan of rows, and the scan stopped before this page filled: " +
	"a short or empty page is NOT the end of the list; pass next_cursor back as cursor to keep reading"

// trimRows trims each row's (and group member's) metadata to the row budget.
func trimRows(rows []asset.AssetRowResponse, omitted map[string][]string) {
	for i := range rows {
		var keys []string
		rows[i].Metadata, keys = trimMetadata(rows[i].Metadata, rowMetadataBudget)
		if len(keys) > 0 {
			omitted[rows[i].ID] = keys
		}
		trimRows(rows[i].Members, omitted)
	}
}
