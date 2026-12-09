package coveragedoc

import (
	"encoding/json"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/checks/benchmarks"
)

// CataloguePath is served as a static JSON file alongside the coverage document.
const CataloguePath = "docs/benchmarks.json"

type catalogueEntry struct {
	benchmarks.Benchmark
	Upstream benchmarks.SourceSnapshot `json:"upstream"`
}

// RenderCatalogue pairs each public mapping with the observation for its edition.
func RenderCatalogue(root string) ([]byte, error) {
	matrices, snapshots, err := loadMatrices(root)
	if err != nil {
		return nil, fmt.Errorf("RenderCatalogue: %w", err)
	}
	catalogue := struct {
		SchemaVersion int              `json:"schema_version"`
		Benchmarks    []catalogueEntry `json:"benchmarks"`
	}{SchemaVersion: 1}
	for _, matrix := range matrices {
		snapshot, ok := snapshots[matrix.ID]
		if !ok || snapshot.Pinned != matrix.Version {
			return nil, fmt.Errorf("RenderCatalogue: missing snapshot for %s edition %s", matrix.ID, matrix.Version)
		}
		catalogue.Benchmarks = append(catalogue.Benchmarks, catalogueEntry{matrix, snapshot})
	}
	data, err := json.MarshalIndent(catalogue, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("RenderCatalogue: %w", err)
	}
	return append(data, '\n'), nil
}
