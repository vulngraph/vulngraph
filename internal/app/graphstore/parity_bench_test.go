package graphstore

import (
	"fmt"
	"os"
	"runtime"
	"slices"
	"sort"
	"testing"
	"time"
)

// BenchmarkEngineCorpus backs ADR 101's latency claim: every corpus query
// once per iteration, on each engine, over a synthetic graph of 100k nodes
// and (with GRAPH_PARITY_BENCH=430k) the 430k-node NodeBudget ceiling. It
// reports the corpus total and the slowest queries' latencies, and the heap
// the loaded graph holds. Run it one-shot:
//
//	go test ./internal/app/graphstore -run NONE -bench EngineCorpus -benchtime 1x
func BenchmarkEngineCorpus(b *testing.B) {
	if testing.Short() {
		b.Skip("loads 100k nodes or more")
	}
	sizes := []int{100_000}
	if os.Getenv("GRAPH_PARITY_BENCH") == "430k" {
		sizes = append(sizes, 430_000)
	}
	entries := readParityCorpus(b)
	for _, nodes := range sizes {
		// Nine labels carry perType nodes each; every loaded rel gets a fifth of
		// that many edges.
		perType := nodes / 9
		assets, edges, sigs := syntheticGraph(17, perType, 2*perType/10)
		for _, pe := range parityEngines {
			b.Run(fmt.Sprintf("%s/%dk", pe.name, nodes/1000), func(b *testing.B) {
				var before, after runtime.MemStats
				runtime.GC()
				runtime.ReadMemStats(&before)
				start := time.Now()
				eng, err := pe.open()
				if err != nil {
					b.Fatal(err)
				}
				defer eng.Close()
				loadEngine(b, eng, assets, edges, sigs)
				loadSecs := time.Since(start).Seconds()
				runtime.GC()
				runtime.ReadMemStats(&after)
				// Ladybug's graph lives in C memory, which the Go heap does not see.
				heapMiB := float64(after.HeapAlloc-min(before.HeapAlloc, after.HeapAlloc)) / (1 << 20)
				params := map[string]any{"threshold": int64(50)}
				lat := map[string]time.Duration{}
				b.ResetTimer()
				for b.Loop() {
					for _, e := range entries {
						q := substituteCorpusParams(e.Query, params)
						t0 := time.Now()
						runParityQuery(eng, q, nil, true)
						lat[e.ID] = max(lat[e.ID], time.Since(t0))
					}
				}
				b.StopTimer()
				ids := make([]string, 0, len(lat))
				var all []time.Duration
				for id, d := range lat {
					ids = append(ids, id)
					all = append(all, d)
				}
				sort.Slice(ids, func(i, j int) bool { return lat[ids[i]] > lat[ids[j]] })
				slices.Sort(all)
				b.ReportMetric(loadSecs, "load-s")
				b.ReportMetric(heapMiB, "go-heap-MiB")
				b.ReportMetric(float64(len(assets)), "assets")
				b.ReportMetric(float64(all[len(all)/2].Microseconds())/1000, "p50-ms")
				b.ReportMetric(float64(all[len(all)*95/100].Microseconds())/1000, "p95-ms")
				for _, id := range ids[:min(5, len(ids))] {
					b.Logf("slowest: %s %v", id, lat[id])
				}
			})
		}
	}
}
