// Command site-demo-gen regenerates website/demo-graph.json, the graph the
// vulngraph.ai live demo draws. Run from the repo root:
//
//	go run ./cmd/site-demo-gen
//
// The graph is the demo connector's Acme estate run through the same pure steps
// the worker applies before a graph engine load: the collector, the CIEM analysis,
// the posture checks and the correlation rules. Nothing is drawn by hand.
// TestDemoGraphIsFresh fails CI when the committed file is stale.
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/rs/zerolog"
)

const outputPath = "website/demo-graph.json"

func main() {
	zerolog.SetGlobalLevel(zerolog.WarnLevel) // CIEM logs every path at debug
	b, err := render(context.Background())
	if err == nil {
		err = os.WriteFile(outputPath, b, 0o644)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "site-demo-gen: %v\n", err)
		os.Exit(1)
	}
	_, _ = fmt.Fprintln(os.Stdout, "wrote "+outputPath) //nolint:forbidigo // one-shot codegen CLI, not service code
}
