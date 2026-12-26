package main

// workerGraphOffWarning names what the worker runs without when the graph
// engine is not configured, or returns "" when it is. Logged once at startup:
// without it a source checkout that never set GRAPH_RPC_PORT reads as a
// fully featured worker. A worker that names another's engine (GRAPH_RPC_URL)
// reads it remotely, and says what it still runs without.
func workerGraphOffWarning(getenv func(string) string) string {
	if getenv("GRAPH_RPC_PORT") != "" {
		return ""
	}
	if getenv("GRAPH_RPC_URL") != "" {
		return "worker: graph engine remote (GRAPH_RPC_PORT unset, GRAPH_RPC_URL set): enrichment and respond read " +
			"the graph over the internal RPC and read ClickHouse, or leave internet reach unknown, when it does not answer; " +
			"saved-query detections fail and this worker serves no graph RPC (docs/architecture-scaling.md#remote-graph)"
	}
	return "worker: graph engine off (GRAPH_RPC_PORT unset): no internet-reach scoring signal, " +
		"saved-query detections fail, and serve has no graph RPC; " +
		"blast radius and peer findings read ClickHouse instead (docs/configuration.md#graph-engine)"
}

// serveGraphOffWarning names what serve runs without when it has no worker
// graph RPC, or when it dials the RPC without the secret the worker requires;
// it returns "" otherwise.
func serveGraphOffWarning(getenv func(string) string) string {
	rpc := getenv("GRAPH_RPC_URL") != ""
	if rpc && getenv("GRAPH_RPC_SECRET") == "" {
		return "serve: GRAPH_RPC_URL set but GRAPH_RPC_SECRET unset: the worker serves no graph RPC " +
			"without the secret unless it runs with GRAPH_RPC_INSECURE=true (dev only), so calls to it fail " +
			"(docs/configuration.md#graph-engine)"
	}
	if rpc {
		return ""
	}
	return "serve: no graph engine (GRAPH_RPC_URL unset): raw Cypher, " +
		"saved-query runs, NL-to-Cypher and live AWS reads are unavailable; Explore traversals use the ClickHouse BFS " +
		"(docs/configuration.md#graph-engine)"
}
