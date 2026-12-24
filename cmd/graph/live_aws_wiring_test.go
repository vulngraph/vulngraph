package main

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"
)

// No connector role trusts serve's identity, so a live AWS read made in serve
// is always denied. Serve reaches AWS only through the worker's RPC route.
func TestServeLiveReadsGoThroughTheWorker(t *testing.T) {
	serve, err := os.ReadFile("serve.go")
	require.NoError(t, err)
	require.NotContains(t, string(serve), "mcp.NewLiveAWSCaller(", "serve must not assume connector roles itself")
	require.Contains(t, string(serve), "mcp.NewLiveAWSRPCClient(")
	// A connector syncs many regions: serve settles each read's region and
	// account (mcp.LiveAWSTargeting) before the worker makes it.
	require.Contains(t, string(serve), "mcp.NewLiveAWSTargeting(mcp.NewLiveAWSRPCClient(",
		"serve's live reads go through region and account targeting")

	worker, err := os.ReadFile("worker.go")
	require.NoError(t, err)
	require.Contains(t, string(worker), "mcp.NewLiveRPCHandler(", "the worker serves the live reads")
}
