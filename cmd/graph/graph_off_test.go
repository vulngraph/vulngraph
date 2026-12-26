package main

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestWorkerGraphOffWarning(t *testing.T) {
	require.Empty(t, workerGraphOffWarning(envFrom(map[string]string{"GRAPH_RPC_PORT": "8090"})))
	msg := workerGraphOffWarning(noEnv)
	require.Contains(t, msg, "GRAPH_RPC_PORT unset")
	require.Contains(t, msg, "internet-reach")
	require.Contains(t, msg, "saved-query")
	remote := workerGraphOffWarning(envFrom(map[string]string{"GRAPH_RPC_URL": "http://graph-engine:8090"}))
	require.Contains(t, remote, "graph engine remote")
	require.Contains(t, remote, "saved-query")
}

func TestServeGraphOffWarning(t *testing.T) {
	rpcWithSecret := map[string]string{"GRAPH_RPC_URL": "http://worker:8090", "GRAPH_RPC_SECRET": "s"}
	rpcNoSecret := map[string]string{"GRAPH_RPC_URL": "http://worker:8090"}
	tests := []struct {
		name string
		env  map[string]string
		want []string
	}{
		{name: "worker RPC", env: rpcWithSecret},
		{name: "none", env: map[string]string{}, want: []string{"raw Cypher", "NL-to-Cypher", "live AWS reads"}},
		{name: "worker RPC without secret", env: rpcNoSecret, want: []string{"GRAPH_RPC_SECRET unset"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			msg := serveGraphOffWarning(envFrom(tt.env))
			if tt.want == nil {
				require.Empty(t, msg)
				return
			}
			for _, w := range tt.want {
				require.Contains(t, msg, w)
			}
		})
	}
}
