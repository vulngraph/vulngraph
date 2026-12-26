package main

import (
	"context"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	collectk8s "github.com/vulngraph/vulngraph/internal/collect/kubernetes"
)

// eksTester adapts the Kubernetes collector's EKS connection test to
// connector.KubernetesTester.
type eksTester struct{ t collectk8s.EKSTester }

func (e eksTester) TestEKS(ctx context.Context, cfg map[string]string) []connector.ConnectionCheck {
	checks := e.t.TestEKS(ctx, cfg)
	out := make([]connector.ConnectionCheck, len(checks))
	for i, c := range checks {
		out[i] = connector.ConnectionCheck(c)
	}
	return out
}
