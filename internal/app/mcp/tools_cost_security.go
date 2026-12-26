package mcp

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/costdata"
)

// WithCostSecurityAnomalies registers the read-only get_cost_security_anomalies
// tool: GET /api/cost/security-anomalies through the same service call and
// response builder, so an agent and the page cannot disagree.
func (h *Handler) WithCostSecurityAnomalies(r costdata.SecurityReader) *Handler {
	h.register(tool{
		Name:        "get_cost_security_anomalies",
		Annotations: annRead,
		Description: "AWS spend that suggests compromise, as GET /api/cost/security-anomalies: Amazon Bedrock spend (Marketplace-billed models included) in an account or region with no Bedrock baseline, " +
			"a spike over the baseline, or in a region the organization does not otherwise use (LLMjacking); EC2 instance spend that spikes, runs an instance family from thresholds.instance_classes " +
			"(GPU and accelerated by default) or a large type the account never ran, or runs in an unused region (cryptomining). Read from Cost Explorer by usage type (daily AmortizedCost and UsageQuantity, " +
			"grouped by linked account and usage type; region from the usage-type prefix, region_known false when the prefix is not recognised). The newest thresholds.eval_days days are judged against the earlier days of the 30-day window. " +
			"status says how far to trust an empty list: evaluated (every enabled AWS connector judged), partial, unknown or not_enabled, with reason; connectors and accounts list what could not be judged and why " +
			"(usage never collected, a failed or refused usage query, stale data, or an account with too little history). An empty anomalies list means nothing was found only when status is evaluated. " +
			"baseline_usd is absent when baseline_known is false (no baseline spend, not a $0 mean); provisional true means the observed day is the newest, which AWS may still revise. " +
			"Each anomaly is also a finding: list_findings with source " + costdata.SecurityFindingSource + " (title, metadata with the related open GuardDuty findings and any principal they name). " +
			"not_covered names what cost data cannot show.",
		InputSchema: objSchema(nil),
		handler: func(ctx context.Context, _ map[string]any) (any, error) {
			rep, err := r.SecurityAnomalies(ctx)
			if err != nil {
				return nil, fmt.Errorf("get_cost_security_anomalies: %w", err)
			}
			return costdata.NewSecurityResponse(rep), nil
		},
	})
	return h
}
