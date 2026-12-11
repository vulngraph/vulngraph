package aws

import (
	"encoding/json"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// jsonStrings reads a string-or-array-of-strings policy field.
func jsonStrings(raw json.RawMessage) []string {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return []string{one}
	}
	var many []string
	if json.Unmarshal(raw, &many) == nil {
		return many
	}
	return nil
}

// isAWSManagedPolicyARN reports whether a policy ARN is an AWS-managed policy
// (arn:<partition>:iam::aws:policy/...). Those share one ARN across every
// account, so per-policy findings are only raised on customer-managed ones.
func isAWSManagedPolicyARN(arn string) bool {
	return strings.Contains(arn, ":iam::aws:policy/")
}

// dedupePolicyAssets collapses the iam_policy asset each attachment emitted to
// one per ARN, keeping the copy with the most metadata: a document read that
// failed for one principal and succeeded for a later one must not leave two
// rows that disagree about what the policy grants.
func dedupePolicyAssets(assets []asset.Asset) []asset.Asset {
	best := map[string]int{}
	out := assets[:0]
	for _, a := range assets {
		if a.Type != "iam_policy" {
			out = append(out, a)
			continue
		}
		if i, ok := best[a.ID]; ok {
			if len(a.Metadata) > len(out[i].Metadata) {
				out[i] = a
			}
			continue
		}
		best[a.ID] = len(out)
		out = append(out, a)
	}
	return out
}
