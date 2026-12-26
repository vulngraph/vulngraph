package compliance

import "github.com/vulngraph/vulngraph/internal/app/ciem"

// The SOC2 CC6.3 controls map every rule of their cloud's CIEM catalog, so a
// technique added to the catalog counts toward its control with no second list
// to keep in step. They live outside domain.go because the ciem package
// carries storage imports that domain.go must not.
var (
	awsPrivescCheckIDs = privescRuleIDs(ciem.AWSPrivescRules())
	gcpPrivescCheckIDs = privescRuleIDs(ciem.GCPPrivescRules())
)

func privescRuleIDs(rules []ciem.PrivescRule) []string {
	ids := make([]string, 0, len(rules))
	for _, r := range rules {
		ids = append(ids, r.ID)
	}
	return ids
}
