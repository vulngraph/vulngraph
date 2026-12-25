package aws

import (
	"slices"
	"strings"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// edgeInjectsSecret links an ECS workload to a Secrets Manager secret or SSM
// parameter its task definition injects into a container (secrets[].valueFrom).
// ECS reads the value with the task execution role at launch and hands it to
// the container as an environment variable, so whoever controls the workload
// holds the secret.
const edgeInjectsSecret = "injects_secret"

// taskSecretEdges returns one injects_secret edge per distinct secret the task
// definition's containers name. A reference is a Secrets Manager ARN (possibly
// carrying a JSON key and version suffix), an SSM parameter ARN, or a bare SSM
// parameter name in the task's own region and account.
func taskSecretEdges(srcID, srcType string, td *ecstypes.TaskDefinition, region, accountID string) []asset.Edge {
	if td == nil {
		return nil
	}
	containers := map[string][]string{} // secret ID → containers that inject it
	dstType := map[string]string{}
	for _, cd := range td.ContainerDefinitions {
		for _, s := range cd.Secrets {
			id, typ := secretRefID(awssdk.ToString(s.ValueFrom), region, accountID)
			if id == "" {
				continue
			}
			dstType[id] = typ
			if name := awssdk.ToString(cd.Name); name != "" && !slices.Contains(containers[id], name) {
				containers[id] = append(containers[id], name)
			}
		}
	}
	ids := make([]string, 0, len(dstType))
	for id := range dstType {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	edges := make([]asset.Edge, 0, len(ids))
	for _, id := range ids {
		slices.Sort(containers[id])
		edges = append(edges, asset.Edge{
			SrcID: srcID, SrcType: srcType,
			DstID: id, DstType: dstType[id],
			EdgeType: edgeInjectsSecret,
			Properties: map[string]string{
				"via":        "execution_role",
				"containers": strings.Join(containers[id], ","),
			},
		})
	}
	return edges
}

// secretRefID maps a valueFrom reference to the asset ID and type the secrets
// collector gives it (secrets.go): a secret's full ARN, or a parameter ARN
// with a leading-slash name. "" for a reference it cannot place.
func secretRefID(ref, region, accountID string) (id, typ string) {
	switch {
	case ref == "":
		return "", ""
	case strings.HasPrefix(ref, "arn:"):
		parts := strings.Split(ref, ":")
		switch {
		case len(parts) >= 7 && parts[2] == "secretsmanager":
			// arn:p:secretsmanager:r:a:secret:name-AbCdEf[:json-key:stage:version]
			return strings.Join(parts[:7], ":"), "secretsmanager_secret"
		case len(parts) >= 6 && parts[2] == "ssm":
			return ref, "ssm_parameter" // arn:p:ssm:r:a:parameter/name
		}
		return "", ""
	default:
		return "arn:" + partitionFor(region) + ":ssm:" + region + ":" + accountID + ":parameter" + normalizeParamName(ref), "ssm_parameter"
	}
}
