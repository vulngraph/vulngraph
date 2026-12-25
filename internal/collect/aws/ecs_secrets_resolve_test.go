package aws

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// injects_secret pointed at nodes no collector writes: a partial Secrets
// Manager ARN (no suffix) never matched the collected secret, and a plain
// String SSM parameter is configuration the collector does not read.
func TestResolveInjectedSecrets(t *testing.T) {
	const acct = "111111111111"
	full := "arn:aws:secretsmanager:eu-west-1:" + acct + ":secret:db-AbCdEf"
	param := "arn:aws:ssm:eu-west-1:" + acct + ":parameter/app/token"
	assets := []asset.Asset{
		{ID: full, Type: "secretsmanager_secret", Region: "eu-west-1"},
		{ID: param, Type: "ssm_parameter", Region: "eu-west-1"},
	}
	edge := func(dst, typ string) asset.Edge {
		return asset.Edge{SrcID: "svc", SrcType: "ecs_service", DstID: dst, DstType: typ, EdgeType: edgeInjectsSecret}
	}
	edges := []asset.Edge{
		edge(full, "secretsmanager_secret"),
		edge("arn:aws:secretsmanager:eu-west-1:"+acct+":secret:db", "secretsmanager_secret"),           // partial ARN
		edge(param, "ssm_parameter"),                                                                   // collected SecureString
		edge("arn:aws:ssm:eu-west-1:"+acct+":parameter/app/region", "ssm_parameter"),                   // plain String: dropped
		edge("arn:aws:ssm:eu-west-1:222222222222:parameter/shared", "ssm_parameter"),                   // another account: kept
		edge("arn:aws:secretsmanager:us-east-1:"+acct+":secret:other-XyZ123", "secretsmanager_secret"), // region with none collected: kept
		{SrcID: "svc", DstID: "c", EdgeType: "runs_container"},
	}
	got := resolveInjectedSecrets(assets, edges, acct)
	var dsts []string
	for _, e := range got {
		dsts = append(dsts, e.DstID)
	}
	require.Equal(t, []string{
		full, full, param,
		"arn:aws:ssm:eu-west-1:222222222222:parameter/shared",
		"arn:aws:secretsmanager:us-east-1:" + acct + ":secret:other-XyZ123",
		"c",
	}, dsts)
}
