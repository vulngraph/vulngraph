package aws

import (
	"context"
	"testing"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	ecstypes "github.com/aws/aws-sdk-go-v2/service/ecs/types"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

func TestSecretRefID(t *testing.T) {
	for _, tc := range []struct {
		ref, wantID, wantType string
	}{
		{"arn:aws:secretsmanager:eu-west-1:111111111111:secret:db-AbCdEf", "arn:aws:secretsmanager:eu-west-1:111111111111:secret:db-AbCdEf", "secretsmanager_secret"},
		{"arn:aws:secretsmanager:eu-west-1:111111111111:secret:db-AbCdEf:password::", "arn:aws:secretsmanager:eu-west-1:111111111111:secret:db-AbCdEf", "secretsmanager_secret"},
		{"arn:aws:ssm:eu-west-1:111111111111:parameter/app/token", "arn:aws:ssm:eu-west-1:111111111111:parameter/app/token", "ssm_parameter"},
		{"app-token", "arn:aws:ssm:eu-west-1:111111111111:parameter/app-token", "ssm_parameter"},
		{"/app/token", "arn:aws:ssm:eu-west-1:111111111111:parameter/app/token", "ssm_parameter"},
		{"arn:aws:s3:::not-a-secret", "", ""},
		{"", "", ""},
	} {
		id, typ := secretRefID(tc.ref, "eu-west-1", "111111111111")
		require.Equal(t, tc.wantID, id, tc.ref)
		require.Equal(t, tc.wantType, typ, tc.ref)
	}
}

func secretTaskDef(arn, role string) *ecstypes.TaskDefinition {
	return &ecstypes.TaskDefinition{
		TaskDefinitionArn: awssdk.String(arn),
		TaskRoleArn:       awssdk.String(role),
		NetworkMode:       ecstypes.NetworkModeAwsvpc,
		ContainerDefinitions: []ecstypes.ContainerDefinition{
			{Name: awssdk.String("app"), Image: awssdk.String("app:1"), Secrets: []ecstypes.Secret{
				{Name: awssdk.String("DB_PASSWORD"), ValueFrom: awssdk.String("arn:aws:secretsmanager:eu-west-1:1:secret:db-AbCdEf:password::")},
				{Name: awssdk.String("DB_USER"), ValueFrom: awssdk.String("arn:aws:secretsmanager:eu-west-1:1:secret:db-AbCdEf:username::")},
			}},
			{Name: awssdk.String("worker"), Image: awssdk.String("worker:1"), Secrets: []ecstypes.Secret{
				{Name: awssdk.String("DB_PASSWORD"), ValueFrom: awssdk.String("arn:aws:secretsmanager:eu-west-1:1:secret:db-AbCdEf:password::")},
				{Name: awssdk.String("API_TOKEN"), ValueFrom: awssdk.String("api-token")},
			}},
		},
	}
}

// Secrets a task definition injects (secrets[].valueFrom, read by the
// execution role) were not modelled, so the service's blast left out every
// secret its containers are handed.
func TestCollectECS_ServiceInjectsTaskDefinitionSecrets(t *testing.T) {
	f := ecsTestFake()
	f.taskDef = secretTaskDef("arn:aws:ecs:eu-west-1:1:task-definition/web:3", "arn:aws:iam::1:role/web-task-role")
	tgs := &fakeTargetGroups{lbsByTG: map[string][]string{ecsTestTG: {ecsTestLB}}}

	_, edges, _, err := collectECSResources(context.Background(), f, tgs, "eu-west-1", "1", time.Now())
	require.NoError(t, err)
	got := edgesOfType(edges, edgeInjectsSecret)
	require.Len(t, got, 2, "one edge per distinct secret, however many containers or JSON keys name it")
	require.Equal(t, asset.Edge{
		SrcID: ecsTestService, SrcType: "ecs_service",
		DstID: "arn:aws:secretsmanager:eu-west-1:1:secret:db-AbCdEf", DstType: "secretsmanager_secret",
		EdgeType:   edgeInjectsSecret,
		Properties: map[string]string{"via": "execution_role", "containers": "app,worker"},
	}, got[0])
	require.Equal(t, "arn:aws:ssm:eu-west-1:1:parameter/api-token", got[1].DstID)
	require.Equal(t, "ssm_parameter", got[1].DstType)
}

// A task definition no service runs is still run (standalone or scheduled
// tasks), but its task role was never recorded, so the role had no workload
// and its secrets no holder.
func TestCollectECS_StandaloneTaskDefinitionRoleAndSecrets(t *testing.T) {
	const tdARN = "arn:aws:ecs:eu-west-1:1:task-definition/batch:7"
	f := &fakeECS{
		families: [][]string{{"batch"}},
		latest:   map[string]*ecstypes.TaskDefinition{"batch": secretTaskDef(tdARN, "arn:aws:iam::1:role/batch-task-role")},
	}
	assets, edges, _, err := collectECSResources(context.Background(), f, nil, "eu-west-1", "1", time.Now())
	require.NoError(t, err)
	tds := byTypeOf(assets)["ecs_task_definition"]
	require.Len(t, tds, 1)
	require.Equal(t, "arn:aws:iam::1:role/batch-task-role", tds[0].Metadata["exec_role"], "the task role is the executes_as target")
	got := edgesOfType(edges, edgeInjectsSecret)
	require.Len(t, got, 2)
	for _, e := range got {
		require.Equal(t, tds[0].ID, e.SrcID)
		require.Equal(t, "ecs_task_definition", e.SrcType)
	}
}
