package connector

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAccountsByConnectorIncludesUnknownAccount(t *testing.T) {
	svc, repo := newTestService(t)
	ctx := context.Background()
	c, err := svc.Create(ctx, TypeAWS, "acme", map[string]string{"aws_access_key_id": "example", "region": "us-east-1"}, "")
	require.NoError(t, err)
	known, err := svc.Create(ctx, TypeAWS, "known", map[string]string{"role_arn": "arn:aws:iam::111111111111:role/example", "region": "us-east-1"}, "")
	require.NoError(t, err)
	disabled, err := svc.Create(ctx, TypeAWS, "disabled", map[string]string{"aws_access_key_id": "example", "region": "us-east-1"}, "")
	require.NoError(t, err)
	require.NoError(t, repo.SetEnabled(ctx, disabled.ID, false))
	got, err := svc.AccountsByConnector(ctx)
	require.NoError(t, err)
	require.Equal(t, map[string]string{c.ID: "", known.ID: "111111111111"}, got)
}

func TestAssertionAccountsByConnectorIncludesCloudProjects(t *testing.T) {
	svc, repo := newTestService(t)
	ctx := context.Background()
	aws, err := svc.Create(ctx, TypeAWS, "aws", map[string]string{"role_arn": "arn:aws:iam::111111111111:role/example", "region": "us-east-1"}, "")
	require.NoError(t, err)
	gcp, err := svc.Create(ctx, TypeGCP, "gcp", map[string]string{"project_id": "project-one"}, "")
	require.NoError(t, err)
	azure, err := svc.Create(ctx, TypeAzure, "azure", map[string]string{"subscription_id": "SUB-ONE"}, "")
	require.NoError(t, err)
	disabled, err := svc.Create(ctx, TypeGCP, "disabled", map[string]string{"project_id": "project-two"}, "")
	require.NoError(t, err)
	require.NoError(t, repo.SetEnabled(ctx, disabled.ID, false))
	got, err := svc.AssertionAccountsByConnector(ctx)
	require.NoError(t, err)
	require.Equal(t, map[string]string{aws.ID: "111111111111", gcp.ID: "project-one", azure.ID: "SUB-ONE"}, got)
}

func TestCreateAWSExternalIDFormat(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		valid       bool
	}{
		{"absent", "", true},
		{"minimum", "ab", true},
		{"allowed characters", "acme_+=,.@:/-", true},
		{"maximum", strings.Repeat("a", 1224), true},
		{"too short", "a", false},
		{"too long", strings.Repeat("a", 1225), false},
		{"space", "not valid", false},
		{"newline", "bad\nvalue", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, _ := newTestService(t)
			_, err := svc.Create(context.Background(), TypeAWS, "acme", map[string]string{
				"role_arn": "arn:aws:iam::111111111111:role/example", "region": "us-east-1", "external_id": tc.value,
			}, "")
			if tc.valid {
				require.NoError(t, err)
			} else {
				require.ErrorIs(t, err, ErrInvalidConfig)
			}
		})
	}
}
