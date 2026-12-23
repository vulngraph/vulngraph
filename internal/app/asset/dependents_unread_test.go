package asset

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDependentsUnread(t *testing.T) {
	tests := []struct {
		name string
		a    Asset
		want bool
	}{
		{"collector could not read accessors", Asset{Type: "gcp_secret", Metadata: map[string]string{MetaAccessorsKnown: "false"}}, true},
		{"accessors read", Asset{Type: "gcp_secret", Metadata: map[string]string{MetaAccessorsKnown: "true"}}, false},
		{"plain asset", Asset{Type: "ec2_instance"}, false},
		{"service-linked role by ARN", Asset{Type: "iam_role", ID: "arn:aws:iam::111122223333:role/aws-service-role/ecs.amazonaws.com/AWSServiceRoleForECS"}, true},
		{"service-linked role by path", Asset{Type: "iam_role", ID: "AWSServiceRoleForECS", Metadata: map[string]string{"path": "/aws-service-role/ecs.amazonaws.com/"}}, true},
		{"identity center role by ARN", Asset{Type: "iam_role", ID: "arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef"}, true},
		{"identity center role by path", Asset{Type: "iam_role", ID: "AWSReservedSSO_Admin_0123456789abcdef", Metadata: map[string]string{"path": "/aws-reserved/sso.amazonaws.com/"}}, true},
		{"ordinary role", Asset{Type: "iam_role", ID: "arn:aws:iam::111122223333:role/deploy", Metadata: map[string]string{"path": "/"}}, false},
		{"console service-role path is not service-linked", Asset{Type: "iam_role", ID: "arn:aws:iam::111122223333:role/service-role/app"}, false},
		{"reserved path on a non-role is not a role", Asset{Type: "iam_policy", ID: "arn:aws:iam::111122223333:role/aws-service-role/x/y"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, DependentsUnread(tt.a))
		})
	}
}
