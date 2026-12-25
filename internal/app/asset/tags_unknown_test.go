package asset

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// An asset whose tags were not read has no owner tag and no environment tag
// because nothing was read, not because it has none: both resolve unknown.
func TestTagsUnknownResolvesUnknown(t *testing.T) {
	a := Asset{ID: "arn:aws:lambda:eu-west-1:111111111111:function:api", Type: "lambda_function",
		Metadata: map[string]string{MetaTagsUnknown: "true"}}
	o := ResolveOwnership(a, OwnershipEvidence{}, nil)
	require.False(t, o.Resolved(), "unread tags are not unowned")
	require.Equal(t, "tags:unread", o.Evidence)

	env := ClassifyEnvironment(a)
	require.Equal(t, EnvUnknown, env.Env)
	require.Equal(t, EnvSourceTagsUnread, env.Source)

	// A declared dev account does not answer over unread tags; a declared
	// prod, which no tag talks down, does.
	a.Metadata[MetaDeclaredEnvironment] = string(EnvDev)
	require.Equal(t, EnvUnknown, ClassifyEnvironment(a).Env)
	a.Metadata[MetaDeclaredEnvironment] = string(EnvProd)
	require.Equal(t, EnvProd, ClassifyEnvironment(a).Env)

	// Without the marker an untagged asset is unowned.
	require.True(t, ResolveOwnership(Asset{ID: "x"}, OwnershipEvidence{}, nil).Unowned())
}
