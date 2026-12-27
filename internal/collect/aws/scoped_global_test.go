package aws

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/collect"
)

// Global services claim under "global/", not under their unit's scope name.
// When the global unit did not report, no such claim survives the join,
// whichever part carried it.
func TestJoinDropsGlobalClaimsWhenTheGlobalUnitIsUnread(t *testing.T) {
	carry, err := json.Marshal(partCarry{Now: time.Now(), AccountID: "123456789012"})
	require.NoError(t, err)
	part := collect.Part{Scopes: []string{"r1"}, Carry: carry}
	part.Result.MarkCompleteFor("123456789012", globalScopePrefix+iamRolesFamily, []string{"iam_role"}, 0)
	part.Result.MarkCompleteFor("123456789012", "r1/ec2:volumes", []string{"ebs_volume"}, 0)

	res, err := splitEstate().Join(t.Context(), splitCfg, []collect.Part{part}, []string{globalServicesScope})
	require.NoError(t, err)
	for _, se := range res.CompletedEnumerations {
		assert.False(t, strings.HasPrefix(se.Scope, globalScopePrefix), "a global claim survived an unread global unit: %s", se.Scope)
	}
	assert.Len(t, res.CompletedEnumerations, 1, "the region's own claim stands")
}
