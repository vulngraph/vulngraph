package aws

import (
	"errors"
	"fmt"
	"net/http"
	"testing"
	"time"

	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/smithy-go"
	smithyhttp "github.com/aws/smithy-go/transport/http"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
)

// A region whose GuardDuty listing failed or was capped opens one coverage
// finding on the account, so threats left open by a listing that never
// completes are visible as such. A region denied to the connector as a whole
// stays in it, saying so. A sweep that read every listing it attempted closes
// it; one that read none (no credentials) neither opens nor closes it.
func TestGuardDutyUnread(t *testing.T) {
	now := time.Now()
	u := &guardDutyUnread{regions: map[string]string{}}
	u.note("eu-west-1", "AccessDeniedException (HTTP 403)")
	u.note("us-east-1", "the finding listing reached its page cap")
	u.note("ap-east-1", "UnrecognizedClientException")
	u.denied("ap-east-1")
	u.denied("sa-east-1") // GuardDuty never ran there: nothing to say
	u.listed()
	var r collect.Result
	u.apply(&r, "111122223333", now)
	require.Len(t, r.Findings, 1)
	f := r.Findings[0]
	require.Equal(t, "aws_guardduty", f.Source)
	require.Equal(t, "coverage", f.Type, "never threat: the listing reconcile closes threats only")
	require.Equal(t, "aws:111122223333", f.ResourceID)
	require.Equal(t, "ap-east-1,eu-west-1,us-east-1", f.Metadata["guardduty_unread_regions"])
	require.Contains(t, f.Description, "ap-east-1: region denied to the connector")
	require.Empty(t, r.ClosedFindings)

	ok := &guardDutyUnread{regions: map[string]string{}}
	ok.listed()
	var closed collect.Result
	ok.apply(&closed, "111122223333", now)
	require.Empty(t, closed.Findings)
	require.Len(t, closed.ClosedFindings, 1)
	require.Equal(t, f.ID, closed.ClosedFindings[0].ID)
	require.Equal(t, finding.ReasonFixed, closed.ClosedFindings[0].Reason)

	var none collect.Result
	(&guardDutyUnread{regions: map[string]string{}}).apply(&none, "111122223333", now)
	require.Empty(t, none.Findings)
	require.Empty(t, none.ClosedFindings, "a sweep that read no listing proves nothing")
}

// The reason is the AWS error code and status, never the message with its
// request id, so the finding does not change on every sweep.
func TestGuardDutyErrReason(t *testing.T) {
	apiErr := &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "User is not authorized. RequestID: 1234-abcd"}
	wrapped := &awshttp.ResponseError{RequestID: "1234-abcd", ResponseError: &smithyhttp.ResponseError{
		Response: &smithyhttp.Response{Response: &http.Response{StatusCode: http.StatusForbidden}}, Err: apiErr,
	}}
	got := guardDutyErrReason(fmt.Errorf("list detectors: %w", wrapped))
	require.Equal(t, "AccessDeniedException (HTTP 403)", got)
	require.NotContains(t, got, "1234")
	require.Equal(t, "the listing could not be read", guardDutyErrReason(errors.New("dial tcp: i/o timeout")))
}
