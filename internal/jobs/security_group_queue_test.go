package jobs

import (
	"context"
	"errors"
	"testing"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/aws/aws-sdk-go-v2/service/sqs/types"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"
	"github.com/stretchr/testify/require"
)

type testRuleDelivery struct {
	msg       string
	deleted   bool
	duplicate bool
	insertErr error
	args      river.JobArgs
}

func (q *testRuleDelivery) ReceiveMessage(context.Context, *sqs.ReceiveMessageInput, ...func(*sqs.Options)) (*sqs.ReceiveMessageOutput, error) {
	return &sqs.ReceiveMessageOutput{Messages: []types.Message{{Body: &q.msg, ReceiptHandle: sdk.String("receipt")}}}, nil
}
func (q *testRuleDelivery) DeleteMessage(context.Context, *sqs.DeleteMessageInput, ...func(*sqs.Options)) (*sqs.DeleteMessageOutput, error) {
	q.deleted = true
	return &sqs.DeleteMessageOutput{}, nil
}
func (q *testRuleDelivery) Insert(_ context.Context, a river.JobArgs, _ *river.InsertOpts) (*rivertype.JobInsertResult, error) {
	q.args = a
	return &rivertype.JobInsertResult{UniqueSkippedAsDuplicate: q.duplicate}, q.insertErr
}
func TestRuleEventDurableHandoff(t *testing.T) {
	q := &testRuleDelivery{msg: `{"source":"aws.ec2","detail-type":"AWS API Call via CloudTrail","account":"123456789012","region":"us-east-1","detail":{"eventSource":"ec2.amazonaws.com","eventName":"RevokeSecurityGroupIngress","requestParameters":{"groupId":"sg-abcd1234"}}}`}
	poll := func() (int, error) {
		return ReceiveAWSRuleEvent(t.Context(), q, sdk.String("url"), "us-east-1", "test-connector", q)
	}
	q.insertErr = errors.New("connection failed")
	_, err := poll()
	require.Error(t, err)
	require.False(t, q.deleted)
	q.insertErr = nil
	q.duplicate = true
	n, err := poll()
	require.NoError(t, err)
	require.Zero(t, n)
	require.False(t, q.deleted)
	q.duplicate = false
	n, err = poll()
	require.NoError(t, err)
	require.Equal(t, 1, n)
	require.True(t, q.deleted)
	args := q.args.(SyncConnectorArgs)
	require.Equal(t, "test-connector", args.ConnectorID)
	require.Equal(t, "sg-abcd1234", args.SecurityGroupChange.GroupID)
}
