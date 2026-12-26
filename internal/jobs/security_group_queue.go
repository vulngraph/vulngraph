package jobs

import (
	"context"
	"fmt"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/vulngraph/vulngraph/internal/collect/aws"
)

type ruleEventQueue interface {
	ReceiveMessage(context.Context, *sqs.ReceiveMessageInput, ...func(*sqs.Options)) (*sqs.ReceiveMessageOutput, error)
	DeleteMessage(context.Context, *sqs.DeleteMessageInput, ...func(*sqs.Options)) (*sqs.DeleteMessageOutput, error)
}

// ReceiveAWSRuleEvent transfers at most one supported hint to a durable River job.
func ReceiveAWSRuleEvent(ctx context.Context, queue ruleEventQueue, url *string, region, id string, client jobInserter) (int, error) {
	messages, err := queue.ReceiveMessage(ctx, &sqs.ReceiveMessageInput{QueueUrl: url, MaxNumberOfMessages: 1, WaitTimeSeconds: 20})
	if err != nil {
		return 0, fmt.Errorf("receive rule event: %w", err)
	}
	for _, msg := range messages.Messages {
		hint, supported, err := aws.ParseSecurityGroupChange([]byte(sdk.ToString(msg.Body)))
		if err != nil {
			return 0, fmt.Errorf("parse rule event: %w", err)
		}
		if supported {
			if hint.Region != region {
				return 0, fmt.Errorf("rule event outside queue region")
			}
			inserted, err := client.Insert(ctx, SyncConnectorArgs{ConnectorID: id, SecurityGroupChange: &hint, Trigger: syncTriggerCloudTrail}, nil)
			if err != nil {
				return 0, fmt.Errorf("queue scoped sync: %w", err)
			}
			// A concurrent job for this group may already have read its resource.
			// Leave this change in SQS for another attempt after that job finishes.
			if !futureSyncCoversChange(inserted) {
				return 0, nil
			}
		}
		if _, err := queue.DeleteMessage(ctx, &sqs.DeleteMessageInput{QueueUrl: url, ReceiptHandle: msg.ReceiptHandle}); err != nil {
			return 0, fmt.Errorf("acknowledge AWS event: %w", err)
		}
	}
	return len(messages.Messages), nil
}
