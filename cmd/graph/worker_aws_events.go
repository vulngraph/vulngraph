package main

import (
	"context"
	"fmt"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sqs"
	"github.com/jackc/pgx/v5"
	"github.com/riverqueue/river"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/collect/aws"
	"github.com/vulngraph/vulngraph/internal/jobs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// The dedicated queue is resolved by name with the connector credentials.
// URLs and role names in event payloads are never used to initialize clients.
func runAWSRuleEvents(ctx context.Context, connectorID string, connectors *connector.Service, jobsClient *river.Client[pgx.Tx]) {
	for ctx.Err() == nil {
		n, err := pollAWSRuleEvents(ctx, connectorID, connectors, jobsClient)
		if err != nil && ctx.Err() == nil {
			log.FromContext(ctx).Error().Err(err).Str("connector_id", connectorID).Msg("AWS rule event intake failed")
		}
		if err != nil || n == 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Second):
			}
		}
	}
}

func pollAWSRuleEvents(ctx context.Context, id string, connectors *connector.Service, client *river.Client[pgx.Tx]) (int, error) {
	c, err := connectors.Get(ctx, id)
	if err != nil {
		return 0, fmt.Errorf("read AWS event connector: %w", err)
	}
	if !c.Enabled || c.Type != connector.TypeAWS || c.Config["event_queue_name"] == "" {
		return 0, fmt.Errorf("AWS event connector must be enabled and configured with event_queue_name")
	}
	cfg, err := aws.BaseConfig(ctx, c.Config)
	if err != nil {
		return 0, fmt.Errorf("configure rule event queue: %w", err)
	}
	queue := sqs.NewFromConfig(cfg)
	address, err := queue.GetQueueUrl(ctx, &sqs.GetQueueUrlInput{QueueName: sdk.String(c.Config["event_queue_name"])})
	if err != nil {
		return 0, fmt.Errorf("resolve rule event queue: %w", err)
	}
	return jobs.ReceiveAWSRuleEvent(ctx, queue, address.QueueUrl, cfg.Region, id, client)
}
