package main

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/s3"

	"github.com/vulngraph/vulngraph/internal/app/graphstore"
)

// defaultSnapshotS3Prefix is where snapshots go when GRAPH_SNAPSHOT_S3_PREFIX
// is unset.
const defaultSnapshotS3Prefix = "graph/"

// snapshotMirror builds the S3 snapshot mirror when GRAPH_SNAPSHOT_S3_BUCKET is
// set, and returns nil (the local snapshot file only) when it is not.
//
//   - GRAPH_SNAPSHOT_S3_PREFIX: the key prefix, default graph/.
//   - GRAPH_SNAPSHOT_S3_REGION: the bucket's region, default AWS_REGION.
//   - GRAPH_SNAPSHOT_KMS_KEY_ID: sent as the SSE-KMS key on every PUT; unset
//     sends no encryption headers, so the bucket's default encryption applies.
//
// Credentials are the ambient chain (the ECS task role, IRSA, the instance
// profile). A bucket set without a resolvable region fails the boot rather
// than silently running without the mirror.
func snapshotMirror(ctx context.Context, getenv func(string) string) (graphstore.SnapshotMirror, error) {
	bucket := strings.TrimSpace(getenv("GRAPH_SNAPSHOT_S3_BUCKET"))
	if bucket == "" {
		return nil, nil
	}
	var opts []func(*config.LoadOptions) error
	if region := strings.TrimSpace(getenv("GRAPH_SNAPSHOT_S3_REGION")); region != "" {
		opts = append(opts, config.WithRegion(region))
	}
	cfg, err := config.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("snapshotMirror: %w", err)
	}
	if cfg.Region == "" {
		return nil, fmt.Errorf("snapshotMirror: GRAPH_SNAPSHOT_S3_BUCKET is set but no region is: set GRAPH_SNAPSHOT_S3_REGION or AWS_REGION")
	}
	prefix := getenv("GRAPH_SNAPSHOT_S3_PREFIX")
	if strings.TrimSpace(prefix) == "" {
		prefix = defaultSnapshotS3Prefix
	}
	host, _ := os.Hostname()
	return graphstore.NewS3SnapshotMirror(s3.NewFromConfig(cfg), graphstore.S3SnapshotConfig{
		Bucket:   bucket,
		Prefix:   prefix,
		KMSKeyID: strings.TrimSpace(getenv("GRAPH_SNAPSHOT_KMS_KEY_ID")),
		Writer:   host,
	}), nil
}
