# Architecture and scaling

How Vulngraph's processes fit together, and how a deployment grows. Items marked **planned** are not in a
release yet: they are direction, tracked in the [ROADMAP](../ROADMAP.md#next) and announced in the
[CHANGELOG](../CHANGELOG.md) when they land. Everything else is available on `main` today.

**The guarantee:** with no new settings, every platform runs today's single-process topology: one
worker doing all the work and holding the graph. Nothing planned below changes a deployment that does
not opt in.

## The model

- **One binary, one image.** `ghcr.io/vulngraph/vulngraph` (Linux AMD64 and ARM64) runs every role; the
  command picks it: `serve`, `worker`, `migrate`, `scanner`.
- **`serve`** answers the API, the web UI and MCP. It holds no graph, so it scales horizontally.
- **`worker`** runs the background jobs from the River queue in Postgres, each kind routed to a lane
  (sync, enrich, respond, correlate, graph, cost and others; `internal/jobs/routing.go`), and holds the
  in-memory graph. Today exactly one worker runs, consuming every lane.
- **The graph engine** is the worker's `graph` role: it rebuilds the graph from ClickHouse and is its only
  writer. serve reaches it over the internal RPC (`GRAPH_RPC_URL`). When the graph is unavailable,
  traversal reads fall back to a breadth-first walk in ClickHouse; raw Cypher returns an error
  ([Architecture](architecture.md)).
- **The snapshot store** lets a restarted worker warm-load the graph instead of rebuilding it. Today it is
  a file on local disk (`GRAPH_SNAPSHOT_PATH`, a PVC in Helm). Object storage (S3, GCS) is **planned**.
- **`GRAPH_LANES`** (**planned**) will pick which work a worker process takes: `all`, `graph`, `sync`,
  `enrich`, `respond`, `control`. Unset means `all`, today's behaviour.
- **`migrate`** runs once per release, before the new processes use the schema. **`scanner`** is the
  optional isolated disk reader and already consumes only its own lane.

ClickHouse is the source of truth for inventory, findings and graph edges; Postgres holds users,
connectors and the job queue. The graph and its snapshot never need a backup: ClickHouse reproduces them.

## Tiers

| tier | shape | status |
|---|---|---|
| **Small** | One worker running all lanes. Compose, one VM, or the Helm and ECS defaults. | available |
| **Medium** | A separate `graph` role plus object-storage snapshots, so a worker restart causes no graph outage. | planned |
| **Large** | Autoscaled `sync`, `enrich` and `respond` pools, with sync work split per account. | planned |

Until medium and large land, grow a small deployment by giving the one worker more CPU and memory and by
sizing ClickHouse ([Sizing](../deploy/README.md#sizing), [Sizing and benchmark evidence](performance/sizing.md),
[Worker capacity and backpressure](worker-capacity.md)). A worker restart then means a short graph outage,
covered by the ClickHouse fallback for traversals, while the new worker loads its snapshot or rebuilds.

## Per platform

### Docker Compose

Available: the small tier on one host, all lanes in the `worker` service, the snapshot on a named volume.
For evaluation; see [`deploy/docker-compose`](../deploy/docker-compose/README.md).

### EC2 or another VM

Available: the small tier, running the image with Compose (as above, with external datastores) or as
systemd units, one per process (`graph serve`, `graph worker`, a `graph migrate` run before each upgrade).
Keep exactly one worker.

Planned: a separate Auto Scaling group per role (`graph`, then `sync`, `enrich` and `respond` pools),
each instance setting `GRAPH_LANES`, with snapshots in S3.

### AWS ECS Fargate

Available: the small tier from [`deploy/terraform/aws-ecs`](../deploy/terraform/aws-ecs/README.md): serve
behind an ALB, one worker service reached through Service Connect, a one-off migrate task, and an
optional private S3 snapshot bucket that the release does not write to yet.

Available: the queue-age signal to scale on, published by the worker to CloudWatch when
`QUEUE_METRICS_CLOUDWATCH_NAMESPACE` is set ([Queue metrics for autoscaling](../deploy/README.md#queue-metrics-for-autoscaling)).

Planned: an ECS service per role, all on Service Connect; snapshots in S3; worker pools autoscaled on
that queue age; Fargate Spot for the pools that can be interrupted (`sync`, `enrich`), never for `graph`.

### EKS or another Kubernetes cluster (Helm)

Available: the small tier from [the Helm chart](../deploy/README.md): a serve Deployment that scales, one
worker Deployment (the chart refuses more while the graph engine is on), the snapshot on a PVC, and the
optional scanner Deployment.

Planned: a Deployment per role; `graph` replicas behind a Service; snapshots in S3 or GCS; pools scaled
by an HPA or KEDA on queue depth or age.

See [Choosing a deployment](deployment-options.md) for prerequisites, upgrades and image verification on
each platform.
