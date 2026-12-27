# Vulngraph on AWS ECS Fargate

A reference deployment of Vulngraph on ECS Fargate, for AWS teams that do not run Kubernetes. It is a
starting point to read and adapt, not a managed product: review every resource before you apply it.
[Choosing a deployment](../../../docs/deployment-options.md) compares it with Helm and Docker Compose.

**What the module creates**

- An ECS cluster with a Service Connect namespace.
- **serve**: 2 Fargate tasks behind an Application Load Balancer, health-checked on `/healthz`. A deploy
  starts every new task before an old one stops (minimum 100%, maximum 200%), with circuit-breaker rollback.
- **worker**: exactly 1 task (minimum 0%, maximum 100%). It holds the in-memory graph and is its only
  writer, so two must never run at once; a deploy stops the old task before starting the new one, and the
  graph is unavailable until the new task has rebuilt it from ClickHouse. serve reaches it over Service
  Connect on port 8090.
- A one-off **migrate** task definition, also used for admin commands such as `graph user create`.
- Secrets Manager secrets, created **empty** (values never pass through Terraform state).
- CloudWatch log groups for serve, worker and migrate, with retention.
- IAM: an execution role and a task role each for serve and the worker, with read-only collector
  permissions (optional: `create_iam_roles = false` takes your existing role ARNs).
- Optionally (`engine_service_enabled`), an **engine** service of 2 or more tasks that hold the graph instead
  of the worker ([Replicated graph engine](#replicated-graph-engine-optional)).
- Optionally (`pools`), **worker pool** services that each run some lanes on Fargate or Fargate Spot
  ([Worker pools](#worker-pools-optional)).
- Optionally, a private S3 bucket and KMS key for graph snapshots, used by the engine service's tasks
  ([Replicated graph engine](#replicated-graph-engine-optional)); the default single worker does not use it.

**What you bring**

- A VPC with private subnets in two availability zones and outbound internet through a NAT gateway.
- Postgres and ClickHouse: managed (ClickHouse Cloud, ClickHouse Managed Postgres, Amazon RDS) or
  self-run, set up with the users and grants in
  [External datastores](../../README.md#external-datastores) and, for the managed services,
  [ClickHouse Cloud and ClickHouse Managed Postgres](../../README.md#clickhouse-cloud-and-clickhouse-managed-postgres).
- An ACM certificate and a DNS record for the load balancer, or an internal ALB behind something else
  that ends TLS.

The isolated disk-scan reader (`scanner`) is not part of this module. Disk scanning is off by default; see
[Credential isolation](../../../docs/security-hardening.md#credential-isolation) before you turn it on.

## Minimal example

```hcl
module "vulngraph" {
  source = "github.com/vulngraph/vulngraph//deploy/terraform/aws-ecs?ref=vX.Y.Z"

  vpc_id             = "vpc-0123456789abcdef0"
  private_subnet_ids = ["subnet-0aaaaaaaaaaaaaaaa", "subnet-0bbbbbbbbbbbbbbbb"]
  alb_subnet_ids     = ["subnet-0aaaaaaaaaaaaaaaa", "subnet-0bbbbbbbbbbbbbbbb"]
  alb_ingress_cidrs  = ["10.0.0.0/8"] # your VPN or office ranges
  certificate_arn    = "arn:aws:acm:us-east-1:111111111111:certificate/00000000-0000-0000-0000-000000000000"

  image_digest     = "sha256:<64 hex digits>" # see "Verifying the image"
  services_enabled = false                    # true once the secrets are set and migrate has run

  # Read-only roles in the accounts you connect.
  assume_role_arns = ["arn:aws:iam::222222222222:role/GraphReadOnly"]
}
```

Configure the AWS provider in the calling configuration; the module needs `hashicorp/aws` 6.x.

## First deploy

1. **Verify the image** (below) and set `image_digest`.
2. **Apply with `services_enabled = false`.** This creates everything except running tasks.
3. **Set the secrets**, from the `secret_arns` output, without putting values in shell history:

   ```sh
   read -rs v && printf %s "$v" | aws secretsmanager put-secret-value \
     --secret-id <arn> --secret-string file:///dev/stdin; unset v
   ```

   | key | value |
   |---|---|
   | `database-url` | `postgres://graph:<pw>@<host>:5432/graph?sslmode=require` |
   | `clickhouse-url` | `clickhouse://graph:<pw>@<host>:9440/graph?secure=true` |
   | `clickhouse-migrate-url` | the same with the `graph_migrate` user |
   | `graph-secret-key` | `openssl rand -base64 32`; keep a copy, it decrypts stored connector credentials |
   | `graph-rpc-secret` | `openssl rand -hex 32` |

   Allow the NAT gateway's public address in the datastores' IP access lists.
4. **Run migrations** with the `migrate_run_task_command` output, and wait for the task to exit 0
   (`aws ecs describe-tasks`, or the `/<name>/migrate` log group).
5. **Apply with `services_enabled = true`.**
6. **Create the first admin** with the one-off task, overriding its command:

   ```sh
   $(terraform output -raw migrate_run_task_command) --overrides '{"containerOverrides":[{"name":"graph",
     "command":["user","create","--email","you@example.com","--role","admin"]}]}'
   ```

   The generated password is printed to the task's log stream: read it, sign in, then delete that log
   stream (or reset the password with `graph user password`). `require_admin_totp` is on
   by default, so enrol TOTP the same way (`["user","totp","--email","you@example.com"]`) before the
   admin signs in with a password. Other `graph user` commands are in
   [First admin and access](../../README.md#first-admin-and-access).

## Verifying the image

Deploy only a digest you have checked, as [Verifying a release image](../../README.md#verifying-a-release-image)
describes. Before each apply that changes `image_digest`:

```sh
TAG=vX.Y.Z
DIGEST=$(docker buildx imagetools inspect "ghcr.io/vulngraph/vulngraph:$TAG" --format '{{.Manifest.Digest}}')

cosign verify "ghcr.io/vulngraph/vulngraph@$DIGEST" \
  --certificate-identity "https://github.com/vulngraph/vulngraph/.github/workflows/release.yaml@refs/tags/$TAG" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

gh attestation verify "oci://ghcr.io/vulngraph/vulngraph@$DIGEST" \
  --repo vulngraph/vulngraph \
  --signer-workflow vulngraph/vulngraph/.github/workflows/release.yaml
```

Then set `image_digest = "<DIGEST>"`. ECS pulls `repository@digest`, so the image cannot change under a tag.
In CI, run these steps in the job before `terraform apply` and fail it if either command fails.

## Upgrading

1. Read the [CHANGELOG](../../../CHANGELOG.md) for every release in between; before 1.0 a minor release
   can change configuration.
2. Back up both datastores ([production checklist, step 9](../../../docs/production-checklist.md#9-backups-and-a-restore-test)).
3. Verify the new digest and set it as `migrate_image_digest` only. Apply, then run the migrate task.
4. Set `image_digest` to the same digest (and `migrate_image_digest` back to null). Apply: serve rolls with no
   gap, and the worker restarts and rebuilds the graph.

A worker started before its migrations have run waits, logging `waiting for migrations: run the migrate
job`, and starts by itself once they have; see [Upgrades](../../../docs/production-checklist.md#11-upgrades).
Rolling the image back does not roll the schema back: restore the backups to go back.

**Lanes and image order.** With `engine_service_enabled`, the module sets the worker's
`GRAPH_LANES` (`control,sync,enrich,respond,reenrich_bulk`) and its `image_digest` in the same task
definition, so one apply moves both. Do not apply this module version while pinning an `image_digest`
older than the release that added `reenrich_bulk`: that binary refuses the lane name and the worker stops
at startup. If you split the worker into services of your own, deploy the new image first and then add
`reenrich_bulk` to one service's `GRAPH_LANES`; until a service takes it the re-score wave waits (fresh
enrichment is unaffected) and `GraphJobQueueWedged` names the lane
([Lanes](../../../docs/architecture-scaling.md#lanes)).

## Resource settings

Start from the defaults and watch the worker's memory and ClickHouse after the first full sync.

| variable | default | what it sizes |
|---|---|---|
| `worker_cpu` / `worker_memory` | 1024 / 4096 (at least 4096) | the worker task, including the in-memory graph |
| `graph_memory_mb` | 1280 | `GRAPH_MEMORY_MB`: the graph's memory budget in the worker |
| `serve_desired_count`, `serve_cpu` / `serve_memory` | 2, 512 / 1024 | serve holds no graph, so add tasks rather than size |
| `engine_desired_count`, `engine_cpu` / `engine_memory`, `engine_graph_memory_mb` | 2, 2048 / 8192, 4096 | the optional engine service ([below](#replicated-graph-engine-optional)) |

The worker's container limit is `worker_memory` minus 256 MiB, left for the Service Connect proxy. Size
ClickHouse with your provider.

## Replicated graph engine (optional)

`engine_service_enabled = true` moves the graph out of the worker into an **engine** service, so a deploy
or one task's crash no longer takes the graph down. Off by default; nothing changes until you set it.

- **engine**: `engine_desired_count` tasks (default 2, at least 2) running only the graph lane
  (`GRAPH_LANES=engine`). Each builds and serves its own copy of the graph from ClickHouse and refreshes
  it when a correlate sweep asks, through the Postgres counter `graph_refresh_requests`; the replicas need
  no coordination. Task size is `engine_cpu` / `engine_memory` (default 2048 / 8192) with
  `engine_graph_memory_mb` (default 4096); the memory has to hold the build peak, the load set plus the
  old and new graph during a swap (ADR 071).
- **Health check and deploys.** The container health check is liveness, `/graph healthcheck worker-live`
  (HTTP 200 from `/internal/graph/live` while the process serves its RPC; interval 10 s, 3 retries, start
  period 60 s), so a long first build or an emptied estate never gets the task killed in a loop. A deploy
  replaces one task at a time (minimum 100%, maximum 150%), with circuit-breaker rollback. ECS cannot wait
  for readiness (`/internal/graph/ready`, a built graph), so a new task can take traffic while it builds: it
  answers 503 with `X-Graph-Ready: false`, and serve and the worker ask once more, usually reaching the
  other replica, before reading it as an unavailable engine (ClickHouse fallback). **Remaining window:** the
  second task is replaced as soon as the first new one is live, so without the snapshot bucket both
  replicas can be building at once for up to one cold build; with it, each warm-starts in seconds.
- **Placement**: Fargate spreads the service's tasks across the availability zones of `private_subnet_ids`,
  so give it subnets in two zones.
- **Service Connect**: the engine service publishes `graph-engine-internal:8090`, the name serve and the
  worker already use, and the worker stops publishing it. The worker runs
  `GRAPH_LANES=control,sync,enrich,respond,reenrich_bulk` (less what [pools](#worker-pools-optional) take)
  and reads the graph over the RPC.
- **Identity**: engine tasks use the worker's task role and security group, because the internal RPC
  also serves serve's live AWS reads (connector roles trust the worker's identity) and the role holds the
  snapshot bucket grant. A security group rule lets the worker reach the engine tasks on 8090.
- **Snapshots**: with `graph_snapshot_bucket_enabled`, each engine task gets `GRAPH_SNAPSHOT_S3_BUCKET`,
  `GRAPH_SNAPSHOT_S3_PREFIX` and `GRAPH_SNAPSHOT_KMS_KEY_ID`, warm-starts from the manifest and publishes
  after its own full builds; the manifest's conditional writes keep two replicas from overwriting each
  other with an older build.

Run the migrate task first: the engine needs migration 00067 (`graph_refresh_requests`).

## Worker pools (optional)

`pools` splits lanes off the worker into services of their own, so a long sync or a re-score wave cannot
hold up the rest. Empty by default; nothing changes until you add one.

```hcl
  engine_service_enabled = true
  pools = {
    sync    = { lanes = ["sync"], desired_count = 2, on_demand_base = 1, spot_weight = 1 }
    enrich  = { lanes = ["enrich"], desired_count = 2, on_demand_base = 1, spot_weight = 1 }
    rescore = { lanes = ["reenrich_bulk"], spot_weight = 1 }
    respond = { lanes = ["respond"], environment = { GRAPH_RESPOND_WORKERS = "2" } }
  }
```

- **Lanes.** A pool takes `control`, `sync` (which also takes `advisories`), `enrich`, `respond` or
  `reenrich_bulk`. The worker runs what no pool takes: `control` unless a pool has it, the
  graph lane unless the engine service holds the graph, and every preset no pool names. With the example
  above the worker runs `GRAPH_LANES=control`. Two pools cannot both take `control`, the graph lane cannot
  go to a pool, and the pools cannot leave the worker without a lane; `terraform plan` refuses each.
- **Capacity.** Each pool service uses a capacity provider strategy: `on_demand_base` tasks on Fargate,
  the rest on Fargate Spot when `spot_weight` is above 0 (`on_demand_weight` keeps a share on Fargate).
  The module adds `FARGATE` and `FARGATE_SPOT` to the cluster's capacity providers once a pool exists. A
  Spot interruption stops a task and its jobs are retried, so keep `control` and `respond` on Fargate.
  Check that Fargate Spot is offered for your `cpu_architecture` and region before you give a pool a
  `spot_weight`; ECS cannot place a task on capacity that does not exist.
- **Tasks.** `cpu`, `memory` and `desired_count` per pool; `environment` is merged over `environment`.
  Pool tasks use the worker's task role and security group, read the graph over Service Connect, publish
  nothing, and log to `/<name>/worker-<pool>`. A deploy starts each new task before an old one stops,
  except in a pool that takes `control`, which stops the old task first, as the worker does. A change to
  a pool's capacity settings rolls its tasks in place rather than replacing the service.
  Every worker task publishes queue metrics when `QUEUE_METRICS_CLOUDWATCH_NAMESPACE` is in `environment`;
  give each pool an empty value in its own `environment` to leave publishing to the worker.

**Rollout order.** Lanes are read by the binary, so the image must know them before a pool exists: an
image older than the `reenrich_bulk` lane ignores `GRAPH_LANES` and runs every lane in every task. The
module pins a digest and cannot check this.

1. Move `image_digest` (and `migrate_image_digest`, running the migrate task) to a release that has the
   lanes, and apply with no pools.
2. Add the pools and apply. The worker's `GRAPH_LANES` changes in the same apply, and ECS replaces it with
   the new task definition.
3. To undo, remove the pools and apply: the worker takes every lane back.

## Security notes

- **Read-only collection.** The task roles get the AWS managed `SecurityAudit` and `ViewOnlyAccess`
  policies, `sts:AssumeRole` on `assume_role_arns` only, and `ce:GetCostAndUsage` only with
  `cost_explorer_access`. serve has the same collector permissions because the connector Test button calls
  the cloud from serve. Nothing here can change a cloud resource. Approve & run fixes need a separate
  execution role per connector ([Executor: execution roles](../../README.md#executor-execution-roles));
  add it to `assume_role_arns` only if you use them.
- **Cross-account roles** should trust `worker_task_role_arn` (and `serve_task_role_arn` for the Test
  button) with an ExternalId. For an AWS Organization use [`aws-org`](../aws-org) and
  [`aws-org-hub`](../aws-org-hub) with `trust_type = "principal"` and the worker task role as the
  trusted principal.
- **Existing IAM.** With `create_iam_roles = false` the module creates no IAM at all. Give your roles the
  permissions above; the execution role needs `AmazonECSTaskExecutionRolePolicy` and
  `secretsmanager:GetSecretValue` on the `secret_arns` (and `kms:Decrypt` on a customer key). Use
  `permissions_boundary_arn` if your organization requires boundaries on roles the module creates.
- **Secrets** are created empty and set out of band, so no value is in Terraform state or in the task
  definitions; ECS injects them at start. Only the execution role has `secretsmanager:GetSecretValue`; the
  task roles do not.
- **Network.** Tasks have no public IP. The ALB accepts only `alb_ingress_cidrs`, drops invalid headers,
  and appends the client address to `X-Forwarded-For`, which serve trusts only from inside the VPC. An
  internet-facing ALB needs `certificate_arn`. Narrow `egress_cidrs` where your datastores and proxy have
  fixed ranges. The datastore connections use TLS only if the URLs say so: keep `sslmode=require` (or
  stronger) and `secure=true`.
- **Sign-in.** `require_admin_totp` defaults to true. For SSO, see
  [Sign-in modes](../../README.md#sign-in-modes) and pass the settings through `environment`.
- **Containers** run as the image's non-root user (65532). The root filesystem is writable: a read-only
  root filesystem has not been validated on Fargate.
- **Graph snapshot bucket** (`graph_snapshot_bucket_enabled`): private, every public-access block on,
  `BucketOwnerEnforced`, SSE-KMS with a dedicated key that rotates yearly, a bucket policy that refuses
  plaintext transport and any write not encrypted with that key, versioning, and expiry of replaced
  versions after `graph_snapshot_noncurrent_days`. The bucket and key policies grant only the worker task
  role, and only under `graph_snapshot_prefix`. If your roles have a permissions boundary, it must allow
  those S3 and KMS actions. Only the engine service's tasks read and write snapshots there
  ([Replicated graph engine](#replicated-graph-engine-optional)); the default single worker keeps its
  snapshot on task storage, so every new worker task rebuilds the graph from ClickHouse, which takes longer
  on a large estate. S3 snapshot support is on `main` and not yet in a tagged release.
- **Logs** are kept for `log_retention_days` (default 90). The audit trail itself is in ClickHouse, not in
  these logs; see [Log and audit retention](../../../docs/production-checklist.md#13-log-and-audit-retention).

Work through the [production checklist](../../../docs/production-checklist.md) as well: backups, rotation,
monitoring and outbound destinations apply to ECS as much as to Kubernetes.

## Inputs and outputs

Every input is described in [`variables.tf`](variables.tf) and every output in [`outputs.tf`](outputs.tf).
