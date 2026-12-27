# Vulngraph on AWS ECS Fargate: a reference deployment without Kubernetes.
#
# Creates: an ECS cluster, the serve service (behind an ALB), the worker service
# (exactly one task), a one-off task definition for migrations and admin
# commands, Secrets Manager secrets (created empty), CloudWatch log groups, the
# IAM roles (optional) and an optional S3 bucket for graph snapshots.
# Brings its own: the VPC and subnets (with a NAT gateway), Postgres and
# ClickHouse (managed or self-run), and the DNS record for the ALB.

data "aws_partition" "current" {}
data "aws_region" "current" {}
data "aws_caller_identity" "current" {}

data "aws_vpc" "this" {
  id = var.vpc_id
}

locals {
  account_id = data.aws_caller_identity.current.account_id
  region     = data.aws_region.current.region
  partition  = data.aws_partition.current.partition

  image         = "${var.image_repository}@${var.image_digest}"
  migrate_image = "${var.image_repository}@${coalesce(var.migrate_image_digest, var.image_digest)}"

  # Hard limit on the worker container, so its memory budget sees a finite cgroup limit (ADR 071): Fargate does
  # not expose the task size as one. The 256 MiB left over is for the Service Connect proxy in the same task.
  worker_container_memory = var.worker_memory - 256
  engine_container_memory = var.engine_memory - 256

  # The worker's RPC as serve reaches it through Service Connect.
  rpc_port = 8090
  rpc_url  = "http://graph-engine-internal:${local.rpc_port}"

  extra_env = [for k, v in var.environment : { name = k, value = v }]
  # The queue metrics are the same from every worker process, so only the worker publishes them: the engine and
  # pool tasks get environment without QUEUE_METRICS_CLOUDWATCH_NAMESPACE.
  extra_env_not_publishing = [for e in local.extra_env : e if e.name != "QUEUE_METRICS_CLOUDWATCH_NAMESPACE"]
  extra_secrets            = [for k, v in var.extra_secrets : { name = k, valueFrom = v }]

  log_groups = toset(concat(["serve", "worker", "migrate"], var.engine_service_enabled ? ["engine"] : [],
  [for k in keys(var.pools) : "worker-${k}"]))

  # The worker's lanes: control unless a pool takes it, the graph lane unless the engine service holds the graph,
  # and every preset no pool names. Unset (every lane) with neither pools nor the engine service.
  pool_lanes = distinct(flatten([for p in values(var.pools) : p.lanes]))
  worker_lanes = concat(
    contains(local.pool_lanes, "control") ? [] : ["control"],
    var.engine_service_enabled ? [] : ["engine"],
    [for l in ["sync", "enrich", "respond", "reenrich_bulk"] : l if !contains(local.pool_lanes, l)],
  )
  worker_lanes_env = length(var.pools) > 0 || var.engine_service_enabled ? [
    { name = "GRAPH_LANES", value = join(",", local.worker_lanes) },
  ] : []

  # Where the graph runs. By default in the worker; with engine_service_enabled in the engine service, and the
  # worker reads the graph over Service Connect.
  worker_graph_env = var.engine_service_enabled ? concat(local.worker_lanes_env, [
    { name = "GRAPH_RPC_URL", value = local.rpc_url },
    ]) : concat(local.worker_lanes_env, [
    { name = "GRAPH_RPC_PORT", value = tostring(local.rpc_port) },
    { name = "GRAPH_MEMORY_MB", value = tostring(var.graph_memory_mb) },
    # Fargate storage does not outlive the task, so a new worker task always rebuilds the graph from
    # ClickHouse. The warm-start path only has to be writable.
    { name = "GRAPH_SNAPSHOT_PATH", value = "/tmp/graph/snapshot.gz" },
  ])
}

resource "aws_cloudwatch_log_group" "this" {
  for_each          = local.log_groups
  name              = "/${var.name}/${each.key}"
  retention_in_days = var.log_retention_days
  kms_key_id        = var.log_kms_key_arn
  tags              = var.tags
}

resource "aws_service_discovery_http_namespace" "this" {
  name = "${var.name}.internal"
  tags = var.tags
}

resource "aws_ecs_cluster" "this" {
  name = var.name
  tags = var.tags

  service_connect_defaults {
    namespace = aws_service_discovery_http_namespace.this.arn
  }

  setting {
    name  = "containerInsights"
    value = var.container_insights ? "enabled" : "disabled"
  }
}

# The pool services place their tasks by capacity provider, Fargate and Fargate Spot (pools.tf). The other services
# keep launch_type FARGATE, which this does not change.
resource "aws_ecs_cluster_capacity_providers" "this" {
  count              = length(var.pools) > 0 ? 1 : 0
  cluster_name       = aws_ecs_cluster.this.name
  capacity_providers = ["FARGATE", "FARGATE_SPOT"]
}

# --- Security groups ---------------------------------------------------------

resource "aws_security_group" "serve" {
  name_prefix = "${var.name}-serve-"
  description = "Vulngraph serve tasks"
  vpc_id      = var.vpc_id
  tags        = var.tags
  lifecycle { create_before_destroy = true }
}

resource "aws_security_group" "worker" {
  name_prefix = "${var.name}-worker-"
  description = "Vulngraph worker task"
  vpc_id      = var.vpc_id
  tags        = var.tags
  lifecycle { create_before_destroy = true }
}

resource "aws_security_group" "migrate" {
  name_prefix = "${var.name}-migrate-"
  description = "Vulngraph one-off tasks (migrate, admin commands)"
  vpc_id      = var.vpc_id
  tags        = var.tags
  lifecycle { create_before_destroy = true }
}

resource "aws_vpc_security_group_ingress_rule" "serve_from_alb" {
  security_group_id            = aws_security_group.serve.id
  referenced_security_group_id = aws_security_group.alb.id
  description                  = "HTTP from the load balancer"
  ip_protocol                  = "tcp"
  from_port                    = 8080
  to_port                      = 8080
}

resource "aws_vpc_security_group_ingress_rule" "worker_from_serve" {
  security_group_id            = aws_security_group.worker.id
  referenced_security_group_id = aws_security_group.serve.id
  description                  = "Graph RPC from serve"
  ip_protocol                  = "tcp"
  from_port                    = local.rpc_port
  to_port                      = local.rpc_port
}

# The engine and pool tasks share the worker's security group, and everything in it but the graph's holder reads
# the holder's graph RPC: the worker and the pools read the engine tasks', the pools read the worker's.
resource "aws_vpc_security_group_ingress_rule" "engine_from_worker" {
  count                        = var.engine_service_enabled || length(var.pools) > 0 ? 1 : 0
  security_group_id            = aws_security_group.worker.id
  referenced_security_group_id = aws_security_group.worker.id
  description                  = "Graph RPC from the worker to the engine tasks"
  ip_protocol                  = "tcp"
  from_port                    = local.rpc_port
  to_port                      = local.rpc_port
}

resource "aws_vpc_security_group_egress_rule" "worker_to_engine" {
  count                        = var.engine_service_enabled || length(var.pools) > 0 ? 1 : 0
  security_group_id            = aws_security_group.worker.id
  referenced_security_group_id = aws_security_group.worker.id
  description                  = "Graph RPC to the engine tasks"
  ip_protocol                  = "tcp"
  from_port                    = local.rpc_port
  to_port                      = local.rpc_port
}

resource "aws_vpc_security_group_egress_rule" "serve_to_worker" {
  security_group_id            = aws_security_group.serve.id
  referenced_security_group_id = aws_security_group.worker.id
  description                  = "Graph RPC to the worker"
  ip_protocol                  = "tcp"
  from_port                    = local.rpc_port
  to_port                      = local.rpc_port
}

# Outbound for every task: HTTPS (cloud APIs, the image registry, an LLM), Postgres and ClickHouse.
locals {
  task_security_groups = {
    serve   = aws_security_group.serve.id
    worker  = aws_security_group.worker.id
    migrate = aws_security_group.migrate.id
  }
  egress_rules = {
    for t in setproduct(keys(local.task_security_groups), [443, var.postgres_port, var.clickhouse_port], var.egress_cidrs) :
    "${t[0]}-${t[1]}-${t[2]}" => { group = t[0], port = t[1], cidr = t[2] }
  }
}

resource "aws_vpc_security_group_egress_rule" "tasks_out" {
  for_each          = local.egress_rules
  security_group_id = local.task_security_groups[each.value.group]
  cidr_ipv4         = each.value.cidr
  ip_protocol       = "tcp"
  from_port         = each.value.port
  to_port           = each.value.port
}
