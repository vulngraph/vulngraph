# Optional graph engine service (engine_service_enabled): two or more tasks running only the graph lane
# (GRAPH_LANES=engine). Each builds and serves its own copy of the graph from ClickHouse and refreshes it when a
# correlate sweep asks (the graph_refresh_requests counter), so the replicas need no coordination and a deploy
# or one task's crash leaves the graph up.
#
# - The container health check is liveness (/internal/graph/live): a first build longer than the start period, or
#   an emptied estate, must not get the task killed and restarted in a loop. Readiness (/internal/graph/ready)
#   stays what serve and the worker see: a replica still building answers 503, which they read as an unavailable
#   engine (ClickHouse fallback, unknown reach), never as an empty graph.
# - Deploys replace one task at a time (100/150): a new task starts, and once it is live an old one stops, with
#   circuit-breaker rollback. ECS cannot wait for readiness, so a new task can take traffic while it still builds;
#   it answers 503 with X-Graph-Ready: false, and serve and the worker ask once more (Service Connect usually
#   picks the other replica) before falling back to ClickHouse. The remaining window: after the first old task
#   stops, the next is replaced as soon as its successor is live, so without the snapshot bucket both replicas can
#   be building at once for up to one cold build; with it, each warm-starts in seconds.
# - Fargate spreads a service's tasks across the availability zones of private_subnet_ids.
# - Service Connect publishes them as graph-engine-internal, the name serve and the worker already use; the proxy
#   routes only to healthy tasks.
# - The tasks use the worker's task role and security group: the internal RPC also serves serve's live AWS reads,
#   which connector roles trust only the worker's identity for, and the role holds the snapshot bucket grant.
# - With the snapshot bucket on, each task warm-starts from the S3 manifest and publishes after its own full
#   builds; the manifest's conditional writes keep concurrent replicas from clobbering each other.

locals {
  engine_snapshot_env = local.snapshot ? [
    { name = "GRAPH_SNAPSHOT_S3_BUCKET", value = aws_s3_bucket.graph_snapshot[0].id },
    { name = "GRAPH_SNAPSHOT_S3_PREFIX", value = var.graph_snapshot_prefix },
    { name = "GRAPH_SNAPSHOT_KMS_KEY_ID", value = aws_kms_key.graph_snapshot[0].arn },
  ] : []
}

resource "aws_ecs_task_definition" "engine" {
  count                    = var.engine_service_enabled ? 1 : 0
  family                   = "${var.name}-engine"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = var.engine_cpu
  memory                   = var.engine_memory
  execution_role_arn       = local.execution_role_arn
  task_role_arn            = local.worker_task_role_arn
  tags                     = var.tags

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = var.cpu_architecture
  }

  container_definitions = jsonencode([
    {
      name         = "engine"
      image        = local.image
      essential    = true
      command      = ["worker"]
      memory       = local.engine_container_memory
      stopTimeout  = 60
      user         = "65532"
      portMappings = [{ name = "rpc", containerPort = local.rpc_port, protocol = "tcp", appProtocol = "http" }]
      environment = concat(local.base_env, [
        { name = "GRAPH_LANES", value = "engine" },
        { name = "GRAPH_RPC_PORT", value = tostring(local.rpc_port) },
        { name = "GRAPH_MEMORY_MB", value = tostring(var.engine_graph_memory_mb) },
        { name = "GRAPH_SNAPSHOT_PATH", value = "/tmp/graph/snapshot.gz" },
      ], local.engine_snapshot_env, local.extra_env_not_publishing)
      # Liveness: the process serves its graph RPC, built or not (see the header).
      healthCheck = {
        command     = ["CMD", "/graph", "healthcheck", "worker-live"]
        interval    = 10
        timeout     = 5
        retries     = 3
        startPeriod = 60
      }
      secrets          = concat(local.app_secrets, local.extra_secrets)
      logConfiguration = local.log_config["engine"]
    },
  ])
}

resource "aws_ecs_service" "engine" {
  count           = var.engine_service_enabled ? 1 : 0
  name            = "engine"
  cluster         = aws_ecs_cluster.this.id
  task_definition = aws_ecs_task_definition.engine[0].arn
  desired_count   = var.services_enabled ? var.engine_desired_count : 0
  launch_type     = "FARGATE"
  propagate_tags  = "SERVICE"
  tags            = var.tags

  # One task replaced at a time (with 2 tasks, 150% allows one extra): the other replica keeps serving while the
  # new one builds.
  deployment_minimum_healthy_percent = 100
  deployment_maximum_percent         = 150

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }

  network_configuration {
    subnets          = var.private_subnet_ids
    security_groups  = [aws_security_group.worker.id]
    assign_public_ip = false
  }

  service_connect_configuration {
    enabled   = true
    namespace = aws_service_discovery_http_namespace.this.arn

    service {
      port_name      = "rpc"
      discovery_name = "graph-engine"

      # Graph queries can run for minutes; the proxy's default would cut them off.
      timeout {
        per_request_timeout_seconds = 300
      }

      client_alias {
        port     = local.rpc_port
        dns_name = "graph-engine-internal"
      }
    }
  }
}
