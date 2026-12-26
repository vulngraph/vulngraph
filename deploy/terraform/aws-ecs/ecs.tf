locals {
  base_env = [{ name = "HOME", value = "/tmp" }]

  app_secrets = [
    { name = "DATABASE_URL", valueFrom = local.secret_arn["database-url"] },
    { name = "CLICKHOUSE_URL", valueFrom = local.secret_arn["clickhouse-url"] },
    { name = "GRAPH_SECRET_KEY", valueFrom = local.secret_arn["graph-secret-key"] },
    { name = "GRAPH_RPC_SECRET", valueFrom = local.secret_arn["graph-rpc-secret"] },
  ]

  log_config = {
    for k in local.log_groups : k => {
      logDriver = "awslogs"
      options = {
        "awslogs-group"         = aws_cloudwatch_log_group.this[k].name
        "awslogs-region"        = local.region
        "awslogs-stream-prefix" = k
      }
    }
  }
}

resource "aws_ecs_task_definition" "serve" {
  family                   = "${var.name}-serve"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = var.serve_cpu
  memory                   = var.serve_memory
  execution_role_arn       = local.execution_role_arn
  task_role_arn            = local.serve_task_role_arn
  tags                     = var.tags

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = var.cpu_architecture
  }

  container_definitions = jsonencode([
    {
      name         = "serve"
      image        = local.image
      essential    = true
      command      = ["serve"]
      user         = "65532"
      portMappings = [{ containerPort = 8080, protocol = "tcp" }]
      environment = concat(local.base_env, [
        { name = "ADDR", value = ":8080" },
        # TLS ends at the ALB, or in front of it.
        { name = "TLS_PROXY", value = "true" },
        # The ALB appends the client address; only peers inside the VPC are trusted to set the header.
        { name = "CLIENT_IP_HEADER", value = "X-Forwarded-For" },
        { name = "TRUSTED_PROXY_CIDRS", value = data.aws_vpc.this.cidr_block },
        { name = "REQUIRE_ADMIN_TOTP", value = tostring(var.require_admin_totp) },
        { name = "GRAPH_RPC_URL", value = local.rpc_url },
        { name = "GRAPH_HEALTH_URL", value = local.rpc_url },
      ], local.extra_env)
      secrets          = concat(local.app_secrets, local.extra_secrets)
      logConfiguration = local.log_config["serve"]
    },
  ])
}

resource "aws_ecs_task_definition" "worker" {
  family                   = "${var.name}-worker"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = var.worker_cpu
  memory                   = var.worker_memory
  execution_role_arn       = local.execution_role_arn
  task_role_arn            = local.worker_task_role_arn
  tags                     = var.tags

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = var.cpu_architecture
  }

  container_definitions = jsonencode([
    {
      name         = "worker"
      image        = local.image
      essential    = true
      command      = ["worker"]
      memory       = local.worker_container_memory
      stopTimeout  = 60
      user         = "65532"
      portMappings = [{ name = "rpc", containerPort = local.rpc_port, protocol = "tcp", appProtocol = "http" }]
      environment = concat(local.base_env, [
        { name = "GRAPH_RPC_PORT", value = tostring(local.rpc_port) },
        { name = "GRAPH_MEMORY_MB", value = tostring(var.graph_memory_mb) },
        # Fargate storage does not outlive the task, so a new worker task always rebuilds the graph from
        # ClickHouse. The warm-start path only has to be writable.
        { name = "GRAPH_SNAPSHOT_PATH", value = "/tmp/graph/snapshot.gz" },
      ], local.extra_env)
      secrets          = concat(local.app_secrets, local.extra_secrets)
      logConfiguration = local.log_config["worker"]
    },
  ])
}

# One-off tasks: `migrate` (the default command) before each deploy, and admin commands such as `user create`
# with a command override. Migrations are not run by serve, so concurrent serve tasks never race on them.
resource "aws_ecs_task_definition" "migrate" {
  family                   = "${var.name}-migrate"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = 512
  memory                   = 1024
  execution_role_arn       = local.execution_role_arn
  tags                     = var.tags

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = var.cpu_architecture
  }

  container_definitions = jsonencode([
    {
      name        = "graph"
      image       = local.migrate_image
      essential   = true
      command     = ["migrate"]
      user        = "65532"
      environment = local.base_env
      secrets = [
        { name = "DATABASE_URL", valueFrom = local.secret_arn["database-url"] },
        # The schema owner, graph_migrate: the app user has no DDL rights.
        { name = "CLICKHOUSE_URL", valueFrom = local.secret_arn["clickhouse-migrate-url"] },
        { name = "GRAPH_SECRET_KEY", valueFrom = local.secret_arn["graph-secret-key"] },
      ]
      logConfiguration = local.log_config["migrate"]
    },
  ])
}

resource "aws_ecs_service" "serve" {
  name            = "serve"
  cluster         = aws_ecs_cluster.this.id
  task_definition = aws_ecs_task_definition.serve.arn
  desired_count   = var.services_enabled ? var.serve_desired_count : 0
  launch_type     = "FARGATE"
  propagate_tags  = "SERVICE"
  tags            = var.tags

  # 100/200 starts every new task before an old one stops, so a deploy never drops below the desired count.
  health_check_grace_period_seconds  = 60
  deployment_minimum_healthy_percent = 100
  deployment_maximum_percent         = 200

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }

  network_configuration {
    subnets          = var.private_subnet_ids
    security_groups  = [aws_security_group.serve.id]
    assign_public_ip = false
  }

  load_balancer {
    target_group_arn = aws_lb_target_group.serve.arn
    container_name   = "serve"
    container_port   = 8080
  }

  service_connect_configuration {
    enabled   = true
    namespace = aws_service_discovery_http_namespace.this.arn
  }

  depends_on = [aws_lb_listener.http, aws_lb_listener.https]
}

# Exactly one worker. It holds the in-memory graph and is its only writer, so two must never run at once: a deploy
# stops the old task before it starts the new one (0/100). The graph is unavailable for the restart and the
# rebuild from ClickHouse; serve keeps answering everything that does not need it.
resource "aws_ecs_service" "worker" {
  name            = "worker"
  cluster         = aws_ecs_cluster.this.id
  task_definition = aws_ecs_task_definition.worker.arn
  desired_count   = var.services_enabled ? 1 : 0
  launch_type     = "FARGATE"
  propagate_tags  = "SERVICE"
  tags            = var.tags

  deployment_minimum_healthy_percent = 0
  deployment_maximum_percent         = 100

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
