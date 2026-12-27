# Optional worker pools (var.pools): one service per pool, each task the worker on the pool's GRAPH_LANES. A pool
# holds no graph and reads it over Service Connect from the worker or the engine service; the worker takes what no
# pool does (main.tf, worker_lanes).
#
# - Capacity: on_demand_base tasks on Fargate, the rest split by on_demand_weight and spot_weight between Fargate
#   and Fargate Spot. A Spot interruption stops a task, and the jobs it was running are retried elsewhere, so put on
#   Spot only lanes whose work restarts cheaply.
# - Deploys start each new task before an old one stops (100/200), with circuit-breaker rollback, except in a pool
#   that takes control: it holds the singleton lanes, so like the worker it stops the old task first (0/100).
# - force_new_deployment lets a capacity provider strategy change roll the tasks instead of replacing the service.
# - The tasks use the worker's task role and security group: a sync collects as the worker's identity, which the
#   connector roles in other accounts trust.

locals {
  pool_env = {
    for k, p in var.pools : k => concat(local.base_env, [
      { name = "GRAPH_LANES", value = join(",", p.lanes) },
      { name = "GRAPH_RPC_URL", value = local.rpc_url },
    ], [for name, value in merge(var.environment, p.environment) : { name = name, value = value } if name != "QUEUE_METRICS_CLOUDWATCH_NAMESPACE"])
  }
}

resource "aws_ecs_task_definition" "pool" {
  for_each                 = var.pools
  family                   = "${var.name}-worker-${each.key}"
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = each.value.cpu
  memory                   = each.value.memory
  execution_role_arn       = local.execution_role_arn
  task_role_arn            = local.worker_task_role_arn
  tags                     = var.tags

  runtime_platform {
    operating_system_family = "LINUX"
    cpu_architecture        = var.cpu_architecture
  }

  container_definitions = jsonencode([
    {
      name      = "worker"
      image     = local.image
      essential = true
      command   = ["worker"]
      # The same hard limit as the worker's: the task size less 256 MiB for the Service Connect proxy.
      memory           = each.value.memory - 256
      stopTimeout      = 60
      user             = "65532"
      environment      = local.pool_env[each.key]
      secrets          = concat(local.app_secrets, local.extra_secrets)
      logConfiguration = local.log_config["worker-${each.key}"]
    },
  ])

  lifecycle {
    precondition {
      condition     = !contains(keys(var.environment), "GRAPH_LANES")
      error_message = "With pools, the module derives every task's GRAPH_LANES: remove it from environment."
    }
    precondition {
      condition     = length(local.worker_lanes) > 0
      error_message = "The pools take every lane the worker would have: move one back to the worker, which always runs."
    }
  }
}

resource "aws_ecs_service" "pool" {
  for_each        = var.pools
  name            = "worker-${each.key}"
  cluster         = aws_ecs_cluster.this.id
  task_definition = aws_ecs_task_definition.pool[each.key].arn
  desired_count   = var.services_enabled ? each.value.desired_count : 0
  propagate_tags  = "SERVICE"
  tags            = var.tags

  capacity_provider_strategy {
    capacity_provider = "FARGATE"
    base              = each.value.on_demand_base
    weight            = coalesce(each.value.on_demand_weight, each.value.spot_weight > 0 ? 0 : 1)
  }

  dynamic "capacity_provider_strategy" {
    for_each = each.value.spot_weight > 0 ? [1] : []
    content {
      capacity_provider = "FARGATE_SPOT"
      weight            = each.value.spot_weight
    }
  }

  deployment_minimum_healthy_percent = contains(each.value.lanes, "control") ? 0 : 100
  deployment_maximum_percent         = contains(each.value.lanes, "control") ? 100 : 200
  force_new_deployment               = true

  deployment_circuit_breaker {
    enable   = true
    rollback = true
  }

  network_configuration {
    subnets          = var.private_subnet_ids
    security_groups  = [aws_security_group.worker.id]
    assign_public_ip = false
  }

  # A client only: the pool reaches graph-engine-internal and publishes nothing.
  service_connect_configuration {
    enabled   = true
    namespace = aws_service_discovery_http_namespace.this.arn
  }

  depends_on = [aws_ecs_cluster_capacity_providers.this]
}
