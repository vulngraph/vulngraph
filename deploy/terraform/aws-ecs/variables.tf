variable "name" {
  description = "Prefix for every resource name (cluster, services, roles, secrets, log groups)."
  type        = string
  default     = "vulngraph"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,30}$", var.name))
    error_message = "name must be 2 to 31 lowercase letters, digits or hyphens, starting with a letter."
  }
}

variable "tags" {
  description = "Tags added to every resource that takes them."
  type        = map(string)
  default     = {}
}

# --- Network -----------------------------------------------------------------

variable "vpc_id" {
  description = "VPC the tasks and the load balancer run in."
  type        = string
}

variable "private_subnet_ids" {
  description = "Subnets for the tasks, in at least two availability zones. They need outbound internet (a NAT gateway) for cloud APIs, the image registry and a public datastore endpoint; no task gets a public IP."
  type        = list(string)

  validation {
    condition     = length(var.private_subnet_ids) >= 2
    error_message = "private_subnet_ids needs at least two subnets."
  }
}

variable "alb_subnet_ids" {
  description = "Subnets for the load balancer, in at least two availability zones: private subnets for an internal ALB, public ones for an internet-facing one."
  type        = list(string)

  validation {
    condition     = length(var.alb_subnet_ids) >= 2
    error_message = "alb_subnet_ids needs at least two subnets."
  }
}

variable "alb_internal" {
  description = "Internal load balancer (reachable only inside the VPC, a peered network or a VPN). An internet-facing one requires certificate_arn."
  type        = bool
  default     = true
}

variable "alb_ingress_cidrs" {
  description = "IPv4 ranges allowed to reach the load balancer, for example your VPN or office ranges. Empty allows nothing: add your own rules to the alb_security_group_id output."
  type        = list(string)
}

variable "certificate_arn" {
  description = "ACM certificate for an HTTPS listener on 443 (port 80 then redirects to it). Null gives a plain-HTTP listener on 80 for an internal ALB behind something else that ends TLS; serve must never be reached over plain HTTP from outside."
  type        = string
  default     = null
}

variable "ssl_policy" {
  description = "TLS policy of the HTTPS listener."
  type        = string
  default     = "ELBSecurityPolicy-TLS13-1-2-2021-06"
}

variable "health_check_path" {
  description = "ALB health check path on serve. /healthz has no dependencies, so a database outage does not make ECS replace every serve task; /readyz (503 while Postgres is unreachable) would."
  type        = string
  default     = "/healthz"
}

variable "egress_cidrs" {
  description = "Where the tasks may connect on 443, the Postgres port and the ClickHouse port. Narrow it if your datastores and egress proxy have fixed ranges."
  type        = list(string)
  default     = ["0.0.0.0/0"]
}

variable "postgres_port" {
  description = "Postgres port in DATABASE_URL. Use the direct port, not a transaction-mode pooler (see deploy/README.md)."
  type        = number
  default     = 5432
}

variable "clickhouse_port" {
  description = "ClickHouse port in CLICKHOUSE_URL: 9440 is the native protocol over TLS."
  type        = number
  default     = 9440
}

# --- Image -------------------------------------------------------------------

variable "image_repository" {
  description = "Image repository. A fork publishes to ghcr.io/<owner>/<repo>."
  type        = string
  default     = "ghcr.io/vulngraph/vulngraph"
}

variable "image_digest" {
  description = "Digest of the multi-arch release index to run, sha256:<64 hex>. Verify it first (README: Verifying the image)."
  type        = string

  validation {
    condition     = can(regex("^sha256:[0-9a-f]{64}$", var.image_digest))
    error_message = "image_digest must be sha256:<64 hex>."
  }
}

variable "migrate_image_digest" {
  description = "Digest for the one-off migrate task. Null follows image_digest. On an upgrade set this to the new digest, run the migrate task, then move image_digest."
  type        = string
  default     = null

  validation {
    condition     = var.migrate_image_digest == null || can(regex("^sha256:[0-9a-f]{64}$", var.migrate_image_digest))
    error_message = "migrate_image_digest must be sha256:<64 hex> or null."
  }
}

variable "cpu_architecture" {
  description = "X86_64 or ARM64. The release image holds both."
  type        = string
  default     = "X86_64"

  validation {
    condition     = contains(["X86_64", "ARM64"], var.cpu_architecture)
    error_message = "cpu_architecture must be X86_64 or ARM64."
  }
}

# --- Tasks -------------------------------------------------------------------

variable "services_enabled" {
  description = "Start the ECS services. Leave false on the first apply, set every secret and run the migrate task, then apply with true."
  type        = bool
  default     = false
}

variable "serve_desired_count" {
  description = "Number of serve tasks. serve holds no graph of its own, so it scales horizontally."
  type        = number
  default     = 2
}

variable "serve_cpu" {
  description = "Fargate CPU units per serve task (1024 = 1 vCPU)."
  type        = number
  default     = 512
}

variable "serve_memory" {
  description = "Memory per serve task, in MiB."
  type        = number
  default     = 1024
}

variable "worker_cpu" {
  description = "Fargate CPU units for the worker task."
  type        = number
  default     = 1024
}

variable "worker_memory" {
  description = "Worker task memory, in MiB. The container's hard limit is this minus 256 MiB for the Service Connect proxy. Below 4096 the Terraform-scan sandbox gets no child processes and IaC scans come back partial."
  type        = number
  default     = 4096

  validation {
    condition     = var.worker_memory >= 4096
    error_message = "worker_memory must be at least 4096 MiB."
  }
}

variable "graph_memory_mb" {
  description = "GRAPH_MEMORY_MB: the in-memory graph's budget inside the worker. Raise it with worker_memory for a larger estate."
  type        = number
  default     = 1280
}

variable "require_admin_totp" {
  description = "REQUIRE_ADMIN_TOTP on serve: an admin without TOTP cannot sign in with a password. Enrol it with the one-off task (`graph user totp`)."
  type        = bool
  default     = true
}

variable "environment" {
  description = "Extra plain environment for serve, the worker, the engine and the pools, e.g. ADMIN_EMAILS, LLM_PROVIDER, COST_COLLECT_DISABLED. See docs/configuration.md. Never put a secret here; use extra_secrets."
  type        = map(string)
  default     = {}
}

variable "extra_secrets" {
  description = "Extra environment for serve and the worker read from Secrets Manager: variable name => secret ARN, e.g. { LLM_API_KEY = \"arn:aws:secretsmanager:...\" }. The execution role is granted read on each."
  type        = map(string)
  default     = {}
}

variable "container_insights" {
  description = "Turn on ECS Container Insights (billed per metric)."
  type        = bool
  default     = true
}

# --- Secrets -----------------------------------------------------------------

variable "existing_secret_arns" {
  description = "Secrets you already have, by key: database-url, clickhouse-url, clickhouse-migrate-url, graph-secret-key, graph-rpc-secret. The module creates an empty secret for every key not given here."
  type        = map(string)
  default     = {}

  validation {
    condition     = alltrue([for k in keys(var.existing_secret_arns) : contains(["database-url", "clickhouse-url", "clickhouse-migrate-url", "graph-secret-key", "graph-rpc-secret"], k)])
    error_message = "existing_secret_arns keys must be among database-url, clickhouse-url, clickhouse-migrate-url, graph-secret-key, graph-rpc-secret."
  }
}

variable "secrets_kms_key_arn" {
  description = "Customer managed KMS key for the secrets the module creates, and that the execution role may decrypt with. Null uses the AWS managed key."
  type        = string
  default     = null
}

variable "secret_recovery_window_in_days" {
  description = "Recovery window of the created secrets after a destroy."
  type        = number
  default     = 7
}

# --- Logs --------------------------------------------------------------------

variable "log_retention_days" {
  description = "CloudWatch retention of the serve, worker and migrate log groups."
  type        = number
  default     = 90
}

variable "log_kms_key_arn" {
  description = "KMS key for the log groups. Null uses CloudWatch's default encryption. The key policy must allow the CloudWatch Logs service."
  type        = string
  default     = null
}

# --- IAM ---------------------------------------------------------------------

variable "create_iam_roles" {
  description = "Create the execution role and the serve and worker task roles. False uses execution_role_arn, serve_task_role_arn and worker_task_role_arn instead."
  type        = bool
  default     = true
}

variable "execution_role_arn" {
  description = "With create_iam_roles = false: the ECS execution role. It needs AmazonECSTaskExecutionRolePolicy and secretsmanager:GetSecretValue on the secrets (secret_arns output)."
  type        = string
  default     = null
}

variable "serve_task_role_arn" {
  description = "With create_iam_roles = false: serve's task role (connector Test button, executor)."
  type        = string
  default     = null
}

variable "worker_task_role_arn" {
  description = "With create_iam_roles = false: the worker's task role (collection). May equal serve_task_role_arn."
  type        = string
  default     = null
}

variable "permissions_boundary_arn" {
  description = "Permissions boundary for the roles the module creates."
  type        = string
  default     = null
}

variable "assume_role_arns" {
  description = "Read-only connector roles in other accounts the task roles may assume (sts:AssumeRole), e.g. arn:aws:iam::111111111111:role/GraphReadOnly. Wildcards are allowed; list accounts explicitly where you can."
  type        = list(string)
  default     = []
}

variable "cost_explorer_access" {
  description = "Grant the task roles ce:GetCostAndUsage, for a connector that reads cost as the task identity itself. Each request is billed by AWS."
  type        = bool
  default     = false
}

# --- Graph snapshot bucket ---------------------------------------------------

variable "graph_snapshot_bucket_enabled" {
  description = "Create the private S3 bucket and KMS key for graph snapshots. Only the engine service's tasks (engine_service_enabled) read and write it; the default single worker does not (see the module README)."
  type        = bool
  default     = false
}

variable "graph_snapshot_bucket_name" {
  description = "Bucket name. Null gives <name>-graph-snapshots-<account>-<region>."
  type        = string
  default     = null
}

variable "graph_snapshot_prefix" {
  description = "Key prefix the worker may read and write."
  type        = string
  default     = "graph/"
}

variable "graph_snapshot_noncurrent_days" {
  description = "Days a replaced snapshot version is kept."
  type        = number
  default     = 7
}

# --- Graph engine service ----------------------------------------------------

variable "engine_service_enabled" {
  description = "Run the graph in its own service of engine replicas (GRAPH_LANES=engine), each building and serving its own copy, instead of inside the worker: a deploy or one task's crash then leaves the graph up. The worker holds no graph and reads it over Service Connect. See docs/architecture-scaling.md."
  type        = bool
  default     = false
}

variable "engine_desired_count" {
  description = "Engine tasks. Two or more, in different availability zones (private_subnet_ids must span two), so one can be replaced while another serves."
  type        = number
  default     = 2

  validation {
    condition     = var.engine_desired_count >= 2
    error_message = "engine_desired_count must be at least 2: a single engine task is a single point of failure again."
  }
}

variable "engine_cpu" {
  description = "Fargate CPU units per engine task."
  type        = number
  default     = 2048
}

variable "engine_memory" {
  description = "Memory per engine task, in MiB. Size it against the graph build peak, not the node count (ADR 071): the load set plus the old and new graph during a swap. The container's hard limit is this minus 256 MiB for the Service Connect proxy."
  type        = number
  default     = 8192
}

variable "engine_graph_memory_mb" {
  description = "GRAPH_MEMORY_MB on the engine tasks."
  type        = number
  default     = 4096
}

# --- Worker pools ------------------------------------------------------------

variable "pools" {
  description = <<-EOT
    Optional worker pools: name => pool. Each is a service of tasks running the worker on its own GRAPH_LANES, so a
    heavy lane gets its own tasks. lanes takes control, sync (which also takes advisories), enrich, respond and
    reenrich_bulk; the graph lane stays with the engine service or the worker. The worker's lanes are
    what no pool takes. Past on_demand_base Fargate tasks, spot_weight > 0 places tasks on FARGATE_SPOT
    (on_demand_weight, 0 by default then, keeps a share on Fargate). environment is merged over var.environment
    (IAC_SANDBOX_MEMORY_MIB, GRAPH_RESPOND_WORKERS). Deploy an image that knows these lanes before you add a pool
    (module README: Worker pools).
  EOT
  type = map(object({
    lanes            = list(string)
    desired_count    = optional(number, 1)
    cpu              = optional(number, 1024)
    memory           = optional(number, 4096)
    on_demand_base   = optional(number, 0)
    on_demand_weight = optional(number)
    spot_weight      = optional(number, 0)
    environment      = optional(map(string), {})
  }))
  default = {}

  validation {
    condition     = alltrue([for k in keys(var.pools) : can(regex("^[a-z][a-z0-9-]{0,19}$", k))])
    error_message = "A pool name is 1 to 20 lowercase letters, digits or hyphens, starting with a letter (the service is worker-<name>)."
  }
  validation {
    condition = alltrue(flatten([for p in values(var.pools) : [
      for l in p.lanes : contains(["control", "sync", "enrich", "respond", "reenrich_bulk"], l)
    ]]))
    error_message = "A pool's lanes are among control, sync, enrich, respond and reenrich_bulk: the graph lane (engine) runs in the engine service or the worker, and every other queue runs with control."
  }
  validation {
    condition     = alltrue([for p in values(var.pools) : length(p.lanes) > 0])
    error_message = "Every pool names at least one lane."
  }
  validation {
    condition     = length([for p in values(var.pools) : p if contains(p.lanes, "control")]) <= 1
    error_message = "At most one pool may take control: it holds the singleton lanes, which two services would run twice at once."
  }
  validation {
    condition     = length(flatten([for p in values(var.pools) : distinct(p.lanes)])) == length(distinct(flatten([for p in values(var.pools) : p.lanes])))
    error_message = "Two pools take the same lane: each preset runs in one pool."
  }
  validation {
    condition     = alltrue([for p in values(var.pools) : !contains(keys(p.environment), "GRAPH_LANES")])
    error_message = "Set a pool's lanes, not GRAPH_LANES in its environment."
  }
  validation {
    condition = alltrue([for p in values(var.pools) :
      p.desired_count >= 1 && p.on_demand_base >= 0 && p.spot_weight >= 0 && (p.spot_weight > 0 || coalesce(p.on_demand_weight, 1) > 0)
    ])
    error_message = "A pool needs desired_count of at least 1 (a pool with no tasks consumes nothing, so its lanes would queue forever: remove the pool to give them back to the worker), on_demand_base and spot_weight cannot be negative, and a pool needs a positive weight on Fargate or Fargate Spot."
  }
  validation {
    condition     = alltrue([for p in values(var.pools) : p.memory >= 4096])
    error_message = "A pool task's memory must be at least 4096 MiB, like the worker's."
  }
}
