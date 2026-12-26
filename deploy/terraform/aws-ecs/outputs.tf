output "cluster_name" {
  description = "The ECS cluster."
  value       = aws_ecs_cluster.this.name
}

output "alb_dns_name" {
  description = "Point your DNS record (a CNAME, or an alias with alb_zone_id) here."
  value       = aws_lb.this.dns_name
}

output "alb_zone_id" {
  description = "Hosted zone of the load balancer, for a Route 53 alias record."
  value       = aws_lb.this.zone_id
}

output "alb_security_group_id" {
  description = "The load balancer's security group, to add your own ingress rules."
  value       = aws_security_group.alb.id
}

output "task_security_group_ids" {
  description = "Security groups of the serve, worker and migrate tasks. Allow them in your datastores' security groups or IP access lists (through your NAT gateway's address for a public endpoint)."
  value       = local.task_security_groups
}

output "secret_arns" {
  description = "Secrets Manager ARNs by key. Set every value before services_enabled = true."
  value       = local.secret_arn
}

output "execution_role_arn" {
  description = "The ECS execution role."
  value       = local.execution_role_arn
}

output "serve_task_role_arn" {
  description = "serve's task role."
  value       = local.serve_task_role_arn
}

output "worker_task_role_arn" {
  description = "The worker's task role: the identity your connector roles in other accounts trust."
  value       = local.worker_task_role_arn
}

output "log_group_names" {
  description = "CloudWatch log groups by component."
  value       = { for k, g in aws_cloudwatch_log_group.this : k => g.name }
}

output "migrate_run_task_command" {
  description = "Runs the one-off task: migrate by default; add --overrides for an admin command (module README)."
  value = join(" ", [
    "aws ecs run-task --region ${local.region} --cluster ${aws_ecs_cluster.this.name} --launch-type FARGATE",
    "--task-definition ${aws_ecs_task_definition.migrate.family}",
    "--network-configuration 'awsvpcConfiguration={subnets=[${join(",", var.private_subnet_ids)}],securityGroups=[${aws_security_group.migrate.id}],assignPublicIp=DISABLED}'",
  ])
}

output "graph_snapshot_bucket" {
  description = "The graph snapshot bucket, or null while graph_snapshot_bucket_enabled is false."
  value       = local.snapshot ? aws_s3_bucket.graph_snapshot[0].id : null
}

output "graph_snapshot_kms_key_arn" {
  description = "The snapshot bucket's KMS key, or null."
  value       = local.snapshot ? aws_kms_key.graph_snapshot[0].arn : null
}
