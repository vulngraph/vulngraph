package asset

import (
	"slices"
	"sort"
)

// Kind is the broad class an asset type belongs to on the Assets page. It
// answers "what is this": a deployed cloud or cluster resource, code, a piece
// of software, or an identity. It is derived from the type alone, so a filter
// on it is a filter on the type, the leading column of the assets sort key.
type Kind string

const (
	KindResource Kind = "resource"
	KindCode     Kind = "code"
	KindSoftware Kind = "software"
	KindIdentity Kind = "identity"
)

// Kinds lists every kind in page order, resources first: the deployed things
// are what the page leads with.
var Kinds = []Kind{KindResource, KindCode, KindSoftware, KindIdentity}

// KindTypes lists the types of every kind. TestEveryEmittedTypeHasAKind keeps
// it whole: each type a producer writes is listed under one kind on purpose.
// A type missing anyway (one written from a variable) falls to KindResource
// in KindOf, and kindCond selects resources as every type the other kinds do
// not list, so it is still shown.
var KindTypes = map[Kind][]string{
	KindCode:     {"github_repo", "github_workflow", "github_workflow_reference", "github_visibility_snapshot"},
	KindSoftware: {"package", "container_image"},
	KindIdentity: {
		"iam_role", "iam_user", "iam_group", "iam_policy", "iam_instance_profile", "iam_server_certificate",
		"human_identity", "identity", "aws_access_key_id", "oci_user",
		"gcp_service_account", "gcp_api_key", "service_account", "azure_service_principal", "azure_managed_identity",
		"k8s_service_account", "k8s_role", "k8s_cluster_role", "k8s_role_binding", "k8s_cluster_role_binding",
		"sso_group", "sso_permission_set",
		"github_app", "github_app_installation", "github_app_grant", "github_app_token_scope", "github_pat", "exposed_secret",
	},
	KindResource: {
		"acm_certificate", "agentcore_browser", "agentcore_gateway", "agentcore_runtime", "dms_endpoint", "dms_replication_instance",
		"dms_replication_task", "github_org", "sagemaker_endpoint_config", "sagemaker_feature_group", "sagemaker_model",
		"sagemaker_monitoring_job_definition", "sagemaker_monitoring_schedule", "sagemaker_notebook", "ami", "api_gateway", "appsync_graphql_api", "athena_workgroup",
		"autoscaling_group", "autoscaling_launch_configuration", "aws_cloudtrail", "aws_scp_set",
		"azure_aks_cluster", "azure_app_gateway", "azure_container_registry", "azure_databricks_workspace",
		"azure_disk", "azure_public_ip", "azure_sql_database", "azure_sql_server", "azure_storage_account",
		"azure_subnet", "azure_subscription", "azure_vm", "azure_vnet", "azure_vpn_gateway", "azure_waf_policy",
		"azure_webapp", "backup_vault", "client_vpn_endpoint", "cloud_account", "cloud_function",
		"cloudbuild_trigger", "cloudflare_access_app", "cloudflare_tunnel", "cloudrun_service",
		"cloudsql_instance", "codebuild_project", "codebuild_report_group", "cognito_identity_pool",
		"cognito_user_pool", "container", "dax_cluster", "dns_record", "dns_zone", "dynamodb_table",
		"ebs_snapshot", "ebs_volume", "ec2_instance", "ecr_repository", "ecs_capacity_provider", "ecs_cluster",
		"ecs_service", "ecs_task_definition", "efs_access_point", "efs_file_system", "eks_cluster",
		"eks_nodegroup", "elastic_ip", "elasticache_cluster", "elasticache_replication_group",
		"elasticbeanstalk_environment", "emr_cluster", "emr_security_configuration", "firehose_delivery_stream",
		"fsx_file_system", "gce_instance", "gcp_appengine_service", "gcp_artifact_repository",
		"gcp_backend_service", "gcp_bigquery_dataset", "gcp_dataproc_cluster", "gcp_disk_snapshot",
		"gcp_effective_firewalls", "gcp_firewall", "gcp_forwarding_rule", "gcp_image", "gcp_kms_key",
		"gcp_organization", "gcp_secret", "gcp_ssl_certificate", "gcp_subnetwork", "gcp_target_proxy",
		"gcs_bucket", "gke_cluster", "glue_job", "glue_ml_transform", "k8s_certificate", "k8s_cluster",
		"k8s_configmap", "k8s_cronjob", "k8s_daemonset", "k8s_deployment", "k8s_ingress", "k8s_job", "k8s_namespace", "k8s_pod",
		"k8s_service", "k8s_statefulset", "kinesis_stream", "kms_key", "lambda_function", "launch_template",
		"load_balancer", "msk_cluster", "msk_connector", "network_acl", "oci_block_volume", "oci_boot_volume",
		"oci_bucket", "oci_file_system", "oci_instance", "oci_kms_key", "oci_network_security_group",
		"oci_oke_cluster", "oci_security_list", "oci_subnet", "oci_tenancy", "opensearch_domain",
		"rds_global_cluster", "rds_instance", "rds_proxy", "rds_snapshot", "redshift_cluster",
		"redshift_serverless_namespace", "redshift_serverless_workgroup", "s3_access_point", "s3_bucket",
		"s3_directory_bucket", "s3_multi_region_access_point", "secretsmanager_secret", "security_group",
		"sns_topic", "spot_fleet_request", "sqs_queue", "ssm_parameter", "subnet", "transit_gateway", "vpc",
		"vpc_network", "vpn_connection",
		"acmpca_certificate_authority", "api_gateway_domain", "api_gateway_stage", "aws_account_settings", "aws_backup_settings",
		"aws_org_account", "aws_organization", "aws_rds_settings", "aws_region_settings", "azure_key_vault", "azure_tenant_settings",
		"cloudformation_stack", "cloudfront_distribution", "connect_instance", "datasync_task", "docdb_cluster", "emr_settings",
		"eventbridge_bus", "lb_target_group", "mq_broker", "neptune_cluster", "network_firewall", "network_firewall_policy",
		"network_firewall_rule_group", "rds_cluster", "servicecatalog_portfolio", "ses_configuration_set", "ssm_document",
		"stepfunctions_state_machine", "transfer_connector", "transfer_server", "waf_rule", "waf_rule_group", "waf_web_acl",
		"workspaces_workspace",
	},
}

// KindInfo is a kind with the one-line definition the page shows for it.
type KindInfo struct {
	Kind       Kind
	Label      string
	Definition string
}

// KindInfos defines each kind, in Kinds order.
var KindInfos = []KindInfo{
	{KindResource, "Cloud & infrastructure", "Deployed things in a cloud account or cluster: instances, functions, buckets, databases, load balancers, networks and Kubernetes workloads."},
	{KindCode, "Code", "Source repositories and their CI workflows."},
	{KindSoftware, "Software", "Software versions found installed: OS and language packages, and the container images that ship them. A package is one row for every place it is installed."},
	{KindIdentity, "Identities", "Who or what can act, and the credentials and grants that let them: IAM roles, users and groups, people, service accounts, API and access keys, role bindings, SSO groups and permission sets, app installations and tokens."},
}

// KindOf returns the kind of an asset type.
func KindOf(assetType string) Kind {
	for _, k := range []Kind{KindCode, KindSoftware, KindIdentity} {
		if slices.Contains(KindTypes[k], assetType) {
			return k
		}
	}
	return KindResource
}

// KnownTypes is every asset type a kind lists, sorted: the types a list
// filter can match.
func KnownTypes() []string {
	var out []string
	for _, types := range KindTypes {
		out = append(out, types...)
	}
	sort.Strings(out)
	return out
}

// ParseKind validates a kind name; ok is false for anything not in Kinds.
func ParseKind(s string) (Kind, bool) {
	k := Kind(s)
	return k, slices.Contains(Kinds, k)
}
