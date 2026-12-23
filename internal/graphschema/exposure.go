package graphschema

import "slices"

// ExposureEvaluatedTypes are the asset types whose internet exposure the
// correlate exposure rules evaluate: for these, "no exposed_to_internet edge"
// is an answer once a sweep has covered the asset. For any other type it is
// silence. Declared here, in the leaf package both the asset service and the
// correlate rules import, so the reader that says "none" and the rule that
// earns it cannot drift apart.
var ExposureEvaluatedTypes = []string{
	"ec2_instance", "gce_instance", "oci_instance", "azure_vm", "azure_public_ip",
	"cloudsql_instance", "cloudrun_service", "cloud_function",
	"gcp_forwarding_rule", "api_gateway", "ecs_service", "lambda_function", "cloudfront_distribution",
	"azure_webapp", "azure_app_gateway", "azure_storage_account", "azure_sql_server",
	"azure_sql_database", "azure_function",
	"load_balancer", "k8s_ingress",
	"eks_cluster", "gke_cluster", "s3_bucket", "gcs_bucket", "rds_instance",
	"kms_key", "ecr_repository", "sqs_queue", "sns_topic",
	"ebs_snapshot", "rds_snapshot", "ami", "gcp_image", "gcp_disk_snapshot", "azure_disk",
	"k8s_pod", "k8s_deployment",
}

// ExposureInputTypes feed the exposure rules without being exposed themselves.
var ExposureInputTypes = []string{"security_group", "gcp_firewall", "gcp_effective_firewalls"}

// K8sExposureWorkloadTypes are the workloads a public Service exposes.
var K8sExposureWorkloadTypes = []string{"k8s_pod", "k8s_deployment"}

// IsExposureEvaluated reports whether the exposure rules evaluate the type.
func IsExposureEvaluated(assetType string) bool {
	return slices.Contains(ExposureEvaluatedTypes, assetType)
}
