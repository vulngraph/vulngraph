package graphschema

import (
	"slices"
	"strings"
)

// WorldOpenExposureVias are the via values of an ExposedToInternet edge that a
// firewall rule open to every address (0.0.0.0/0 or ::/0) produced: an AWS
// security group (on an instance's or ECS service's own address, or on an AWS
// load balancer's listener port), an Azure NSG or a GCP firewall rule. No edge
// runs from a security group to the internet node, so a world-open rule is
// visible only as the exposure edge of the asset it admits. correlate's
// TestWorldOpenViasMatchSchema pins the list to the values it writes.
var WorldOpenExposureVias = []string{"aws_sg_world_open", "azure_nsg_world_open", "gcp_firewall_open", "aws_lb_listener_world_open"}

// WorldOpenViaList renders WorldOpenExposureVias as a Cypher list literal.
func WorldOpenViaList() string {
	return "['" + strings.Join(WorldOpenExposureVias, "', '") + "']"
}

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
