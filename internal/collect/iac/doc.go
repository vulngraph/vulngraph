// Package iac parses infrastructure-as-code sources into a normalized set of
// declared resources, the input side of IaC→graph correlation, and projects
// them as asset intermediates. It does no I/O: callers (collectors) fetch the
// bytes and hand them here.
//
// The declared_k8s_workload, declared_tf_resource and declared_cloud_identity
// rows carry the declaring repository's full name as Region. Retirement
// selects one repository's rows by it (forget's github:declared-* families),
// so a projector must not put anything else there.
package iac
