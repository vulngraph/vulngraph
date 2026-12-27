// Package forget decides — and, for now, only ever RECORDS — which stored
// assets a proven-complete enumeration says are gone.
//
// Within a live connector, nothing here removes a cloud instance its connector
// stops listing: stored ec2_instance and gce_instance ids that their own
// connector no longer lists stay, and attack paths are computed over them,
// until the assets table's TTL (last_seen + 180 days) drops the rows or an
// admin-confirmed account purge (asset.PurgeAccount) deletes them. The
// staleness sweep never touches cloud types.
//
// The reason it cannot forget is not laziness, it is that "absent from a
// listing" and "deleted" are the same observation until something proves the
// listing was complete. collect.Result.CompletedEnumerations (observe
// only) is that proof, declared only next to error handling that makes it true.
// This package consumes it, applies the refusals collect.Result.MarkComplete
// sketches, and writes down what it WOULD forget.
//
// Nothing here deletes a row, resolves a finding, or removes an edge. In
// ModeEnforce it writes a tombstone — "believed gone at T" — and that is all.
// The consumer of that tombstone is deliberately a separate decision, outside
// this package.
package forget

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"
)

// ErrUnknownMode is returned by ParseMode for a value that is neither shadow
// nor enforce. A typo in a deployment env var must not silently choose a mode.
var ErrUnknownMode = errors.New("forget: unknown mode")

// Mode is how far the evaluation is allowed to go.
type Mode string

const (
	// ModeShadow computes and records the decision. Nothing else. This is the
	// default.
	ModeShadow Mode = "shadow"
	// ModeEnforce additionally writes a tombstone row per forgettable asset.
	// It still deletes nothing — see the tombstone-versus-delete distinction above.
	ModeEnforce Mode = "enforce"
)

// ParseMode maps the FORGET_MODE env value to a Mode. Empty means shadow, so an
// unset variable is the safe mode rather than an error.
func ParseMode(s string) (Mode, error) {
	switch Mode(strings.TrimSpace(strings.ToLower(s))) {
	case "", ModeShadow:
		return ModeShadow, nil
	case ModeEnforce:
		return ModeEnforce, nil
	default:
		return ModeShadow, fmt.Errorf("%w: %q", ErrUnknownMode, s)
	}
}

// ErrNotTombstoneEligible is returned by ParseEnforceTypes for a type that is
// not on TombstoneEligibleTypes.
var ErrNotTombstoneEligible = errors.New("forget: asset type may not be enforced")

// tombstoneEligible is the set of asset types enforcement may tombstone (ADR
// 081): security_group and vpc, whose deletions can be confirmed without
// EnumerationShrinkFraction. Every other audited type stays shadow-only until
// that guard is calibrated for it; widening this set is a code change.
var tombstoneEligible = map[string]bool{"security_group": true, "vpc": true}

// TombstoneEligibleTypes returns the asset types FORGET_ENFORCE_TYPES may
// name, sorted.
func TombstoneEligibleTypes() []string {
	out := make([]string, 0, len(tombstoneEligible))
	for t := range tombstoneEligible {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// ParseEnforceTypes maps the FORGET_ENFORCE_TYPES env value (comma-separated
// asset types, e.g. "security_group,vpc") to the allow-list Service checks
// before writing a tombstone under ModeEnforce.
//
// An empty or all-blank value returns a nil map: the zero value, whose lookups
// are always false, so FORGET_MODE=enforce with FORGET_ENFORCE_TYPES unset
// enforces nothing (CLAUDE.md: the safe value is the zero value). The map is
// only consulted under ModeEnforce.
//
// A type not on TombstoneEligibleTypes (a typo, an unaudited type, or an
// audited type not cleared for enforcement such as ec2_instance) is an error
// wrapping ErrNotTombstoneEligible, so the worker refuses to start rather than
// run with a list that does not mean what it says.
func ParseEnforceTypes(s string) (map[string]bool, error) {
	var out map[string]bool
	for _, part := range strings.Split(s, ",") {
		t := strings.TrimSpace(part)
		if t == "" {
			continue
		}
		if !tombstoneEligible[t] {
			return nil, fmt.Errorf("%w: %q (allowed: %s)", ErrNotTombstoneEligible, t, strings.Join(TombstoneEligibleTypes(), ", "))
		}
		if out == nil {
			out = map[string]bool{}
		}
		out[t] = true
	}
	return out, nil
}

// ── Thresholds ──────────────────────────────────────────────────────────────
//
// Every constant below records the design assumption behind it. Where an
// assumption says the threshold cannot separate the two cases it exists to
// separate, that is recorded here too, because it is a property of the
// workload, not a tuning parameter.
const (
	// RelativeRefusalFraction refuses a scope whose confirmed-absent count
	// exceeds this fraction of the scope's own stored population. "A cloud
	// account does not lose a third of a region in one sweep."
	//
	// IT CAN: spot/autoscaled fleets may turn over their entire population
	// inside a day, so hourly disappearances per (connector, region) scope can
	// have a heavy tail that exceeds 1.0 of the scope's population (more
	// instances gone in an hour than the scope holds at any one time).
	//
	// So 1/3 can sit BELOW legitimate churn on the instance types, and no value
	// above it distinguishes anything — a threshold that has to clear a ratio
	// above 1.0 permits a listing returning nothing. It is kept at 1/3 anyway:
	// the failure mode of a too-tight relative cap is refusing to forget, which
	// is the status quo, and the failure mode of a loose one is mass deletion.
	// The real separator is EnumerationShrinkFraction below, and it is not yet
	// calibrated.
	RelativeRefusalFraction = 1.0 / 3.0

	// MinScopePopulation is the floor beneath which the relative test is noise:
	// a scope holding 3 instances legitimately goes to 1, which is 67% and means
	// nothing. Many (connector, region) scopes are expected to hold fewer than
	// 10 instances while holding only a small fraction of the instance total —
	// this floor governs many scopes by count and very little by volume, which
	// is exactly the trade it is for.
	MinScopePopulation = 10

	// MaxForgetPerSweep bounds the blast radius of one wrong decision to
	// something a human can actually review. Legitimate hourly disappearances
	// in a single scope are expected to stay in the hundreds at most, so a
	// scope asking to forget more than this is already out of family — and 500
	// ids is a reviewable list, where the full corpus is not.
	MaxForgetPerSweep = 500

	// ConfirmWindow is how long an asset must have been absent, and how far back
	// the scope's PREVIOUS complete enumeration must sit, before absence counts.
	// The designed sweep interval is on the order of tens of minutes on both
	// AWS and GCP, so two hours spans at least three completed enumerations on
	// the slower of the two. One complete listing is a claim about one API call;
	// three spaced across two hours remove every single-sweep anomaly, at a cost
	// of two hours of latency on a mechanism whose current latency is infinite.
	ConfirmWindow = 2 * time.Hour

	// StampLag is how far a stored last_seen may trail the last sweep that
	// observed the asset. A sync whose rows are unchanged leaves its write out
	// for up to asset.RestampWriteInterval, so an asset seen live by such a
	// sweep still carries the stamp of the write before it. Without this
	// allowance, the first sweep that misses the asset would read that old
	// stamp as hours of absence and confirm on a single observation. Must not
	// be smaller than asset.RestampWriteInterval (pinned in jobs, the one
	// package that sees both domains).
	StampLag = 6 * time.Hour

	// EnumerationShrinkFraction refuses a scope whose current enumerated count
	// has fallen below this fraction of its own recent high-water. This is the
	// test that CAN separate "10 instances were terminated" from "the
	// enumeration silently returned half the fleet": churn moves the population
	// but not its size, because births balance deaths, while a truncated or
	// permission-clipped listing moves the size and nothing else.
	//
	// NOT CALIBRATED, and deliberately shipped saying so. The series it needs is
	// one enumerated count per scope per sweep over weeks;
	// graph_sync_scope_enumerated_assets publishes it but is process-lifetime
	// (the worker restarts on every deploy), and `assets` cannot reconstruct it because
	// ReplacingMergeTree merges collapse the per-sweep rows. forget_scope_state exists to
	// accumulate it. 0.5 is a placeholder bound, not a measurement.
	EnumerationShrinkFraction = 0.5

	// HighWaterTTL is how long an enumerated high-water stays authoritative. A
	// scope that legitimately shrank — a decommissioned account, a region
	// emptied on purpose — must not be refused forever by its own former size,
	// and a week is comfortably longer than the confirmation window while short
	// enough that a real shrink drains promptly.
	HighWaterTTL = 7 * 24 * time.Hour
)

// Refusal names why a scope was refused. The empty string means "not refused".
// These are stored and published, so the spellings are part of the contract.
const (
	RefusalNone = ""
	// RefusalNotEnforceable — the scope's family is not on the audited list.
	RefusalNotEnforceable = "not_enforceable"
	// RefusalUnconfirmed — the scope has no previous complete enumeration older
	// than ConfirmWindow, so absence has been observed at most once.
	RefusalUnconfirmed = "unconfirmed"
	// RefusalTooSmall — the scope's population is below MinScopePopulation.
	RefusalTooSmall = "population_too_small"
	// RefusalRelativeCap — see RelativeRefusalFraction.
	RefusalRelativeCap = "relative_cap"
	// RefusalAbsoluteCap — see MaxForgetPerSweep.
	RefusalAbsoluteCap = "absolute_cap"
	// RefusalEnumerationShrank — see EnumerationShrinkFraction.
	RefusalEnumerationShrank = "enumeration_shrank"
	// RefusalEdgeTruncated — an edge type hit its fetch cap, so the topology any
	// node decision would be taken against is known-partial.
	RefusalEdgeTruncated = "edge_truncated"
	// RefusalEdgeHealthUnknown — nothing could report edge-fetch health, so the
	// above cannot be ruled out. Fail closed.
	RefusalEdgeHealthUnknown = "edge_health_unknown"
	// RefusalAccountsShareScope — the accounts of an organization connector
	// share a region's scope key: more than one account claimed the scope, or
	// one account claimed it while the stored rows are several accounts'. The
	// population is read per region and type, not per account, so one
	// account's absent rows cannot be told from another's. Fail closed.
	RefusalAccountsShareScope = "accounts_share_scope"
)

// Family is the API surface half of a scope key — the part after the "/" in
// "eu-west-1/ec2:instances".
type Family struct {
	// Types are the asset types this family enumerates, and MUST match what the
	// collector passes to MarkComplete for it.
	Types []string
	// RegionScoped says the scope key's first component is the region the stored
	// assets carry, so a scope's population can be selected exactly. When false
	// the scope covers every region for its types (GCP's aggregatedList).
	RegionScoped bool
	// PerRepository says the scope prefix is one repository, so a connector
	// declares thousands of these scopes. They license the sync worker's
	// deletion reconciliation like any other audited scope, and are left out
	// of what is kept per scope (forget_scope_state, the scope gauges): a
	// repository's handful of rows is below MinScopePopulation, so every one
	// of those records would be the same refusal.
	PerRepository bool
	// PartialSweepSafe says the collector claims this family per scope, next
	// to that scope's own error handling, and the claim depends on nothing
	// else the sweep read. Such a scope may retire what it no longer lists even
	// when a sibling scope made the sweep partial (a budget cut, one denied
	// service): only scopes read in full retire. Every other family retires
	// only on a sweep with no partial scope at all.
	PartialSweepSafe bool
	// ConfirmAbsence says an asset of this family retires only once it was
	// absent from two complete listings ConfirmWindow apart, however small
	// the set: a wrongly retired IAM role hides the escalation paths through
	// it, which is worth a sweep of lag.
	ConfirmAbsence bool
}

// enforceableFamilies is the audited allow-list: a family here has had its
// pagination and error handling read end to end, and its scope key checked
// against the region string the stored assets actually carry.
//
// This is deliberately a SECOND gate in front of the collector's completeness
// claim, not a restatement of it. A collector that starts declaring a new scope
// tomorrow — correctly or not — gains no deletion authority until someone adds
// it here, which is the audit that "declaring completeness without auditing the
// pagination loop" would otherwise skip.
//
// Not here, on purpose:
//   - Other Azure, Kubernetes, and AWS/GCP families. Completing a VM, pod or
//     repository listing never proves that a derived or best-effort family
//     was fully enumerated.
//
// ec2:subnets is enforceable only because a subnet's stored `region` is its
// region, not its AVAILABILITY ZONE ("eu-west-1b"):
// internal/collect/aws/network.go's collectSubnets keeps the AZ in
// Metadata["availability_zone"]. A region-scoped family's population must be
// selectable exactly by its scope key — prefix-matching an AZ onto a region is
// precisely the kind of guess this mechanism must not make.
var enforceableFamilies = map[string]Family{
	"ec2:instances":       awsRegional("ec2_instance"),
	"ec2:security-groups": awsRegional("security_group"),
	"ec2:vpcs":            awsRegional("vpc"),
	"ec2:addresses":       awsRegional("elastic_ip"),
	"ec2:subnets":         awsRegional("subnet"),
	// AWS regional listings audited end to end: every page read, any page
	// error fails the call, and a failed per-resource read leaves keys absent
	// rather than dropping the resource. Each type has one emitter per region
	// (internal/collect/aws/regional_catalogue.go declares the catalogue ones;
	// TestCatalogueFamiliesMatchForget pins the types). Not here: KMS (a key
	// whose DescribeKey fails is dropped), SQS, REST and v2 API Gateway and
	// classic/v2 load balancers (shared types), WAF, SSM documents, EKS node
	// groups, ECS, AMIs, S3 access points, ECR images (content-addressed ids
	// shared across accounts and regions, and a capped window), and every
	// global service but IAM roles and S3 buckets (AWS-managed IAM policies
	// are shared by every account).
	"ec2:volumes":                        awsRegional("ebs_volume"),
	"ec2:snapshots":                      awsRegional("ebs_snapshot"),
	"lambda:functions":                   awsRegional("lambda_function"),
	"eks:clusters":                       awsRegional("eks_cluster"),
	"acm:certificates":                   awsRegional("acm_certificate"),
	"secretsmanager:secrets":             awsRegional("secretsmanager_secret"),
	"ssm:parameters":                     awsRegional("ssm_parameter"),
	"ecr:repositories":                   awsRegional("ecr_repository"),
	"sns:topics":                         awsRegional("sns_topic"),
	"rds:databases":                      awsRegional("rds_instance", "rds_snapshot", "rds_cluster", "docdb_cluster", "neptune_cluster", "rds_proxy", "aws_rds_settings"),
	"redshift:clusters":                  awsRegional("redshift_cluster"),
	"redshift-serverless:workgroups":     awsRegional("redshift_serverless_workgroup"),
	"es:domains":                         awsRegional("opensearch_domain"),
	"dms:resources":                      awsRegional("dms_replication_instance", "dms_replication_task", "dms_endpoint"),
	"elasticache:clusters":               awsRegional("elasticache_replication_group", "elasticache_cluster"),
	"kafka:clusters":                     awsRegional("msk_cluster"),
	"kafkaconnect:connectors":            awsRegional("msk_connector"),
	"elasticfilesystem:file-systems":     awsRegional("efs_file_system", "efs_access_point"),
	"fsx:file-systems":                   awsRegional("fsx_file_system"),
	"backup:vaults":                      awsRegional("backup_vault"),
	"dynamodb:tables":                    awsRegional("dynamodb_table"),
	"dax:clusters":                       awsRegional("dax_cluster"),
	"kinesis:streams":                    awsRegional("kinesis_stream"),
	"firehose:delivery-streams":          awsRegional("firehose_delivery_stream"),
	"glue:jobs":                          awsRegional("glue_job"),
	"glue:ml-transforms":                 awsRegional("glue_ml_transform"),
	"athena:workgroups":                  awsRegional("athena_workgroup"),
	"s3express:directory-buckets":        awsRegional("s3_directory_bucket"),
	"ec2:network-acls":                   awsRegional("network_acl"),
	"ec2:transit-gateways":               awsRegional("transit_gateway"),
	"ec2:vpn-connections":                awsRegional("vpn_connection"),
	"ec2:client-vpn-endpoints":           awsRegional("client_vpn_endpoint"),
	"ec2:launch-templates":               awsRegional("launch_template"),
	"ec2:spot-fleet-requests":            awsRegional("spot_fleet_request"),
	"autoscaling:groups":                 awsRegional("autoscaling_group", "autoscaling_launch_configuration"),
	"elasticloadbalancing:target-groups": awsRegional("lb_target_group"),
	"apigateway:stages":                  awsRegional("api_gateway_stage"),
	"apigateway:domain-names":            awsRegional("api_gateway_domain"),
	"network-firewall:resources":         awsRegional("network_firewall", "network_firewall_policy", "network_firewall_rule_group"),
	"sagemaker:inference":                awsRegional("sagemaker_notebook", "sagemaker_model", "sagemaker_endpoint_config"),
	"sagemaker:monitoring":               awsRegional("sagemaker_monitoring_job_definition", "sagemaker_monitoring_schedule", "sagemaker_feature_group"),
	"bedrock-agentcore:resources":        awsRegional("agentcore_runtime", "agentcore_gateway", "agentcore_browser"),
	"workspaces:workspaces":              awsRegional("workspaces_workspace"),
	"transfer:servers-connectors":        awsRegional("transfer_server", "transfer_connector"),
	"cloudformation:stacks":              awsRegional("cloudformation_stack"),
	"states:state-machines":              awsRegional("stepfunctions_state_machine"),
	"mq:brokers":                         awsRegional("mq_broker"),
	"ses:configuration-sets":             awsRegional("ses_configuration_set"),
	"servicecatalog:portfolios":          awsRegional("servicecatalog_portfolio"),
	"connect:instances":                  awsRegional("connect_instance"),
	"datasync:tasks":                     awsRegional("datasync_task"),
	"acm-pca:certificate-authorities":    awsRegional("acmpca_certificate_authority"),
	"codebuild:projects":                 awsRegional("codebuild_project"),
	"codebuild:report-groups":            awsRegional("codebuild_report_group"),
	"cognito-idp:user-pools":             awsRegional("cognito_user_pool"),
	"cognito-identity:identity-pools":    awsRegional("cognito_identity_pool"),
	"emr:clusters":                       awsRegional("emr_cluster", "emr_security_configuration"),
	"appsync:graphql-apis":               awsRegional("appsync_graphql_api"),
	"elasticbeanstalk:environments":      awsRegional("elasticbeanstalk_environment"),
	// AWS account-wide listings claimed by the global services scope, each
	// beside its own error handling (internal/collect/aws/global_claims.go):
	// the role listing fails whole on any page error, and the bucket claim
	// needs every listed bucket emitted. Roles are stored under the region
	// "global"; a bucket under its own region, so its family covers every
	// region of the claim's account. Both confirm absence (ConfirmAbsence).
	"iam:roles":         {Types: []string{"iam_role"}, RegionScoped: true, PartialSweepSafe: true, ConfirmAbsence: true},
	"s3:buckets":        {Types: []string{"s3_bucket"}, RegionScoped: false, PartialSweepSafe: true, ConfirmAbsence: true},
	"compute.instances": {Types: []string{"gce_instance"}, RegionScoped: false},
	// Subscription/installation-wide pagers fail closed on truncated or
	// malformed inventory. NIC or repository enrichment cannot omit these rows.
	"compute:vms":          {Types: []string{"azure_vm"}, RegionScoped: false},
	"github:repos":         {Types: []string{"github_repo"}, RegionScoped: false},
	"github:workflows":     {Types: []string{"github_workflow", "github_workflow_reference", "declared_ci_access"}, RegionScoped: false},
	"github:tokens":        {Types: []string{"github_app_token_scope"}, RegionScoped: false},
	"github:installations": {Types: []string{"github_app_installation", "github_app_grant"}, RegionScoped: false},
	// Claimed from a complete repository list. The token scope is claimed only
	// when the permission was reported and every page of the list was read.
	"github:orgs": {Types: []string{"github_org"}, RegionScoped: false},
	"github:pats": {Types: []string{"github_pat"}, RegionScoped: false},
	// Claimed only after every namespace and every pod page completed. The
	// prefix is the cluster name, matching the stored pod's Region exactly.
	"kubernetes:pods": {Types: []string{"k8s_pod"}, RegionScoped: true},
	// One scope per repository: the prefix is the repository's full name,
	// which the declared rows carry as Region. Claimed for a listed repository
	// only when its coverage for that kind is complete (source_coverage on the
	// github_repo asset), and for a repository that left a completely listed
	// installation. An unread, truncated or capped repository claims nothing.
	"github:declared-k8s":        {Types: []string{"declared_k8s_workload"}, RegionScoped: true, PerRepository: true},
	"github:declared-tf":         {Types: []string{"declared_tf_resource"}, RegionScoped: true, PerRepository: true},
	"github:declared-images":     {Types: []string{"declared_image_build"}, RegionScoped: true, PerRepository: true},
	"github:declared-identities": {Types: []string{"declared_cloud_identity"}, RegionScoped: true, PerRepository: true},
	// A repository's workflow rows, which carry the repository as region.
	// Claimed when its workflow directory was listed in full and every listed
	// file was either parsed or carried from its stored snapshot, so a stored
	// workflow it no longer holds was deleted or replaced by an edit.
	"github:repo-workflows": {Types: []string{"github_workflow", "github_workflow_reference", "declared_ci_access"}, RegionScoped: true, PerRepository: true},
}

// awsRegional is an AWS family claimed per region by the regional fan-out:
// region-scoped, and safe on a partial sweep because each region's claim sits
// beside that region's own error handling.
func awsRegional(types ...string) Family {
	return Family{Types: types, RegionScoped: true, PartialSweepSafe: true}
}

// ScopeKey identifies one evaluated unit: a declared scope narrowed to one of
// the asset types it enumerates. A type is the granularity a deletion decision
// is taken at, and a scope that enumerates two types can be complete for both
// while their populations behave completely differently.
type ScopeKey struct {
	Scope     string
	AssetType string
}

// Scope is one collector scope key split into the two parts the population
// query needs.
type Scope struct {
	// Key is the full scope key exactly as the collector declared it — the
	// identity every stored row and gauge series is keyed on.
	Key string
	// Region is the key's first component, empty when the family is not
	// region-scoped.
	Region string
	Family Family
}

// ParseScope splits a declared scope key and reports whether its family is
// enforceable. A key that is not "<region>/<family>" is never enforceable:
// the region component is half of how a population is selected.
func ParseScope(key string) (Scope, bool) {
	// The scope prefix is an opaque stored region/cluster identity. Kubernetes
	// cluster names can themselves contain slashes; only the final delimiter
	// separates the audited API family.
	delimiter := strings.LastIndexByte(key, '/')
	if delimiter <= 0 || delimiter == len(key)-1 {
		return Scope{Key: key}, false
	}
	region, family := key[:delimiter], key[delimiter+1:]
	f, ok := enforceableFamilies[family]
	if !ok {
		return Scope{Key: key}, false
	}
	s := Scope{Key: key, Family: f}
	if f.RegionScoped {
		s.Region = region
	}
	return s, true
}

// EnforceableTypes returns every asset type an enforceable family that is
// recorded per scope enumerates. It is the type filter of the population read
// — the read must never look at a type no audited scope can account for, and
// PerRepository families are not evaluated from it.
func EnforceableTypes() []string {
	seen := map[string]bool{}
	var out []string
	for _, f := range enforceableFamilies {
		if f.PerRepository {
			continue
		}
		for _, t := range f.Types {
			if !seen[t] {
				seen[t] = true
				out = append(out, t)
			}
		}
	}
	sort.Strings(out)
	return out
}

// ConfirmsAbsence reports an asset type an enforceable family enumerates with
// ConfirmAbsence: its absence retires it only once confirmed.
func ConfirmsAbsence(assetType string) bool {
	for _, f := range enforceableFamilies {
		if f.ConfirmAbsence && slices.Contains(f.Types, assetType) {
			return true
		}
	}
	return false
}

// Population is what storage holds for one (scope, type) pair, as counted
// against this sweep's own clock rather than wall-clock.
type Population struct {
	// Stored is every row attributable to the scope, live or not.
	Stored int
	// Absent did not have last_seen refreshed by this enumeration.
	Absent int
	// Confirmed has been absent for longer than ConfirmWindow: its last_seen is
	// older than ConfirmWindow plus StampLag.
	Confirmed int
	// Accounts is how many accounts the rows are stored under, counted to two.
	Accounts int
}

// Input is everything one (scope, type) decision is taken on. Assembled by the
// service; Evaluate is pure so the thresholds are testable without a database.
type Input struct {
	Scope      Scope
	AssetType  string
	Enumerated int
	// Accounts is how many accounts claimed the scope this sweep; more than
	// one is refused (RefusalAccountsShareScope). Zero is a claim with none.
	Accounts int
	// AccountScoped says a claim was one account's listing, which proves
	// nothing of another account's rows the population also holds.
	AccountScoped bool
	Population    Population
	// PrevCompleteAt is when this scope last proved complete BEFORE this sweep,
	// zero if never.
	PrevCompleteAt time.Time
	// HighWater is the enumerated high-water still in force, and HighWaterAt
	// when it was set. A HighWaterAt older than HighWaterTTL retires it.
	HighWater   int
	HighWaterAt time.Time
	// TruncatedEdgeTypes is what the graph's last edge fetch could not read in
	// full, and EdgeHealthKnown is false when nothing could report it.
	TruncatedEdgeTypes []string
	EdgeHealthKnown    bool
	Now                time.Time
}

// Verdict is the recorded decision for one (scope, type).
type Verdict struct {
	Scope     string
	AssetType string
	// Forgettable is how many assets every refusal permits forgetting. It is 0
	// whenever Refusal is set — there is no "refused but partially acted on".
	Forgettable int
	Refusal     string
	// HighWater is the high-water to store after this evaluation, and
	// HighWaterAt its timestamp: either the retained one or this sweep's count.
	HighWater   int
	HighWaterAt time.Time
	// NextConfirmAnchor is the confirm-window anchor to persist for the NEXT
	// sweep's Input.PrevCompleteAt — see nextConfirmAnchor's doc comment. It is
	// NOT simply this sweep's own completion time: the anchor must stay sticky
	// across many sweeps until it has actually aged ConfirmWindow, or the window
	// never elapses at the collector's sync cadence.
	NextConfirmAnchor time.Time
}

// Decide applies every refusal in collect.Result.MarkComplete's design, in
// the order that keeps the cheapest and most categorical first, and returns
// what may be forgotten.
//
// It is total: every path either sets a Refusal or returns a Forgettable count,
// so there is no way to reach the caller without a decision. The order matters
// for the RECORD rather than the outcome — the stored refusal names the first
// reason, which is the one a human should read first.
func Decide(in Input) Verdict {
	v := Verdict{Scope: in.Scope.Key, AssetType: in.AssetType}
	v.HighWater, v.HighWaterAt = nextHighWater(in)
	v.NextConfirmAnchor = nextConfirmAnchor(in)

	refuse := func(reason string) Verdict {
		v.Refusal = reason
		v.Forgettable = 0
		return v
	}

	// Re-derived from the key rather than trusted from in.Scope: ParseScope is
	// the ONE predicate for "may this scope forget anything", and a caller that
	// hand-built a Scope (or parsed a key one test away from an audited one)
	// must not be able to hand Decide a family the parser would have rejected.
	// A malformed key without a region component reaches here with an audited
	// family attached, which a check on the family alone would let through.
	if _, ok := ParseScope(in.Scope.Key); !ok {
		return refuse(RefusalNotEnforceable)
	}
	// There is deliberately no connector-wide "some OTHER family in this sweep
	// failed" refusal here (collect.Result.Partial): it would refuse every
	// audited scope's decision on the strength of a sibling family's unrelated
	// failure, poisoning scopes that individually proved their OWN enumeration
	// complete (collect.Result.MarkComplete's contract). The caller
	// (jobs.evaluateForget) instead cross-checks each scope's declared count
	// against what actually reached collect.Result.Assets — catching a
	// collector goroutine that declares a scope complete and then panics
	// before its assets are appended — at the scope it actually concerns,
	// rather than treating every scope in the connector as suspect.
	// Several accounts claimed the scope, or one account did and the stored
	// rows are several accounts': the population is read per region and type,
	// so an account whose listing failed this sweep would read as deleted.
	if in.Accounts > 1 || (in.AccountScoped && in.Population.Accounts > 1) {
		return refuse(RefusalAccountsShareScope)
	}
	if !in.EdgeHealthKnown {
		return refuse(RefusalEdgeHealthUnknown)
	}
	if len(in.TruncatedEdgeTypes) > 0 {
		return refuse(RefusalEdgeTruncated)
	}
	// Consecutive-sweep confirmation. Both halves are required: the scope must
	// have completed before, far enough back, AND the candidates must have been
	// absent that whole time. Either alone is a single observation.
	if in.PrevCompleteAt.IsZero() || in.Now.Sub(in.PrevCompleteAt) < ConfirmWindow {
		return refuse(RefusalUnconfirmed)
	}
	if in.Population.Stored < MinScopePopulation {
		return refuse(RefusalTooSmall)
	}
	// Enumeration shrink, before the candidate tests: a listing that returned
	// half of what this scope has recently held is not evidence about anything,
	// however few candidates it happens to produce.
	if v.HighWater > 0 && float64(in.Enumerated) < EnumerationShrinkFraction*float64(v.HighWater) {
		return refuse(RefusalEnumerationShrank)
	}
	confirmed := in.Population.Confirmed
	if confirmed <= 0 {
		return v // nothing to forget, and nothing refused
	}
	if float64(confirmed) > RelativeRefusalFraction*float64(in.Population.Stored) {
		return refuse(RefusalRelativeCap)
	}
	if confirmed > MaxForgetPerSweep {
		return refuse(RefusalAbsoluteCap)
	}
	v.Forgettable = confirmed
	return v
}

// nextHighWater returns the enumerated high-water to carry forward. It rises
// immediately and falls only after HighWaterTTL, so a scope that genuinely
// shrank stops being refused by its own history within a week while a scope
// that momentarily under-enumerates does not lower the bar it is judged by.
func nextHighWater(in Input) (int, time.Time) {
	switch {
	case in.Enumerated >= in.HighWater:
		return in.Enumerated, in.Now
	case in.HighWaterAt.IsZero(), in.Now.Sub(in.HighWaterAt) > HighWaterTTL:
		return in.Enumerated, in.Now
	default:
		return in.HighWater, in.HighWaterAt
	}
}

// nextConfirmAnchor computes the confirm-window anchor to persist for the NEXT
// sweep's Input.PrevCompleteAt.
//
// The anchor must not be the PREVIOUS sweep's own completion time: sliding
// forward every cycle, that is NEVER more than one sync interval old, so under
// the designed sync cadence (tens of minutes) against a 2-hour window
// `Now - PrevCompleteAt < ConfirmWindow` would hold on every evaluation after
// the first and RefusalUnconfirmed would never clear.
//
// The anchor is instead STICKY: it stays fixed across many sweeps — each one
// correctly still refusing on RefusalUnconfirmed, because not enough real time has
// passed — until it has aged past ConfirmWindow, at which point Decide finally
// evaluates the population checks and this function rolls the anchor forward to
// start a fresh confirmation window. Rolling forward on every sweep regardless
// would never let the window elapse at all; rolling it forward only
// when it matures is what makes "the scope must have completed before, far enough
// back" (Decide's own comment) an achievable condition rather than a permanent
// refusal.
func nextConfirmAnchor(in Input) time.Time {
	switch {
	case in.PrevCompleteAt.IsZero():
		// First completion ever recorded for this scope: seed the anchor at
		// this sweep. The confirm-window check still refuses THIS evaluation
		// (Now - Now < ConfirmWindow), correctly — one listing is one API call.
		return in.Now
	case in.Now.Sub(in.PrevCompleteAt) >= ConfirmWindow:
		// The anchor just matured and was consumed by this decision (whichever
		// way it went) — start a fresh window from here.
		return in.Now
	default:
		// Not yet matured: keep the same anchor so the window keeps accumulating
		// real elapsed time instead of resetting on every sweep.
		return in.PrevCompleteAt
	}
}
