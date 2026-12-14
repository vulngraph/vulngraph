package iac

import (
	"math"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// awsDatabaseTranslators: RDS (internal/collect/aws/rds.go, rds_clusters.go)
// and ElastiCache (elasticache.go).
var awsDatabaseTranslators = map[string]translator{
	"aws_db_instance":                   {provider: asset.ProviderAWS, assetType: "rds_instance", build: rdsInstance},
	"aws_rds_cluster":                   {provider: asset.ProviderAWS, assetType: "rds_cluster", build: rdsCluster},
	"aws_elasticache_replication_group": {provider: asset.ProviderAWS, assetType: "elasticache_replication_group", build: elastiCacheReplicationGroup},
	"aws_elasticache_cluster":           {provider: asset.ProviderAWS, assetType: "elasticache_cluster", build: elastiCacheCluster},
}

// awsDataEnginePort is the listener port AWS gives each engine family when
// the configuration names none.
func awsDataEnginePort(engine string) string {
	switch {
	case engine == "mysql", engine == "mariadb", engine == "aurora", engine == "aurora-mysql":
		return "3306"
	case engine == "postgres", engine == "aurora-postgresql":
		return "5432"
	case strings.HasPrefix(engine, "oracle"):
		return "1521"
	case strings.HasPrefix(engine, "sqlserver"):
		return "1433"
	}
	return ""
}

// awsDataBoolDefaults is a table of attribute → collector key with the value
// AWS applies when the attribute is unset.
type awsDataBoolDefault struct {
	attr, key string
	def       bool
}

func (m meta) awsDataBools(b Body, table []awsDataBoolDefault) {
	for _, d := range table {
		v, ok := b.Bool(d.attr, d.def)
		m.boolean(d.key, v, ok)
	}
}

// rdsInstanceDefaults are the aws_db_instance attributes whose unset value is
// the provider's documented default, which is also CreateDBInstance's:
// publicly_accessible, deletion_protection and copy_tags_to_snapshot default
// to false, auto_minor_version_upgrade to true, and Multi-AZ and IAM database
// authentication are off unless asked for.
var rdsInstanceDefaults = []awsDataBoolDefault{
	{"publicly_accessible", "publicly_accessible", false},
	{"deletion_protection", "deletion_protection", false},
	{"multi_az", "multi_az", false},
	{"iam_database_authentication_enabled", "iam_auth_enabled", false},
	{"auto_minor_version_upgrade", "auto_minor_version_upgrade", true},
	{"copy_tags_to_snapshot", "copy_tags_to_snapshot", false},
}

// rdsInstance projects an aws_db_instance. A replica (replicate_source_db) or
// a snapshot restore (snapshot_identifier, restore_to_point_in_time) inherits
// its engine, encryption and master user from the source, so those are left
// to the source. The parameter-group TLS settings, the subnet placement
// (in_public_subnet) and whether the engine version is still offered are
// facts of the account, not the declaration.
func rdsInstance(r Resource, _ *Index) (translation, bool) {
	m := meta{}
	m.awsDataBools(r.Body, rdsInstanceDefaults)
	_, snap := r.Get("snapshot_identifier")
	pitr, _ := r.BlocksOf("restore_to_point_in_time")
	source, sourcePresence := r.Get("replicate_source_db")
	inherits := snap != Unset || len(pitr) > 0 || r.Dynamic["restore_to_point_in_time"] || sourcePresence != Unset

	// Membership is written empty for a standalone instance: an
	// aws_db_instance is never a cluster member (that is aws_rds_cluster_instance).
	m["db_cluster_id"] = ""
	switch sourcePresence {
	case Unset:
		m["read_replica_source"] = ""
	case Known:
		if source.Kind == "string" {
			m["read_replica_source"] = source.Str
		}
	}

	if !inherits {
		enc, ok := r.Bool("storage_encrypted", false)
		m.boolean("storage_encrypted", enc, ok)
	}
	engine, engineOK := r.Str("engine", "", false)
	if engineOK {
		m["engine"] = engine
		if port, ok := r.Str("port", awsDataEnginePort(engine), awsDataEnginePort(engine) != ""); ok {
			m["port"] = port
		}
	}
	if user, ok := r.Str("username", "", false); ok {
		m["master_username"] = user
	}
	if v, ok := r.Str("engine_version", "", false); ok {
		m["engine_version"] = v
	}
	// backup_retention_period has no default the provider documents for an
	// instance, so an unset period is unknown.
	if n, ok := r.Num("backup_retention_period", 0, false); ok {
		m.num("backup_retention", n, true)
	}
	if n, ok := r.Num("monitoring_interval", 0, true); ok {
		m.num("monitoring_interval", n, true)
	}
	if exports, ok := awsDataStringList(r.Body, "enabled_cloudwatch_logs_exports"); ok {
		m["log_exports"] = strings.Join(exports, ",")
	}
	if pa, ok := r.Bool("publicly_accessible", false); ok && pa {
		m["public_access"] = asset.PublicAccessPossible
	}
	return translation{Meta: m, Name: name(r, "identifier"), Tags: knownTags(r)}, true
}

// awsDataStringList reads a list-of-strings attribute; unset is an empty list.
func awsDataStringList(b Body, attr string) ([]string, bool) {
	v, p := b.Get(attr)
	switch p {
	case Unset:
		return nil, true
	case Known:
		if v.Kind == "list" && len(v.List) == len(v.Items) {
			return v.List, true
		}
	}
	return nil, false
}

// rdsCluster projects an aws_rds_cluster. Documented provider defaults:
// deletion_protection and copy_tags_to_snapshot false, IAM authentication
// off, backup_retention_period 1, engine_mode "provisioned", backtrack_window
// 0, and storage_encrypted false for a provisioned cluster and true for
// serverless. A cluster restored from a snapshot or replicating another, or
// a member of a global cluster, takes its encryption from that source.
// multi_az is where the instances landed, and auto_minor_version_upgrade is
// written by AWS per member, so neither is declared here.
func rdsCluster(r Resource, ix *Index) (translation, bool) {
	m := meta{}
	engine, engineOK := r.Str("engine", "", false)
	if !engineOK {
		return translation{Meta: m, Name: name(r, "cluster_identifier"), Tags: knownTags(r)}, true
	}
	switch engine {
	case "docdb", "neptune":
		return translation{}, false
	}
	m["engine"] = engine
	mode, modeOK := r.Str("engine_mode", "provisioned", true)
	m.str("engine_mode", mode, modeOK)

	_, snap := r.Get("snapshot_identifier")
	_, repl := r.Get("replication_source_identifier")
	global, globalPresence := r.Get("global_cluster_identifier")
	pitr, _ := r.BlocksOf("restore_to_point_in_time")
	inherits := snap != Unset || repl != Unset || globalPresence != Unset || len(pitr) > 0 || r.Dynamic["restore_to_point_in_time"]
	if !inherits && modeOK {
		enc, ok := r.Bool("storage_encrypted", mode == "serverless")
		m.boolean("storage_encrypted", enc, ok)
	} else if enc, ok := r.BoolNoDefault("storage_encrypted"); ok && enc {
		m.boolean("storage_encrypted", true, true)
	}
	m.awsDataBools(r.Body, []awsDataBoolDefault{
		{"deletion_protection", "deletion_protection", false},
		{"iam_database_authentication_enabled", "iam_auth_enabled", false},
		{"copy_tags_to_snapshot", "copy_tags_to_snapshot", false},
	})
	if v, ok := r.BoolNoDefault("auto_minor_version_upgrade"); ok {
		m.boolean("auto_minor_version_upgrade", v, true)
	}
	if n, ok := r.Num("backup_retention_period", 1, true); ok {
		m.num("backup_retention", n, true)
	}
	if port, ok := r.Str("port", awsDataEnginePort(engine), awsDataEnginePort(engine) != ""); ok {
		m["port"] = port
	}
	if user, ok := r.Str("master_username", "", false); ok {
		m["master_username"] = user
	}
	if v, ok := r.Str("engine_version", "", false); ok {
		m["engine_version"] = v
	}
	// global_cluster_id is written only for a global member: its absence
	// says "not global", so an unresolved identifier leaves the keys that
	// depend on it out.
	if globalPresence == Known && global.Kind == "string" && global.Str != "" {
		m["global_cluster_id"] = global.Str
	}
	if engine == "aurora-mysql" && globalPresence != Unresolved {
		if n, ok := r.Num("backtrack_window", 0, true); ok {
			m.num("backtrack_window", n, true)
		}
	}
	if exports, ok := awsDataStringList(r.Body, "enabled_cloudwatch_logs_exports"); ok {
		m["log_exports"] = strings.Join(exports, ",")
	}
	if n, ok := rdsClusterMembers(r, ix); ok {
		m["member_count"] = strconv.FormatInt(n, 10)
	}
	t := translation{Meta: m, Name: name(r, "cluster_identifier"), Tags: knownTags(r)}
	if globalPresence == Unresolved {
		t.UnknownChecks = []string{"aws-rds-cluster-no-backtracking"}
	}
	return t, true
}

// rdsClusterMembers counts the aws_rds_cluster_instance resources declared
// into the cluster, each times its count.
func rdsClusterMembers(r Resource, ix *Index) (int64, bool) {
	members, uncertain := ix.Attached(r, "aws_rds_cluster_instance", "cluster_identifier", "cluster_identifier")
	if uncertain {
		return 0, false
	}
	var n int64
	for _, mem := range members {
		if _, p := mem.Get("for_each"); p != Unset {
			return 0, false
		}
		c, ok := mem.Num("count", 1, true)
		if !ok || c < 0 || c > math.MaxInt-n {
			return 0, false
		}
		n += c
	}
	return n, true
}

// elastiCacheGroupEncryptionDefault is at_rest_encryption_enabled when unset:
// off for Redis OSS, on for Valkey.
func elastiCacheGroupEncryptionDefault(engine string) bool { return engine == "valkey" }

// elastiCacheReplicationGroup projects an aws_elasticache_replication_group
// with the provider's defaults: engine "redis", automatic failover and
// in-transit encryption off, auto minor upgrades on, no snapshots, and the
// "default" subnet group. An auth_token, whatever its value, turns AUTH on.
func elastiCacheReplicationGroup(r Resource, _ *Index) (translation, bool) {
	m := meta{}
	engine, engineOK := r.Str("engine", "redis", true)
	m.str("engine", engine, engineOK)
	if failover, ok := r.Bool("automatic_failover_enabled", false); ok {
		m["automatic_failover"] = "disabled"
		if failover {
			m["automatic_failover"] = "enabled"
		}
	}
	if engineOK {
		enc, ok := r.Bool("at_rest_encryption_enabled", elastiCacheGroupEncryptionDefault(engine))
		m.boolean("at_rest_encryption_enabled", enc, ok)
	}
	m.awsDataBools(r.Body, []awsDataBoolDefault{
		{"transit_encryption_enabled", "transit_encryption_enabled", false},
		{"auto_minor_version_upgrade", "auto_minor_version_upgrade", true},
	})
	_, token := r.Get("auth_token")
	m.boolean("auth_token_enabled", token != Unset, true)
	if n, ok := r.Num("snapshot_retention_limit", 0, true); ok {
		m.num("snapshot_retention_limit", n, true)
	}
	if v, ok := r.Str("engine_version", "", false); ok {
		m["engine_version"] = v
	}
	if g, ok := r.Str("subnet_group_name", "default", true); ok {
		m["cache_subnet_group"] = g
	}
	return translation{Meta: m, Name: name(r, "replication_group_id"), Tags: knownTags(r)}, true
}

// elastiCacheCluster projects an aws_elasticache_cluster node. A node joined
// to a replication group takes its engine and settings from the group.
func elastiCacheCluster(r Resource, _ *Index) (translation, bool) {
	m := meta{}
	group, p := r.Get("replication_group_id")
	switch p {
	case Unset:
		m["replication_group_id"] = ""
	case Known:
		m.str("replication_group_id", group.Str, group.Kind == "string")
		return translation{Meta: m, Name: name(r, "cluster_id"), Tags: knownTags(r)}, true
	default:
		return translation{Meta: m, Name: name(r, "cluster_id"), Tags: knownTags(r)}, true
	}
	if engine, ok := r.Str("engine", "", false); ok {
		m["engine"] = engine
	}
	if v, ok := r.Str("engine_version", "", false); ok {
		m["engine_version"] = v
	}
	if v, ok := r.Bool("auto_minor_version_upgrade", true); ok {
		m.boolean("auto_minor_version_upgrade", v, true)
	}
	if n, ok := r.Num("snapshot_retention_limit", 0, true); ok {
		m.num("snapshot_retention_limit", n, true)
	}
	if g, ok := r.Str("subnet_group_name", "default", true); ok {
		m["cache_subnet_group"] = g
	}
	return translation{Meta: m, Name: name(r, "cluster_id"), Tags: knownTags(r)}, true
}
