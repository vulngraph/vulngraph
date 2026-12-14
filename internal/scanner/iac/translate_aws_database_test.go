package iac

import (
	"strings"
	"testing"
)

const rdsSecure = `
resource "aws_db_instance" "db" {
  identifier                          = "prod"
  engine                              = "postgres"
  username                            = "app_owner"
  port                                = 6543
  storage_encrypted                   = true
  deletion_protection                 = true
  multi_az                            = true
  iam_database_authentication_enabled = true
  copy_tags_to_snapshot               = true
  backup_retention_period             = 14
  monitoring_interval                 = 60
  enabled_cloudwatch_logs_exports     = ["postgresql", "upgrade"]
}
`

const rdsDefaults = `
resource "aws_db_instance" "db" {
  identifier = "prod"
  engine     = "mysql"
  username   = "admin"
  backup_retention_period = 0
  auto_minor_version_upgrade = false
}
`

const rdsReplica = `
resource "aws_db_instance" "db" {
  replicate_source_db = aws_db_instance.primary.identifier
  publicly_accessible = true
}
`

func TestPosture_RDSInstance(t *testing.T) {
	const db = "aws_db_instance.db"
	runPostureCases(t, []postureCase{
		{"encrypted", rdsSecure, db, "aws-rds-not-encrypted", OutcomeClean},
		{"unencrypted by default", rdsDefaults, db, "aws-rds-not-encrypted", OutcomeViolates},
		{"replica inherits encryption", rdsReplica, db, "aws-rds-not-encrypted", OutcomeUnknown},
		{"private by default", rdsDefaults, db, "aws-rds-publicly-accessible", OutcomeClean},
		{"publicly accessible", rdsReplica, db, "aws-rds-publicly-accessible", OutcomeViolates},
		{"backups kept", rdsSecure, db, "aws-rds-no-backup", OutcomeClean},
		{"backups off", rdsDefaults, db, "aws-rds-no-backup", OutcomeViolates},
		{"deletion protected", rdsSecure, db, "aws-rds-no-deletion-protection", OutcomeClean},
		{"no deletion protection", rdsDefaults, db, "aws-rds-no-deletion-protection", OutcomeViolates},
		{"multi-az", rdsSecure, db, "aws-rds-no-multi-az", OutcomeClean},
		{"single az", rdsDefaults, db, "aws-rds-no-multi-az", OutcomeViolates},
		{"enhanced monitoring", rdsSecure, db, "aws-rds-no-enhanced-monitoring", OutcomeClean},
		{"no enhanced monitoring", rdsDefaults, db, "aws-rds-no-enhanced-monitoring", OutcomeViolates},
		{"log exports", rdsSecure, db, "aws-rds-no-log-exports", OutcomeClean},
		{"no log exports", rdsDefaults, db, "aws-rds-no-log-exports", OutcomeViolates},
		{"iam auth", rdsSecure, db, "aws-rds-no-iam-auth", OutcomeClean},
		{"no iam auth", rdsDefaults, db, "aws-rds-no-iam-auth", OutcomeViolates},
		{"auto minor upgrade default", rdsSecure, db, "aws-rds-auto-minor-upgrade-disabled", OutcomeClean},
		{"auto minor upgrade off", rdsDefaults, db, "aws-rds-auto-minor-upgrade-disabled", OutcomeViolates},
		{"copy tags", rdsSecure, db, "aws-rds-no-copy-tags-to-snapshot", OutcomeClean},
		{"no copy tags", rdsDefaults, db, "aws-rds-no-copy-tags-to-snapshot", OutcomeViolates},
		{"custom port", rdsSecure, db, "aws-rds-engine-default-port", OutcomeClean},
		{"engine default port", rdsDefaults, db, "aws-rds-engine-default-port", OutcomeViolates},
		{"named master user", rdsSecure, db, "aws-rds-default-master-username", OutcomeClean},
		{"default master user", rdsDefaults, db, "aws-rds-default-master-username", OutcomeViolates},
		{"subnet placement is the account's", rdsSecure, db, "aws-rds-public-subnet-igw", OutcomeUnknown},
		{"tls parameter is the parameter group's", rdsSecure, db, "aws-rds-postgres-tls-not-enforced", OutcomeUnknown},
	})
}

const auroraSecure = `
resource "aws_rds_cluster" "c" {
  cluster_identifier                  = "aurora"
  engine                              = "aurora-postgresql"
  master_username                     = "app_owner"
  port                                = 6543
  storage_encrypted                   = true
  deletion_protection                 = true
  iam_database_authentication_enabled = true
  copy_tags_to_snapshot               = true
  backup_retention_period             = 14
  enabled_cloudwatch_logs_exports     = ["postgresql"]
}
`

const auroraDefaults = `
resource "aws_rds_cluster" "c" {
  cluster_identifier = "aurora"
  engine             = "aurora-mysql"
  master_username    = "admin"
}
resource "aws_rds_cluster_instance" "i" {
  count              = 2
  cluster_identifier = aws_rds_cluster.c.id
}
`

const auroraGlobal = `
resource "aws_rds_cluster" "c" {
  engine                    = "aurora-mysql"
  global_cluster_identifier = aws_rds_global_cluster.g.id
}
`

func TestPosture_RDSCluster(t *testing.T) {
	const c = "aws_rds_cluster.c"
	for _, count := range []string{"-1", "9223372036854775807"} {
		tf := strings.Replace(auroraDefaults, "= 2", "= "+count, 1) + `
resource "aws_rds_cluster_instance" "another" {
 cluster_identifier = aws_rds_cluster.c.id
}`
		a := awsNetDeclared(t, tf, c)
		if _, ok := a.Metadata["member_count"]; ok {
			t.Fatalf("invalid aggregate for count %s", count)
		}
	}
	runPostureCases(t, []postureCase{
		{"encrypted", auroraSecure, c, "aws-rds-cluster-not-encrypted", OutcomeClean},
		{"provisioned default unencrypted", auroraDefaults, c, "aws-rds-cluster-not-encrypted", OutcomeViolates},
		{"global member inherits encryption", auroraGlobal, c, "aws-rds-cluster-not-encrypted", OutcomeUnknown},
		{"deletion protected", auroraSecure, c, "aws-rds-cluster-no-deletion-protection", OutcomeClean},
		{"no deletion protection", auroraDefaults, c, "aws-rds-cluster-no-deletion-protection", OutcomeViolates},
		{"iam auth", auroraSecure, c, "aws-rds-cluster-no-iam-auth", OutcomeClean},
		{"no iam auth", auroraDefaults, c, "aws-rds-cluster-no-iam-auth", OutcomeViolates},
		{"copy tags", auroraSecure, c, "aws-rds-cluster-no-copy-tags-to-snapshot", OutcomeClean},
		{"no copy tags", auroraDefaults, c, "aws-rds-cluster-no-copy-tags-to-snapshot", OutcomeViolates},
		{"backup retention", auroraSecure, c, "aws-rds-cluster-short-backup-retention", OutcomeClean},
		{"default one-day retention", auroraDefaults, c, "aws-rds-cluster-short-backup-retention", OutcomeViolates},
		{"custom port", auroraSecure, c, "aws-rds-cluster-default-port", OutcomeClean},
		{"default port", auroraDefaults, c, "aws-rds-cluster-default-port", OutcomeViolates},
		{"named master user", auroraSecure, c, "aws-rds-cluster-default-master-username", OutcomeClean},
		{"default master user", auroraDefaults, c, "aws-rds-cluster-default-master-username", OutcomeViolates},
		{"postgres log export", auroraSecure, c, "aws-rds-aurora-postgresql-no-log-export", OutcomeClean},
		{"backtracking off", auroraDefaults, c, "aws-rds-cluster-no-backtracking", OutcomeViolates},
		{"backtracking not for postgres", auroraSecure, c, "aws-rds-cluster-no-backtracking", OutcomeClean},
		{"multi-az is where instances land", auroraDefaults, c, "aws-rds-cluster-single-az", OutcomeUnknown},
	})
}

const cacheGroupSecure = `
resource "aws_elasticache_replication_group" "g" {
  replication_group_id       = "cache"
  engine                     = "redis"
  engine_version             = "7.1"
  automatic_failover_enabled = true
  at_rest_encryption_enabled = true
  transit_encryption_enabled = true
  auth_token                 = var.token
  snapshot_retention_limit   = 7
  subnet_group_name          = "private"
}
`

const cacheGroupDefaults = `
resource "aws_elasticache_replication_group" "g" {
  replication_group_id       = "cache"
  engine_version             = "5.0.6"
  auto_minor_version_upgrade = false
}
`

func TestPosture_ElastiCache(t *testing.T) {
	const g = "aws_elasticache_replication_group.g"
	runPostureCases(t, []postureCase{
		{"failover", cacheGroupSecure, g, "aws-elasticache-replication-group-no-auto-failover", OutcomeClean},
		{"no failover", cacheGroupDefaults, g, "aws-elasticache-replication-group-no-auto-failover", OutcomeViolates},
		{"at rest", cacheGroupSecure, g, "aws-elasticache-replication-group-not-encrypted-at-rest", OutcomeClean},
		{"redis default not at rest", cacheGroupDefaults, g, "aws-elasticache-replication-group-not-encrypted-at-rest", OutcomeViolates},
		{"in transit", cacheGroupSecure, g, "aws-elasticache-replication-group-not-encrypted-in-transit", OutcomeClean},
		{"not in transit", cacheGroupDefaults, g, "aws-elasticache-replication-group-not-encrypted-in-transit", OutcomeViolates},
		{"backups", cacheGroupSecure, g, "aws-elasticache-replication-group-no-backup", OutcomeClean},
		{"no backups", cacheGroupDefaults, g, "aws-elasticache-replication-group-no-backup", OutcomeViolates},
		{"private subnet group", cacheGroupSecure, g, "aws-elasticache-replication-group-default-subnet-group", OutcomeClean},
		{"default subnet group", cacheGroupDefaults, g, "aws-elasticache-replication-group-default-subnet-group", OutcomeViolates},
		{"auto minor upgrade", cacheGroupSecure, g, "aws-elasticache-replication-group-auto-minor-upgrade-disabled", OutcomeClean},
		{"auto minor upgrade off", cacheGroupDefaults, g, "aws-elasticache-replication-group-auto-minor-upgrade-disabled", OutcomeViolates},
		{"auth token", cacheGroupSecure, g, "aws-elasticache-replication-group-redis-no-auth", OutcomeClean},
		{"no auth on redis 5", cacheGroupDefaults, g, "aws-elasticache-replication-group-redis-no-auth", OutcomeViolates},
		{"version unresolved", `resource "aws_elasticache_replication_group" "g" { engine_version = var.v }`, g,
			"aws-elasticache-replication-group-redis-no-auth", OutcomeUnknown},
	})
	const n = "aws_elasticache_cluster.n"
	runPostureCases(t, []postureCase{
		{"node backups", `resource "aws_elasticache_cluster" "n" {
  engine = "redis"
  snapshot_retention_limit = 3
}`, n, "aws-elasticache-cluster-no-backup", OutcomeClean},
		{"node no backups", `resource "aws_elasticache_cluster" "n" { engine = "redis" }`, n, "aws-elasticache-cluster-no-backup", OutcomeViolates},
		{"node default subnet group", `resource "aws_elasticache_cluster" "n" { engine = "memcached" }`, n, "aws-elasticache-cluster-default-subnet-group", OutcomeViolates},
		{"node auto minor upgrade", `resource "aws_elasticache_cluster" "n" { engine = "redis" }`, n, "aws-elasticache-cluster-auto-minor-upgrade-disabled", OutcomeClean},
		{"node group unresolved", `resource "aws_elasticache_cluster" "n" { replication_group_id = var.g }`, n, "aws-elasticache-cluster-no-backup", OutcomeUnknown},
	})
}
