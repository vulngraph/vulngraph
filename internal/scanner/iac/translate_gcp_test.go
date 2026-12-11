package iac

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPosture_GCSBucket(t *testing.T) {
	const b = "google_storage_bucket.b"
	hardened := `resource "google_storage_bucket" "b" {
  name                        = "b"
  public_access_prevention    = "enforced"
  uniform_bucket_level_access = true
  versioning {
    enabled = true
  }
  logging {
    log_bucket = "logs"
  }
}`
	bare := `resource "google_storage_bucket" "b" { name = "b" }`
	runPostureCases(t, []postureCase{
		{"versioning off by default", bare, b, "gcp-gcs-versioning-disabled", OutcomeViolates},
		{"versioning on", hardened, b, "gcp-gcs-versioning-disabled", OutcomeClean},
		{"versioning unknown", `resource "google_storage_bucket" "b" {
  versioning {
    enabled = var.v
  }
}`, b, "gcp-gcs-versioning-disabled", OutcomeUnknown},
		{"no usage logging", bare, b, "gcp-gcs-logging-disabled", OutcomeViolates},
		{"usage logging", hardened, b, "gcp-gcs-logging-disabled", OutcomeClean},
		{"uniform access off", `resource "google_storage_bucket" "b" { uniform_bucket_level_access = false }`, b, "gcp-gcs-uniform-access-disabled", OutcomeViolates},
		{"uniform access on", hardened, b, "gcp-gcs-uniform-access-disabled", OutcomeClean},
		{"uniform access unset can be forced by org policy", bare, b, "gcp-gcs-uniform-access-disabled", OutcomeUnknown},
		{"prevention enforced: not public", hardened, b, "gcp-gcs-public-bucket", OutcomeClean},
		{"prevention enforced: prevented", hardened, b, "gcp-gcs-public-access-not-prevented", OutcomeClean},
		{"inherited prevention defers to org policy", bare, b, "gcp-gcs-public-bucket", OutcomeUnknown},
		{"inherited prevention is not known effective", bare, b, "gcp-gcs-public-access-not-prevented", OutcomeUnknown},
	})
}

func TestPosture_GCPFirewall(t *testing.T) {
	const fw = "google_compute_firewall.ssh"
	ssh := `resource "google_compute_firewall" "ssh" {
  network = "default"
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
  source_ranges = ["0.0.0.0/0"]
}`
	runPostureCases(t, []postureCase{
		{"ssh open to the world", ssh, fw, "gcp-firewall-ssh-open-internet", OutcomeViolates},
		{"no source ranges defaults to the world", `resource "google_compute_firewall" "ssh" {
  network = "default"
  allow {
    protocol = "tcp"
    ports    = ["3389"]
  }
}`, fw, "gcp-firewall-rdp-open-internet", OutcomeViolates},
		{"all ports", `resource "google_compute_firewall" "ssh" {
  network = "default"
  allow { protocol = "all" }
  source_ranges = ["::/0"]
}`, fw, "gcp-firewall-all-ports-open-internet", OutcomeViolates},
		{"other open port", `resource "google_compute_firewall" "ssh" {
  network = "default"
  allow {
    protocol = "tcp"
    ports    = ["8080"]
  }
  source_ranges = ["0.0.0.0/0"]
}`, fw, "gcp-firewall-open-ingress", OutcomeViolates},
		{"scoped source is clean", `resource "google_compute_firewall" "ssh" {
  network = "default"
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
  source_ranges = ["10.0.0.0/8"]
}`, fw, "gcp-firewall-ssh-open-internet", OutcomeClean},
		{"disabled rule is clean", `resource "google_compute_firewall" "ssh" {
  network  = "default"
  disabled = true
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
  source_ranges = ["0.0.0.0/0"]
}`, fw, "gcp-firewall-open-ingress", OutcomeClean},
		{"a declared higher-precedence deny shadows it", ssh + `
resource "google_compute_firewall" "deny" {
  network  = "default"
  priority = 100
  deny {
    protocol = "tcp"
    ports    = ["22"]
  }
  source_ranges = ["0.0.0.0/0"]
}`, fw, "gcp-firewall-ssh-open-internet", OutcomeClean},
		{"a deny on another network does not", ssh + `
resource "google_compute_firewall" "deny" {
  network  = "other"
  priority = 100
  deny { protocol = "all" }
  source_ranges = ["0.0.0.0/0"]
}`, fw, "gcp-firewall-ssh-open-internet", OutcomeViolates},
		{"unknown source ranges", `resource "google_compute_firewall" "ssh" {
  network = "default"
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
  source_ranges = var.ranges
}`, fw, "gcp-firewall-ssh-open-internet", OutcomeUnknown},
		{"dynamic allow", `resource "google_compute_firewall" "ssh" {
  network = "default"
  dynamic "allow" {
    for_each = var.rules
    content { protocol = "tcp" }
  }
  source_ranges = ["0.0.0.0/0"]
}`, fw, "gcp-firewall-all-ports-open-internet", OutcomeUnknown},
	})
}

func TestPosture_CloudSQL(t *testing.T) {
	const db = "google_sql_database_instance.db"
	pg := func(settings string) string {
		return `resource "google_sql_database_instance" "db" {
  database_version = "POSTGRES_15"
  settings {
    tier = "db-f1-micro"
` + settings + `
  }
}`
	}
	hardened := pg(`    deletion_protection_enabled = true
    ip_configuration {
      ipv4_enabled = false
      ssl_mode     = "ENCRYPTED_ONLY"
    }
    backup_configuration {
      enabled = true
    }
    database_flags {
      name  = "log_connections"
      value = "On"
    }
    database_flags {
      name  = "cloudsql.enable_pgaudit"
      value = "on"
    }`)
	runPostureCases(t, []postureCase{
		{"public by default", pg(""), db, "gcp-cloudsql-public-ip", OutcomeViolates},
		{"private", hardened, db, "gcp-cloudsql-public-ip", OutcomeClean},
		{"world authorized network", pg(`    ip_configuration {
      authorized_networks {
        value = "0.0.0.0/0"
      }
    }`), db, "gcp-cloudsql-open-authorized-network", OutcomeViolates},
		{"unknown ipv4", pg(`    ip_configuration {
      ipv4_enabled = var.public
    }`), db, "gcp-cloudsql-public-ip", OutcomeUnknown},
		{"tls not required by default", pg(""), db, "gcp-cloudsql-no-ssl", OutcomeViolates},
		{"encrypted only", hardened, db, "gcp-cloudsql-no-ssl", OutcomeClean},
		{"no backups by default", pg(""), db, "gcp-cloudsql-no-backup", OutcomeViolates},
		{"backups", hardened, db, "gcp-cloudsql-no-backup", OutcomeClean},
		{"no deletion protection by default", pg(""), db, "gcp-cloudsql-no-deletion-protection", OutcomeViolates},
		{"deletion protection", hardened, db, "gcp-cloudsql-no-deletion-protection", OutcomeClean},
		{"flag at engine default", pg(""), db, "gcp-cloudsql-postgres-log-connections", OutcomeViolates},
		{"flag set (case-folded like the collector)", hardened, db, "gcp-cloudsql-postgres-log-connections", OutcomeClean},
		{"pgaudit on", hardened, db, "gcp-cloudsql-postgres-pgaudit-disabled", OutcomeClean},
		{"flag value unknown", pg(`    database_flags {
      name  = "log_connections"
      value = var.v
    }`), db, "gcp-cloudsql-postgres-log-connections", OutcomeUnknown},
		{"engine unknown", `resource "google_sql_database_instance" "db" {
  database_version = var.version
  settings { tier = "t" }
}`, db, "gcp-cloudsql-postgres-log-connections", OutcomeUnknown},
	})
}

func TestPosture_GCEInstance(t *testing.T) {
	const vm = "google_compute_instance.vm"
	vmWith := func(body string) string {
		return `resource "google_compute_instance" "vm" {
  network_interface {
    network = "default"
  }
` + body + `
}`
	}
	runPostureCases(t, []postureCase{
		{"external ip", `resource "google_compute_instance" "vm" {
  network_interface {
    network = "default"
    access_config {}
  }
}`, vm, "gcp-gce-public-ip", OutcomeViolates},
		{"no access config", vmWith(""), vm, "gcp-gce-public-ip", OutcomeClean},
		{"dynamic access config", `resource "google_compute_instance" "vm" {
  network_interface {
    network = "default"
    dynamic "access_config" {
      for_each = var.nat
      content {}
    }
  }
}`, vm, "gcp-gce-public-ip", OutcomeUnknown},
		{"ip forwarding", vmWith("  can_ip_forward = true"), vm, "gcp-gce-ip-forwarding", OutcomeViolates},
		{"no ip forwarding", vmWith(""), vm, "gcp-gce-ip-forwarding", OutcomeClean},
		{"not confidential", vmWith(""), vm, "gcp-gce-confidential-compute-disabled", OutcomeViolates},
		{"confidential", vmWith(`  confidential_instance_config {
    enable_confidential_compute = true
  }`), vm, "gcp-gce-confidential-compute-disabled", OutcomeClean},
		{"os login off on the instance", vmWith(`  metadata = { enable-oslogin = "FALSE" }`), vm, "gcp-gce-no-oslogin", OutcomeViolates},
		{"os login on", vmWith(`  metadata = { enable-oslogin = "TRUE" }`), vm, "gcp-gce-no-oslogin", OutcomeClean},
		{"os login inherited from the project", vmWith(""), vm, "gcp-gce-no-oslogin", OutcomeUnknown},
		{"serial port", vmWith(`  metadata = { serial-port-enable = "1" }`), vm, "gcp-gce-serial-port-enabled", OutcomeViolates},
		{"vtpm off", vmWith(`  shielded_instance_config {
    enable_vtpm = false
  }`), vm, "gcp-gce-shielded-vm-disabled", OutcomeViolates},
		{"shielded defaults", vmWith(`  shielded_instance_config {}`), vm, "gcp-gce-shielded-vm-disabled", OutcomeClean},
		{"shielded config depends on the image", vmWith(""), vm, "gcp-gce-shielded-vm-disabled", OutcomeUnknown},
		{"named default account with full scope", vmWith(`  service_account {
    email  = "123-compute@developer.gserviceaccount.com"
    scopes = ["cloud-platform"]
  }`), vm, "gcp-gce-default-sa-full-scope", OutcomeViolates},
		{"dedicated account", vmWith(`  service_account {
    email  = "app@p.iam.gserviceaccount.com"
    scopes = ["cloud-platform"]
  }`), vm, "gcp-gce-default-sa", OutcomeClean},
		{"unset email is the default account, address unknown", vmWith(`  service_account {
    scopes = ["cloud-platform"]
  }`), vm, "gcp-gce-default-sa", OutcomeUnknown},
	})
}

func TestPosture_GKECluster(t *testing.T) {
	const c = "google_container_cluster.gke"
	hardened := `resource "google_container_cluster" "gke" {
  name                     = "gke"
  remove_default_node_pool = true
  datapath_provider        = "ADVANCED_DATAPATH"
  release_channel {
    channel = "REGULAR"
  }
  workload_identity_config {
    workload_pool = "p.svc.id.goog"
  }
  authenticator_groups_config {
    security_group = "gke-security-groups@example.com"
  }
  binary_authorization {
    evaluation_mode = "PROJECT_SINGLETON_POLICY_ENFORCE"
  }
  private_cluster_config {
    enable_private_nodes    = true
    enable_private_endpoint = true
  }
  master_authorized_networks_config {
    cidr_blocks {
      cidr_block = "10.0.0.0/8"
    }
  }
  networking_mode = "VPC_NATIVE"
}
resource "google_container_node_pool" "np" {
  name    = "np"
  cluster = google_container_cluster.gke.id
  node_config {
    image_type        = "COS_CONTAINERD"
    service_account   = "nodes@p.iam.gserviceaccount.com"
    boot_disk_kms_key = "projects/p/locations/l/keyRings/r/cryptoKeys/k"
    workload_metadata_config {
      mode = "GKE_METADATA"
    }
    shielded_instance_config {
      enable_secure_boot = true
    }
  }
}`
	bare := `resource "google_container_cluster" "gke" { name = "gke" }`
	runPostureCases(t, []postureCase{
		{"public endpoint, no allowlist", bare, c, "gcp-gke-public-endpoint", OutcomeViolates},
		{"private endpoint", hardened, c, "gcp-gke-public-endpoint", OutcomeClean},
		{"allowlist unknown", `resource "google_container_cluster" "gke" {
  master_authorized_networks_config {
    dynamic "cidr_blocks" {
      for_each = var.cidrs
      content { cidr_block = cidr_blocks.value }
    }
  }
}`, c, "gcp-gke-public-endpoint", OutcomeUnknown},
		{"legacy abac off by default", bare, c, "gcp-gke-legacy-abac", OutcomeClean},
		{"legacy abac", `resource "google_container_cluster" "gke" { enable_legacy_abac = true }`, c, "gcp-gke-legacy-abac", OutcomeViolates},
		{"no workload identity", bare, c, "gcp-gke-workload-identity-disabled", OutcomeViolates},
		{"workload identity", hardened, c, "gcp-gke-workload-identity-disabled", OutcomeClean},
		{"autopilot settles nothing by default", `resource "google_container_cluster" "gke" { enable_autopilot = true }`, c, "gcp-gke-workload-identity-disabled", OutcomeUnknown},
		{"network policy off on the legacy datapath", bare, c, "gcp-gke-network-policy-disabled", OutcomeViolates},
		{"dataplane v2 enforces policy", hardened, c, "gcp-gke-network-policy-disabled", OutcomeClean},
		{"binary authorization off by default", bare, c, "gcp-gke-binary-authorization-disabled", OutcomeViolates},
		{"binary authorization enforced", hardened, c, "gcp-gke-binary-authorization-disabled", OutcomeClean},
		{"release channel enrollment default changed", bare, c, "gcp-gke-no-release-channel", OutcomeUnknown},
		{"release channel", hardened, c, "gcp-gke-no-release-channel", OutcomeClean},
		{"explicitly no channel", `resource "google_container_cluster" "gke" {
  release_channel {
    channel = "UNSPECIFIED"
  }
}`, c, "gcp-gke-no-release-channel", OutcomeViolates},
		{"logging none", `resource "google_container_cluster" "gke" { logging_service = "none" }`, c, "gcp-gke-logging-disabled", OutcomeViolates},
		{"logging default", bare, c, "gcp-gke-logging-disabled", OutcomeClean},
		{"vpc native", hardened, c, "gcp-gke-not-vpc-native", OutcomeClean},
		{"routes based", `resource "google_container_cluster" "gke" { networking_mode = "ROUTES" }`, c, "gcp-gke-not-vpc-native", OutcomeViolates},
		{"networking default changed", bare, c, "gcp-gke-not-vpc-native", OutcomeUnknown},
		{"default pool runs as the default account", bare, c, "gcp-gke-node-default-sa", OutcomeViolates},
		{"attached pool with a dedicated account", hardened, c, "gcp-gke-node-default-sa", OutcomeClean},
		{"public nodes", bare, c, "gcp-gke-private-nodes-disabled", OutcomeViolates},
		{"private nodes", hardened, c, "gcp-gke-private-nodes-disabled", OutcomeClean},
		{"pool metadata server", hardened, c, "gcp-gke-metadata-server-disabled", OutcomeClean},
		{"secure boot", hardened, c, "gcp-gke-node-secure-boot-disabled", OutcomeClean},
		{"secure boot off by default", bare, c, "gcp-gke-node-secure-boot-disabled", OutcomeViolates},
		{"boot disk cmek", hardened, c, "gcp-gke-boot-disk-no-cmek", OutcomeClean},
		{"a pool that may attach makes pools unknown", bare + `
resource "google_container_node_pool" "np" {
  cluster = var.cluster
}`, c, "gcp-gke-node-default-sa", OutcomeUnknown},
		{"client certificate issued", `resource "google_container_cluster" "gke" {
  master_auth {
    client_certificate_config {
      issue_client_certificate = true
    }
  }
}`, c, "gcp-gke-client-certificate-enabled", OutcomeViolates},
		{"no client certificate", `resource "google_container_cluster" "gke" {
  master_auth {}
}`, c, "gcp-gke-client-certificate-enabled", OutcomeClean},
		{"no client certificate by default", bare, c, "gcp-gke-client-certificate-enabled", OutcomeClean},
		{"client certificate unknown", `resource "google_container_cluster" "gke" {
  master_auth {
    client_certificate_config {
      issue_client_certificate = var.certs
    }
  }
}`, c, "gcp-gke-client-certificate-enabled", OutcomeUnknown},
	})
}

// A firewall rule that is not open to the internet settles every exposure
// key from its own declaration; one that is open is graded on what stays
// reachable after the declared denies.
func TestGCPFirewall_OpenPortsSummary(t *testing.T) {
	rs, errs := parseFiles(map[string]string{"main.tf": `resource "google_compute_firewall" "web" {
  network = "projects/p/global/networks/vpc"
  allow {
    protocol = "tcp"
    ports    = ["80", "443", "8000-8100"]
  }
  source_ranges = ["0.0.0.0/0"]
}
resource "google_compute_firewall" "deny" {
  network = google_compute_network.vpc.id
  deny { protocol = "all" }
}`})
	require.Nil(t, errs)
	for _, d := range Translate(rs) {
		if d.Resource.Name == "web" {
			require.Equal(t, "vpc", d.Asset.Metadata["network"])
			require.Equal(t, "tcp:80,443,8000-8100", d.Asset.Metadata["open_ports"])
			require.Equal(t, "false", d.Asset.Metadata["shadowed_by_deny"], "a deny on a different network is not credited")
		}
	}
}

// requireEvaluated requires every listed check to settle the resource —
// violating or clean, never unknown.
func requireEvaluated(t *testing.T, tf, resource string, checks ...string) {
	t.Helper()
	got := postureOutcomes(t, map[string]string{"main.tf": tf})
	for _, id := range checks {
		o, ok := got[resource][id]
		require.True(t, ok, "check %s does not apply to %s", id, resource)
		require.NotEqual(t, OutcomeUnknown, o, "%s on %s", id, resource)
	}
}

// Every CIS database flag of an instance's engine is settled from its
// database_flags, an unset flag at the engine default.
func TestPosture_CloudSQLFlagsPerEngine(t *testing.T) {
	const db = "google_sql_database_instance.db"
	inst := func(version string) string {
		return `resource "google_sql_database_instance" "db" {
  database_version = "` + version + `"
  settings {
    tier = "t"
  }
}`
	}
	requireEvaluated(t, inst("POSTGRES_15"), db,
		"gcp-cloudsql-postgres-log-disconnections", "gcp-cloudsql-postgres-log-error-verbosity",
		"gcp-cloudsql-postgres-log-min-duration", "gcp-cloudsql-postgres-log-min-error-statement",
		"gcp-cloudsql-postgres-log-min-messages", "gcp-cloudsql-postgres-log-statement", "gcp-cloudsql-iam-auth-disabled")
	requireEvaluated(t, inst("MYSQL_8_0"), db,
		"gcp-cloudsql-mysql-local-infile", "gcp-cloudsql-mysql-skip-show-database", "gcp-cloudsql-binary-log-disabled")
	requireEvaluated(t, inst("SQLSERVER_2019_STANDARD"), db,
		"gcp-cloudsql-sqlserver-contained-db-auth", "gcp-cloudsql-sqlserver-cross-db-chaining",
		"gcp-cloudsql-sqlserver-external-scripts", "gcp-cloudsql-sqlserver-remote-access",
		"gcp-cloudsql-sqlserver-trace-3625", "gcp-cloudsql-sqlserver-user-connections", "gcp-cloudsql-sqlserver-user-options")
	requirePosture(t, inst("MYSQL_8_0"), db, "gcp-cloudsql-binary-log-disabled", OutcomeViolates)
	requirePosture(t, inst("MYSQL_8_0"), db, "gcp-cloudsql-mysql-local-infile", OutcomeClean)
}

// A Standard cluster's documented defaults settle the rest of its checks.
func TestPosture_GKEDefaults(t *testing.T) {
	const c = "google_container_cluster.gke"
	bare := `resource "google_container_cluster" "gke" { name = "gke" }`
	requireEvaluated(t, bare, c,
		"gcp-gke-alpha-cluster", "gcp-gke-authorized-networks-disabled", "gcp-gke-basic-auth-enabled",
		"gcp-gke-google-groups-rbac-disabled", "gcp-gke-intranode-visibility-disabled",
		"gcp-gke-node-auto-repair-disabled", "gcp-gke-node-auto-upgrade-disabled", "gcp-gke-node-image-not-cos",
		"gcp-gke-node-integrity-monitoring-disabled", "gcp-gke-private-endpoint-disabled", "gcp-gke-shielded-nodes-disabled")
	requirePosture(t, bare, c, "gcp-gke-intranode-visibility-disabled", OutcomeViolates)
	requirePosture(t, bare, c, "gcp-gke-shielded-nodes-disabled", OutcomeClean)
	requirePosture(t, `resource "google_container_cluster" "gke" {
  master_authorized_networks_config {
    cidr_blocks {
      cidr_block = "10.0.0.0/8"
    }
  }
}`, c, "gcp-gke-private-endpoint-disabled", OutcomeViolates)
	requirePosture(t, `resource "google_container_cluster" "gke" {
  node_config {
    image_type = "UBUNTU_CONTAINERD"
  }
}`, c, "gcp-gke-node-image-not-cos", OutcomeViolates)
}
