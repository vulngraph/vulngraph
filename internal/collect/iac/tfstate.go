package iac

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
)

// S3Backend is one `backend "s3" { ... }` block parsed out of a Terraform
// root module's `terraform {}` block. Only bucket+key are kept —
// they are the join key against a live s3_bucket asset; other backend
// arguments (region, dynamodb_table, encrypt, ...) carry no correlation value
// here and are ignored.
type S3Backend struct {
	Bucket string
	Key    string
}

// StateResource is one managed resource instance recovered from a Terraform
// state file. ARN/ID are the only attributes, and ID is empty unless the
// resource type is in TFIdentifierTypes — see ParseTFState for why that's a
// hard constraint, not a convenience.
type StateResource struct {
	// Address is "<type>.<name>", e.g. "aws_iam_role.app": what a .tf file
	// declares, so it is the key instances are attributed to a repository by.
	// It is not unique: every environment, module and count/for_each instance
	// of the block shares it.
	Address string
	// Module is the module path as state writes it ("module.app",
	// "module.app[\"eu\"].module.db"), empty in the root module.
	Module string
	// Index is the instance's count or for_each key the way Terraform prints
	// it ("[0]", "[\"blue\"]"), empty for a single instance. A deposed object
	// awaiting destruction shares its replacement's key, so it also carries
	// " (deposed <key>)".
	Index string
	// State names the state object the instance was read from, as
	// "<bucket>/<key>". ParseTFState cannot know it; the reader sets it.
	State string
	ARN   string
	ID    string
	// ModuleSource and ModuleRef name the first remote module the Module path
	// passes through, set by the reader when the repo only deploys the
	// resource and does not hold its code. Empty for root and local modules.
	ModuleSource string
	ModuleRef    string
}

// StateAddress is the instance's address within its state file, unique there:
// module path, resource address and instance key.
func (r StateResource) StateAddress() string {
	addr := r.Address + r.Index
	if r.Module != "" {
		return r.Module + "." + addr
	}
	return addr
}

var (
	// backendBlockRe finds an s3 backend block and captures its body so the
	// bucket/key regexes below can be run against just that body — this
	// keeps a non-s3 backend (gcs, azurerm, ...) from ever matching.
	backendBlockRe  = regexp.MustCompile(`backend\s+"s3"\s*\{([^}]*)\}`)
	backendBucketRe = regexp.MustCompile(`(?m)^\s*bucket\s*=\s*"([^"]*)"`)
	backendKeyRe    = regexp.MustCompile(`(?m)^\s*key\s*=\s*"([^"]*)"`)

	// resourceBlockRe matches a managed `resource "TYPE" "NAME" {` header.
	// Anchored on the `resource` keyword (not `data`) so data blocks never
	// match — a lightweight regex scan rather than pulling in an HCL library.
	resourceBlockRe = regexp.MustCompile(`(?m)^\s*resource\s+"([A-Za-z0-9_]+)"\s+"([A-Za-z0-9_-]+)"\s*\{`)
)

// ParseTFBackend scans a .tf file's source for `terraform { backend "s3" {
// bucket = "..." key = "..." } }` blocks and returns the bucket/key pairs
// found. A file with no backend block, or a backend of a type other than s3,
// yields an empty slice.
func ParseTFBackend(tf []byte) []S3Backend {
	var out []S3Backend
	for _, m := range backendBlockRe.FindAllStringSubmatch(string(tf), -1) {
		body := m[1]
		bucketM := backendBucketRe.FindStringSubmatch(body)
		keyM := backendKeyRe.FindStringSubmatch(body)
		if bucketM == nil || keyM == nil {
			continue
		}
		out = append(out, S3Backend{Bucket: bucketM[1], Key: keyM[1]})
	}
	return out
}

// ParseTFResourceAddresses scans a .tf file's source for managed `resource
// "TYPE" "NAME" { ... }` blocks and returns their addresses ("TYPE.NAME").
// `data "TYPE" "NAME"` blocks are deliberately excluded — they declare a
// read, not a managed resource, and never appear in a plan/state's resource
// address space the way this parser's output is meant to join against.
func ParseTFResourceAddresses(tf []byte) []string {
	var out []string
	for _, m := range resourceBlockRe.FindAllStringSubmatch(string(tf), -1) {
		out = append(out, m[1]+"."+m[2])
	}
	return out
}

// tfStateFile is the narrow decode target for a Terraform state JSON file.
// Deliberately minimal: attributes has ONLY the two fields ParseTFState is
// permitted to read. module, index_key and deposed sit beside attributes, not
// in it, and address an instance; they hold no resource data. Terraform state routinely embeds plaintext secrets
// (DB passwords, access keys, tokens) in a resource instance's attributes
// map; decoding into a map[string]any here would pull every one of those
// values into memory as usable data. Decoding into this struct instead means
// encoding/json silently discards any attribute key other than "arn"/"id" —
// a secret is never even unmarshaled into a typed field, let alone read or
// re-emitted. Do not widen this struct.
type tfStateFile struct {
	Resources []struct {
		Module    string `json:"module"`
		Mode      string `json:"mode"`
		Type      string `json:"type"`
		Name      string `json:"name"`
		Instances []struct {
			IndexKey   json.RawMessage `json:"index_key"`
			Deposed    string          `json:"deposed"`
			Attributes struct {
				ARN string `json:"arn"`
				ID  string `json:"id"`
			} `json:"attributes"`
		} `json:"instances"`
	} `json:"resources"`
}

// TFIdentifierTypes maps each Terraform resource type whose state `id` is a
// cloud identifier to the live asset type that id names. ParseTFState keeps
// `id` ONLY for these types. Terraform gives `id` no fixed meaning: for
// random_string, random_id, random_integer, random_uuid and random_pet it holds
// the generated value itself, so an id read from any other type can be a
// secret.
// The live types are exactly correlate's tfOwnershipSafeLiveTypes, the only
// types an id can join to; TestTFIdentifierTypesCoverJoinableLiveTypes (in
// correlate) pins the two lists against each other.
var TFIdentifierTypes = map[string]string{
	"aws_iam_role":                          "iam_role",
	"aws_lambda_function":                   "lambda_function",
	"aws_ecs_service":                       "ecs_service",
	"aws_s3_bucket":                         "s3_bucket",
	"aws_security_group":                    "security_group",
	"aws_instance":                          "ec2_instance",
	"aws_db_instance":                       "rds_instance",
	"aws_dynamodb_table":                    "dynamodb_table",
	"aws_elasticache_cluster":               "elasticache_cluster",
	"aws_secretsmanager_secret":             "secretsmanager_secret",
	"aws_ssm_parameter":                     "ssm_parameter",
	"aws_lb":                                "load_balancer",
	"aws_alb":                               "load_balancer",
	"aws_elb":                               "load_balancer",
	"aws_api_gateway_rest_api":              "api_gateway",
	"aws_apigatewayv2_api":                  "api_gateway",
	"google_sql_database_instance":          "cloudsql_instance",
	"google_cloudfunctions_function":        "cloud_function",
	"google_cloudfunctions2_function":       "cloud_function",
	"google_cloud_run_service":              "cloudrun_service",
	"google_cloud_run_v2_service":           "cloudrun_service",
	"google_compute_instance":               "gce_instance",
	"google_compute_forwarding_rule":        "gcp_forwarding_rule",
	"google_compute_global_forwarding_rule": "gcp_forwarding_rule",
	"azurerm_network_security_group":        "security_group",
	"azurerm_storage_account":               "azure_storage_account",
	"azurerm_mssql_server":                  "azure_sql_server",
	"azurerm_sql_server":                    "azure_sql_server",
	"azurerm_mssql_database":                "azure_sql_database",
	"azurerm_sql_database":                  "azure_sql_database",
	"azurerm_linux_web_app":                 "azure_webapp",
	"azurerm_windows_web_app":               "azure_webapp",
	"azurerm_app_service":                   "azure_webapp",
	"azurerm_linux_function_app":            "azure_function",
	"azurerm_windows_function_app":          "azure_function",
	"azurerm_function_app":                  "azure_function",
}

// ParseTFState parses a Terraform state file and returns one StateResource
// per managed resource instance (mode:"data" resources are skipped — they
// describe a read, not something Terraform owns). Every attribute other than
// arn/id is discarded by construction: see tfStateFile. Of those two, `id` is
// kept only for TFIdentifierTypes and `arn` only when it is an ARN. A state
// that is not valid JSON is an error, never an empty state: the caller must
// not read it as "manages nothing".
func ParseTFState(state []byte) ([]StateResource, error) {
	var f tfStateFile
	if err := json.Unmarshal(state, &f); err != nil {
		return nil, fmt.Errorf("ParseTFState: %w", err)
	}
	var out []StateResource
	for _, r := range f.Resources {
		if r.Mode != "managed" {
			continue
		}
		address := r.Type + "." + r.Name
		for _, inst := range r.Instances {
			index, err := instanceIndex(inst.IndexKey)
			if err != nil {
				return nil, fmt.Errorf("ParseTFState: %s: %w", address, err)
			}
			if inst.Deposed != "" {
				index += " (deposed " + inst.Deposed + ")"
			}
			res := StateResource{Address: address, Module: r.Module, Index: index}
			if strings.HasPrefix(inst.Attributes.ARN, "arn:") {
				res.ARN = inst.Attributes.ARN
			}
			if _, ok := TFIdentifierTypes[r.Type]; ok {
				res.ID = inst.Attributes.ID
			}
			out = append(out, res)
		}
	}
	return out, nil
}

// instanceIndex renders a state index_key the way Terraform prints it: a
// count index as [0], a for_each key as ["blue"], nothing for a single
// instance. Any other JSON is not a state file this parser understands.
func instanceIndex(raw json.RawMessage) (string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", nil
	}
	var key string
	if err := json.Unmarshal(raw, &key); err == nil {
		return fmt.Sprintf("[%q]", key), nil
	}
	var n int64
	if err := json.Unmarshal(raw, &n); err != nil {
		return "", fmt.Errorf("index_key %s is neither a string nor an integer", raw)
	}
	return fmt.Sprintf("[%d]", n), nil
}
