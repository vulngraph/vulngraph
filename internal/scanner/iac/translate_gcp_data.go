package iac

import (
	"strconv"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// gcpDataTranslators: Cloud KMS keys (internal/collect/gcp/kms.go) and BigQuery
// datasets (bigquery.go).
var gcpDataTranslators = map[string]translator{
	"google_kms_crypto_key":   {provider: asset.ProviderGCP, assetType: "gcp_kms_key", build: gcpKMSCryptoKey},
	"google_bigquery_dataset": {provider: asset.ProviderGCP, assetType: "gcp_bigquery_dataset", build: gcpBigQueryDataset},
}

// kmsRotationLimit is the 90-day window the collector grades against.
const kmsRotationLimit = 90 * 24 * time.Hour

// gcpKMSCryptoKey mirrors kmsKeyMetadata. A key with no rotation_period has
// no automatic rotation (the API omits it); a period the configuration does
// not state leaves the rotation keys out. The primary version's state and
// the key's IAM grants are runtime state, so they stay absent.
func gcpKMSCryptoKey(r Resource, _ *Index) (translation, bool) {
	m := meta{}
	tr := translation{Meta: m, Name: name(r, "name")}
	purpose, ok := r.Str("purpose", "ENCRYPT_DECRYPT", true)
	m.str("purpose", purpose, ok)
	imp, ok := r.Bool("import_only", false)
	m.boolean("import_only", imp, ok)
	if _, p := r.Get("rotation_period"); p == Unset {
		m["rotation_period_days"] = ""
		m["rotation_within_90_days"] = "false"
		m["next_rotation"] = "false"
		return tr, true
	}
	period, ok := r.Str("rotation_period", "", false)
	if !ok {
		return tr, true
	}
	d, err := time.ParseDuration(period)
	if err != nil || d <= 0 {
		return tr, true
	}
	m["rotation_period_days"] = strconv.Itoa(int(d / (24 * time.Hour)))
	m["rotation_within_90_days"] = strconv.FormatBool(d <= kmsRotationLimit)
	m["next_rotation"] = "true"
	return tr, true
}

// bigQueryDatasetAccessTypes are the resources that add access entries to a
// dataset beside its own access blocks.
var bigQueryDatasetAccessTypes = []string{
	"google_bigquery_dataset_access", "google_bigquery_dataset_iam_member",
	"google_bigquery_dataset_iam_binding", "google_bigquery_dataset_iam_policy",
}

// gcpBigQueryDataset mirrors datasetMetadata. Public entries are read from
// the dataset's own access blocks only when no other resource in the
// repository may add entries to it: otherwise its access list is not settled
// here, and the key stays absent. The table-level encryption count is
// runtime state.
func gcpBigQueryDataset(r Resource, ix *Index) (translation, bool) {
	m := meta{}
	tr := translation{Meta: m, Name: name(r, "dataset_id")}
	if c, present, ok := gcpBlock(r.Body, "default_encryption_configuration"); ok {
		key, kok := "", true
		if present {
			key, kok = c.Str("kms_key_name", "", false)
		}
		m.str("default_cmek", key, kok)
	}
	blocks, ok := r.BlocksOf("access")
	if !ok {
		return tr, true
	}
	for _, t := range bigQueryDatasetAccessTypes {
		if kids, uncertain := ix.Attached(r, t, "dataset_id", "dataset_id"); len(kids) > 0 || uncertain {
			return tr, true
		}
	}
	var public []string
	for _, b := range blocks {
		role, rok := gcpStrOrAbsent(b.Body, "role")
		group, gok := gcpStrOrAbsent(b.Body, "special_group")
		member, mok := gcpStrOrAbsent(b.Body, "iam_member")
		if !rok || !gok || !mok {
			return tr, true // a value the configuration does not state: whether the entry is public is unknown
		}
		switch {
		case group == "allAuthenticatedUsers":
			public = append(public, "allAuthenticatedUsers="+role)
		case member == "allUsers" || member == "allAuthenticatedUsers":
			public = append(public, member+"="+role)
		}
	}
	m["public_access_entries"] = strings.Join(public, ",")
	return tr, true
}

// gcpStrOrAbsent reads an optional string attribute: absent is "" and known,
// a value the configuration does not state is unknown.
func gcpStrOrAbsent(b Body, attr string) (string, bool) {
	if _, p := b.Get(attr); p == Unset {
		return "", true
	}
	return b.Str(attr, "", false)
}
