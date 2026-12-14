package iac

import "testing"

func TestPosture_GCPKMSCryptoKey(t *testing.T) {
	const key = "google_kms_crypto_key.k"
	k := func(body string) string {
		return `resource "google_kms_crypto_key" "k" {
  name     = "k"
  key_ring = "ring"
` + body + `
}`
	}
	runPostureCases(t, []postureCase{
		{"no rotation", k(""), key, "gcp-kms-key-rotation", OutcomeViolates},
		{"rotation every 30 days", k(`  rotation_period = "2592000s"`), key, "gcp-kms-key-rotation", OutcomeClean},
		{"rotation every 90 days", k(`  rotation_period = "7776000s"`), key, "gcp-kms-key-rotation", OutcomeClean},
		{"rotation every 200 days", k(`  rotation_period = "17280000s"`), key, "gcp-kms-key-rotation", OutcomeViolates},
		{"rotation from a variable is unknown", k("  rotation_period = var.period"), key, "gcp-kms-key-rotation", OutcomeUnknown},
		{"asymmetric keys are not graded", k(`  purpose = "ASYMMETRIC_SIGN"`), key, "gcp-kms-key-rotation", OutcomeClean},
		{"import-only keys are not graded", k("  import_only = true"), key, "gcp-kms-key-rotation", OutcomeClean},
	})
}

func TestPosture_GCPBigQueryDataset(t *testing.T) {
	const ds = "google_bigquery_dataset.d"
	d := func(body string) string {
		return `resource "google_bigquery_dataset" "d" {
  dataset_id = "d"
  location   = "EU"
` + body + `
}`
	}
	public := `  access {
    role          = "READER"
    special_group = "allAuthenticatedUsers"
  }`
	owner := `  access {
    role          = "OWNER"
    user_by_email = "a@example.com"
  }`
	runPostureCases(t, []postureCase{
		{"public entry", d(public), ds, "gcp-bigquery-dataset-public", OutcomeViolates},
		{"public iam member", d("  access {\n    role = \"READER\"\n    iam_member = \"allUsers\"\n  }"), ds, "gcp-bigquery-dataset-public", OutcomeViolates},
		{"private entry", d(owner), ds, "gcp-bigquery-dataset-public", OutcomeClean},
		{"no access blocks", d(""), ds, "gcp-bigquery-dataset-public", OutcomeClean},
		{"entry from a variable is unknown", d("  access {\n    role = \"READER\"\n    special_group = var.group\n  }"), ds, "gcp-bigquery-dataset-public", OutcomeUnknown},
		{"another resource may add entries", d(owner) + `
resource "google_bigquery_dataset_iam_member" "m" {
  dataset_id = google_bigquery_dataset.d.dataset_id
  role       = "roles/bigquery.dataViewer"
  member     = "allUsers"
}`, ds, "gcp-bigquery-dataset-public", OutcomeUnknown},
		{"no default key", d(""), ds, "gcp-bigquery-dataset-no-cmek", OutcomeViolates},
		{"default key", d("  default_encryption_configuration {\n    kms_key_name = \"projects/p/locations/eu/keyRings/r/cryptoKeys/k\"\n  }"), ds, "gcp-bigquery-dataset-no-cmek", OutcomeClean},
	})
}
