package iac

import "github.com/vulngraph/vulngraph/internal/app/asset"

// awsEBSTranslators: EBS volumes (internal/collect/aws/ebs.go).
var awsEBSTranslators = map[string]translator{
	"aws_ebs_volume": {provider: asset.ProviderAWS, assetType: "ebs_volume", build: ebsVolume},
}

// ebsVolume: encrypted is written as the collector writes it ("true"/"false").
// Unset, the volume's encryption is the account's encryption-by-default
// setting, which the configuration does not show, so it stays unknown. A
// snapshot (has_snapshot) exists only after apply.
func ebsVolume(r Resource, _ *Index) (translation, bool) {
	m := meta{}
	enc, ok := r.BoolNoDefault("encrypted")
	m.boolean("encrypted", enc, ok)
	m.str("kms_key_id", name(r, "kms_key_id"), name(r, "kms_key_id") != "")
	return translation{Meta: m, Name: knownTags(r)["Name"], Tags: knownTags(r)}, true
}
