package gcp

import (
	"strings"

	"google.golang.org/api/compute/v1"

	"github.com/vulngraph/vulngraph/internal/scanner/contentscan"
)

// metadataSecrets scans every instance metadata value (startup scripts and
// custom keys alike) for credentials and returns "rule:fingerprint" pairs.
// The SSH public-key lists are skipped: they are public keys by design.
func metadataSecrets(items []*compute.MetadataItems) string {
	var pairs []string
	for _, item := range items {
		if item == nil || item.Value == nil || item.Key == "ssh-keys" || item.Key == "sshKeys" {
			continue
		}
		for _, h := range contentscan.ScanText(item.Key, []byte(*item.Value)) {
			pairs = append(pairs, h.Rule+":"+h.Fingerprint)
		}
	}
	return strings.Join(pairs, ",")
}
