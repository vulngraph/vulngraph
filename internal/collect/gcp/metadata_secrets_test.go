package gcp

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"google.golang.org/api/compute/v1"
)

func TestMetadataSecrets(t *testing.T) {
	token := "ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789"
	str := func(s string) *string { return &s }
	got := metadataSecrets([]*compute.MetadataItems{
		nil,
		{Key: "startup-script", Value: str("#!/bin/sh\nexport T=" + token)},
		{Key: "ssh-keys", Value: str("alice:ssh-rsa AAAA " + token)},
		{Key: "enable-oslogin", Value: str("TRUE")},
		{Key: "empty"},
	})
	assert.Contains(t, got, "github-token:")
	assert.NotContains(t, got, token)
	assert.Equal(t, 1, strings.Count(got, ":"), "ssh-keys is skipped")
	assert.Equal(t, "", metadataSecrets(nil))
}
