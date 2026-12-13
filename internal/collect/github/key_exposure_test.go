package github

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestExposedAccessKeys(t *testing.T) {
	id := "AKIA" + strings.Repeat("Q7", 8)
	secret := strings.Repeat("aB3dE5gH7j", 4)
	pair := "aws_access_key_id = " + id + "\naws_secret_access_key = " + secret + "\n"

	got := exposedAccessKeys(".gitlab-ci.yml", pair)
	if assert.Len(t, got, 1) {
		assert.Equal(t, id, got[0].Value)
		assert.NotContains(t, got[0].Raw, secret)
	}
	assert.Empty(t, exposedAccessKeys("docs.md", "the key id is "+id+" and nothing else"), "an id without its secret is public, not a leak")
	assert.Empty(t, exposedAccessKeys("a.yml", strings.Repeat("x", maxKeyScanBytes+1)))
}
