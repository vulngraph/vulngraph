package github

import (
	"regexp"
	"sort"

	"github.com/vulngraph/vulngraph/internal/collect/iac"
	"github.com/vulngraph/vulngraph/internal/scanner/contentscan"
)

const (
	maxKeyScanBytes = 1 << 20
	awsKeyPairRule  = "aws-access-key-pair"
)

var awsLongLivedKeyID = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)

// exposedAccessKeys returns the long-lived AWS access key ids in a file that
// also holds a secret key beside them. The id alone proves nothing (it is
// public); the pair is a working credential. Only the ids are returned, so the
// correlate rule can join them to the live user's active keys; the secret is
// never read out of the scan.
func exposedAccessKeys(path, content string) []iac.DeclaredIdentity {
	if len(content) > maxKeyScanBytes {
		return nil
	}
	paired := false
	for _, h := range contentscan.ScanText(path, []byte(content)) {
		if h.Kind == contentscan.KindSecret && h.Rule == awsKeyPairRule {
			paired = true
			break
		}
	}
	if !paired {
		return nil
	}
	ids := awsLongLivedKeyID.FindAllString(content, -1)
	sort.Strings(ids)
	var out []iac.DeclaredIdentity
	for i, id := range ids {
		if i > 0 && ids[i-1] == id {
			continue
		}
		out = append(out, iac.DeclaredIdentity{Kind: iac.IdentityAccessKey, Value: id, Raw: id})
	}
	return out
}
