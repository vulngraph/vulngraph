package identity

import (
	"fmt"
	"strings"
)

// samlDirectoryProviders are the directories a SAML provider can be mapped to:
// the human_identity providers whose collectors name people.
var samlDirectoryProviders = map[string]bool{"okta": true, "google": true}

// ParseSAMLDirectories reads IDENTITY_SAML_DIRECTORIES: comma-separated
// "<saml-provider ARN>=<okta|google>" pairs saying which collected directory
// names the people an IAM SAML provider signs in.
//
// The mapping is exact and configured because nothing collected ties a SAML
// provider to a directory: the provider's name is free text (a second Okta
// tenant, "okta-legacy" or "NotOkta" all read like Okta), and its metadata
// issuer is not read. A SAML provider with no entry leaves the people count
// unknown. An empty value maps nothing. A provider listed twice must name the
// same directory both times: a conflict is a startup error, not a silent
// last-one-wins.
func ParseSAMLDirectories(raw string) (map[string]string, error) {
	out := map[string]string{}
	for _, pair := range strings.Split(raw, ",") {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		arn, dir, ok := strings.Cut(pair, "=")
		arn, dir = strings.TrimSpace(arn), strings.TrimSpace(dir)
		if !ok || !strings.HasPrefix(arn, "arn:") || !strings.Contains(arn, ":saml-provider/") {
			return nil, fmt.Errorf("IDENTITY_SAML_DIRECTORIES: %q is not <saml-provider ARN>=<directory>", pair)
		}
		if !samlDirectoryProviders[dir] {
			return nil, fmt.Errorf("IDENTITY_SAML_DIRECTORIES: %q names directory %q; want okta or google", pair, dir)
		}
		if prev, dup := out[arn]; dup && prev != dir {
			return nil, fmt.Errorf("IDENTITY_SAML_DIRECTORIES: %s is mapped to both %s and %s", arn, prev, dir)
		}
		out[arn] = dir
	}
	return out, nil
}
