package aws

import (
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/ciem"
)

func stampGitHubOIDC(meta map[string]string, posture ciem.GitHubOIDCPosture) {
	if !posture.Read {
		return
	}
	meta["github_oidc_unscoped_subject"] = strconv.FormatBool(posture.Unscoped)
	meta["github_oidc_wildcard_repo"] = strconv.FormatBool(posture.WildcardRepo)
	meta["github_oidc_wildcard_ref"] = strconv.FormatBool(posture.WildcardRef)
	meta["github_oidc_missing_aud"] = strconv.FormatBool(posture.MissingAudience)
	if len(posture.Subjects) > 0 {
		meta["github_oidc_subjects"] = strings.Join(posture.Subjects, ", ")
	}
}
