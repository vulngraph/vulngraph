package awspolicy

import "strings"

// GitHubSubject names the repository and immutable IDs in an Actions subject.
type GitHubSubject struct{ Full, ID, OwnerID string }

// ParseGitHubSubject reads the ordered GitHub OIDC claim pairs and retains wildcards.
func ParseGitHubSubject(sub string) GitHubSubject {
	var ref GitHubSubject
	tokens := strings.Split(sub, ":")
	for i := 0; i+1 < len(tokens); i += 2 {
		key, value := strings.ToLower(tokens[i]), tokens[i+1]
		switch key {
		case "pull_request":
			i--
		case "repo", "repository":
			ref.Full, ref.OwnerID, ref.ID = splitGitHubRepoClaim(value, ref.OwnerID, ref.ID)
		case "repository_id":
			ref.ID = value
		case "repository_owner_id":
			ref.OwnerID = value
		}
	}
	return ref
}

func splitGitHubRepoClaim(value, ownerID, id string) (string, string, string) {
	owner, name, ok := strings.Cut(value, "/")
	if !ok {
		return value, ownerID, id
	}
	if o, oid, found := strings.Cut(owner, "@"); found {
		owner, ownerID = o, oid
	}
	if n, rid, found := strings.Cut(name, "@"); found {
		name, id = n, rid
	}
	return owner + "/" + name, ownerID, id
}
