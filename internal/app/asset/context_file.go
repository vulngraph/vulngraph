package asset

// Metadata keys the GitHub collector stamps on a github_repo asset for the repo's
// .vulngraph/context.yaml, read from its default branch. The note domain turns
// them into claims; the file never feeds ownership or scoring.
const (
	// MetaContextFile is "present" when the sweep read the file, "absent" when it read
	// the repo and found none, and "unread" when it could not tell. No key at all means
	// the repo was not asked about (an archived repo).
	MetaContextFile = "context_file"
	// MetaContextRepoID is the repo's GitHub node id. It survives a rename and not a
	// delete and re-create, so a repo that is not the one a name used to be is told apart.
	MetaContextRepoID = "context_repo_id"
	// MetaContextSHA is the blob SHA of the file that was read.
	MetaContextSHA = "context_sha"
	// MetaContextClaims is the JSON list of the claims the file derived.
	MetaContextClaims = "context_claims"
	// MetaContextSkipped counts entries that did not validate or passed the per-file
	// bound; a file dropped whole (too large, not YAML, another version) counts as one.
	MetaContextSkipped = "context_skipped"
	// MetaContextIgnored counts keys the schema does not know.
	MetaContextIgnored = "context_ignored"
	// MetaContextReason says why a whole file was dropped.
	MetaContextReason = "context_reason"
)

// Values of MetaContextFile.
const (
	ContextFilePresent = "present"
	ContextFileAbsent  = "absent"
	ContextFileUnread  = "unread"
)
