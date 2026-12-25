package correlate

import (
	"iter"
	"slices"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// Harvested identity kinds, as written into declared_cloud_identity
// Metadata["kind"] by the collector side (internal/collect/iac/identities.go).
//
// Restated here as literals rather than imported: correlate does not depend on
// internal/collect (the same hand-copied-contract convention tf_ownership.go
// follows for its metadata keys). The two sides are held
// together by TestDeclaredIdentityKindsMatchCollector, which fails if either
// drifts.
const (
	kindIamRole    = "iam_role"
	kindIamUser    = "iam_user"
	kindGCPSA      = "gcp_service_account"
	kindGitHubOIDC = "github_oidc_sub"
	kindAccessKey  = "aws_access_key"
)

// DeclaredIdentityOwnership joins declared_cloud_identity intermediates — cloud
// identities harvested verbatim from ANY repo file by iac.HarvestIdentities — to
// the live identities they name, and emits ownership/federation edges.
//
// This is the generic replacement for per-tool, per-pinned-repo ownership rules.
// It needs no configuration and knows nothing about Terraform, CDK, Helm,
// CloudFormation or raw policy JSON: the identifier a repo writes down (a role
// ARN, a service-account email, a GitHub OIDC subject) is byte-identical to the
// live asset's ID, so the join is exact string equality.
//
// The join is exact; what it proves is not. The harvest records that a file
// MENTIONS an identity (repo, path, kind, value) and nothing about how: a
// Terraform resource block, a workflow's role-to-assume and a policy's
// Principal all harvest alike. So neither edge is asserted at high confidence:
//
//   - mentioned_in (live identity → repo): this repo's text names this
//     identity. Low confidence, match=identifier_mention, with
//     referencing_repos=<n> — the number of repos naming it. Its own edge type,
//     not defined_in: a mention names no owner, is not loaded into the graph
//     engine and is never walked. A definition proven by Terraform state is
//     TFOwnership's defined_in.
//   - federated_access (repo → live identity): a GitHub OIDC subject naming a
//     repo, in a file that names exactly one role. That the subject sits in
//     that role's trust policy is inferred from sharing a file, so it is
//     medium confidence, pairing=inferred_same_file.
//
// federated_access reuses its existing rel; mentioned_in has none.
//
// A harvested identity with no live match is skipped, not guessed at: it usually
// means the account is not collected, or the reference is stale. The count is
// surfaced by the caller as a coverage number rather than hidden.
type DeclaredIdentityOwnership struct{}

func (DeclaredIdentityOwnership) Name() string { return "declared_identity_ownership" }

func (DeclaredIdentityOwnership) InterestedIn() []string {
	return []string{"declared_cloud_identity", "iam_role", "iam_user", "gcp_service_account", "github_repo"}
}

func (r DeclaredIdentityOwnership) Correlate(g Graph) []asset.Edge { return slices.Collect(r.Edges(g)) }

func (DeclaredIdentityOwnership) Edges(g Graph) iter.Seq[asset.Edge] {
	return func(yield func(asset.Edge) bool) {
		seen := map[string]bool{}
		add := func(e asset.Edge) bool {
			k := e.SrcID + "|" + e.EdgeType + "|" + e.DstID
			if seen[k] {
				return true
			}
			seen[k] = true
			return yield(e)
		}

		// Roles indexed by the file they were found in, so an OIDC subject can find
		// the role declared alongside it in one lookup instead of rescanning every
		// harvested identity (that inner rescan is quadratic in corpus size, and this
		// rule sees every repo in every org).
		rolesByFile := map[string][]string{}
		for _, d := range g.DeclaredIdentities() {
			v := d.Metadata["value"]
			if v == "" || d.Metadata["kind"] != kindIamRole {
				continue
			}
			k := d.Metadata["repo"] + "|" + d.Metadata["path"]
			if !slices.Contains(rolesByFile[k], v) {
				rolesByFile[k] = append(rolesByFile[k], v)
			}
		}
		// trustTarget is the role whose trust policy an OIDC subject in this file
		// belongs to. The harvest records which FILE a subject sits in, not which
		// role block, so pairing it with every role the file mentions would grant
		// one role's trust to every other role there (a principal ARN in another
		// statement, a second aws_iam_role resource). Only a file naming exactly
		// one role is paired at all, and even then the role may be one a policy
		// merely mentions — hence the inferred marking on the edge.
		trustTarget := func(file string) (string, bool) {
			if ids := rolesByFile[file]; len(ids) == 1 {
				return ids[0], true
			}
			return "", false
		}

		// referencers[identity] = the repos whose text names it.
		referencers := map[string]map[string]bool{}
		for _, d := range g.DeclaredIdentities() {
			repoID, value := d.Metadata["repo"], d.Metadata["value"]
			if repoID == "" || value == "" || d.Metadata["kind"] == kindGitHubOIDC {
				continue
			}
			if referencers[value] == nil {
				referencers[value] = map[string]bool{}
			}
			referencers[value][repoID] = true
		}

		// usersByKey indexes live users by the public id of each active access key.
		usersByKey := map[string]asset.Asset{}
		for _, u := range g.PermissionPrincipals() {
			if u.Type != "iam_user" {
				continue
			}
			for _, id := range strings.Split(u.Metadata["access_key_ids"], ",") {
				if id != "" {
					usersByKey[id] = u
				}
			}
		}

		for _, d := range g.DeclaredIdentities() {
			repoID, value := d.Metadata["repo"], d.Metadata["value"]
			if repoID == "" || value == "" {
				continue
			}
			path := d.Metadata["path"]
			if d.Metadata["kind"] == kindAccessKey {
				repo, ok := g.RepoByFullName(repoID)
				user, live := usersByKey[value]
				if !ok || !live {
					continue
				}
				if !add(asset.Edge{
					SrcID: user.ID, SrcType: "iam_user", DstID: repo.ID, DstType: "github_repo",
					EdgeType: EdgeKeyExposedIn,
					Properties: map[string]string{
						"origin": edgeOrigin, "rule": "declared_identity_ownership",
						"provenance": "secret_scan", "confidence": confidenceMedium, "path": path,
					},
				}) {
					return
				}
				continue
			}

			switch d.Metadata["kind"] {
			case kindIamRole, kindIamUser, kindGCPSA:
				// A mention, not a definition: see the type comment.
				if !g.IsPrincipal(value) {
					continue
				}
				if !add(asset.Edge{
					SrcID: value, SrcType: liveTypeFor(d.Metadata["kind"]),
					DstID: repoID, DstType: "github_repo",
					EdgeType: EdgeMentionedIn,
					Properties: map[string]string{
						"origin":            edgeOrigin,
						"rule":              "declared_identity_ownership",
						"provenance":        "identifier_harvest",
						"confidence":        confidenceLow,
						"match":             "identifier_mention",
						"path":              path,
						"referencing_repos": strconv.Itoa(len(referencers[value])),
					},
				}) {
					return
				}
			case kindGitHubOIDC:
				// Federation: a subject found in a trust policy grants the named repo's CI
				// the role that policy belongs to — see trustTarget. Without an
				// unambiguous co-located role there is nothing to point an edge at.
				subjectRepo, ok := g.RepoByFullName(value)
				if !ok {
					continue
				}
				roleARN, ok := trustTarget(repoID + "|" + path)
				if !ok || !g.IsPrincipal(roleARN) {
					continue
				}
				if !add(asset.Edge{
					SrcID: subjectRepo.ID, SrcType: "github_repo",
					DstID: roleARN, DstType: "iam_role",
					EdgeType: EdgeFederatedAccess,
					Properties: map[string]string{
						"origin":      edgeOrigin,
						"rule":        "declared_identity_ownership",
						"provenance":  "iac_trust_policy",
						"confidence":  confidenceMedium,
						"pairing":     "inferred_same_file",
						"path":        path,
						"declared_in": repoID,
					},
				}) {
					return
				}
			}
		}

	}
}

// liveTypeFor maps a harvested identity kind to the live asset type it joins.
func liveTypeFor(kind string) string {
	switch kind {
	case kindIamUser:
		return "iam_user"
	case kindGCPSA:
		return "gcp_service_account"
	default:
		return "iam_role"
	}
}
