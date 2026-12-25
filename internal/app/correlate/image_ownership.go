package correlate

import (
	"iter"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// ImageOwnership joins declared_image_build intermediates (private-registry
// image paths harvested from repo text by the GitHub collector) to the LIVE
// container_image assets running in the clusters, and emits
// (container_image)-[:defined_in]->(github_repo).
//
// This closes a break in the supply-chain chain. A pod's packages are
// reachable — k8s_pod -runs_image-> container_image -runs_package-> package —
// and a repo's dependencies are reachable — github_repo -depends_on-> package —
// but the two package sets do not intersect: image scanning yields OS packages
// (deb/apk) while SBOMs yield language packages (npm/golang/pypi/gem). With this
// edge the chain joins up at the image instead:
//
//	k8s_pod -runs_image-> container_image -defined_in-> github_repo -depends_on-> package
//
// The join is a text-harvested reference rather than something stronger because
// OCI labels, registry build provenance, and name equality are all unreliable
// in practice; what IS reliable is that the repo names the image it pushes — in
// helm values.yaml, .gitlab-ci.yml, or workflow YAML — and those files are
// already fetched by the repo harvest, so this edge costs no additional GitHub
// API call.
//
// A mention is not lineage. A README, a gitops values file or a release
// script names an upstream image (ghcr.io/<vendor>/<tool>) or another team's
// as readily as its own, so a row whose build_evidence is a reference links
// nothing. Only a build site links: a workflow step that pushes the image
// (build_evidence build_push, provenance build_push) or a compose service that
// builds it (compose_build). The grade counts only the repos that build the
// image path: "high" for the one repository whose workflow pushes it,
// "medium" for one compose build, "low" with declaring_repos=<n> when several
// build it. A row with no build_evidence (collected before it existed) is no
// evidence either.
//
// The second join is by commit: a declared_image_commit row whose verdict is a
// match says the image's tag is a commit of exactly one repository the GitHub
// App can read, committed before the image was pushed. That links the one
// image the row names (provenance "tag_commit"; confidence "medium" from a
// 10-character prefix, "low" below: a tag is set by whoever pushed, so the
// commit proves the source, not the builder).
// A tag that merely looks like a SHA links nothing.
//
// An image's OCI source (declared_image_source: org.opencontainers.image.source
// and .revision) links nothing on its own. It is set by whoever built the
// image, and a config label is inherited from the base image when the build
// sets none, so as a defined_in edge it would make the base image's repository
// the derived image's owner (ResolveOwnership's declaring-repository tier) and
// take the derived image's hop count (defined_in is Inherit). It is shown as
// unverified lineage instead (asset.Service's owner reason). It counts as
// corroboration: a manifest annotation naming the same repository and a
// revision that agrees with a lone tag commit match grades that commit link
// medium, with oci_source=agrees. And a manifest annotation's revision (never
// a label's) is checked against GitHub like a tag: the row it leaves (via
// oci_revision) matches only when that commit is in exactly the repository
// the annotation names, before the push, and links with provenance
// oci_revision; that is how an image a workflow builds with a plain version
// tag is linked, on evidence rather than on the annotation's word.
type ImageOwnership struct{}

func (ImageOwnership) Name() string { return "image_ownership" }

// github_repo is the edge's destination, resolved through RepoByFullName: a
// declaration whose repo row is not in the view emits nothing.
func (ImageOwnership) InterestedIn() []string {
	return []string{"declared_image_build", asset.TypeDeclaredImageCommit, asset.TypeDeclaredImageSource, "container_image", "github_repo"}
}

func (r ImageOwnership) Correlate(g Graph) []asset.Edge {
	edges := slices.Collect(r.Edges(g))
	// One declaration per (repo, image) already, but two repos declaring the
	// same image legitimately produce two edges into the same live image — sort
	// so the emitted order is stable regardless of asset scan order.
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].SrcID != edges[j].SrcID {
			return edges[i].SrcID < edges[j].SrcID
		}
		return edges[i].DstID < edges[j].DstID
	})

	return edges
}
func (ImageOwnership) Edges(g Graph) iter.Seq[asset.Edge] {
	return func(yield func(asset.Edge) bool) {
		// declarers[image] = repo asset IDs building it, deduped so the
		// confidence verdict is the same on every rebuild.
		declarers := map[string]map[string]bool{}
		for _, d := range g.DeclaredImageBuilds() {
			img := asset.NormalizeImageRef(d.Metadata["image"])
			repoID := d.Metadata["repo"]
			if img == "" || repoID == "" || !imageBuildSites[d.Metadata["build_evidence"]] {
				continue
			}
			if declarers[img] == nil {
				declarers[img] = map[string]bool{}
			}
			declarers[img][repoID] = true
		}

		for _, d := range g.DeclaredImageBuilds() {
			img := asset.NormalizeImageRef(d.Metadata["image"])
			evidence := d.Metadata["build_evidence"]
			if img == "" || !imageBuildSites[evidence] {
				continue
			}
			images := g.ContainerImagesByPath(img)
			if len(images) == 0 {
				// Declared but not running: no live node to anchor the edge to.
				continue
			}
			repo, ok := g.RepoByFullName(d.Metadata["repo"])
			if !ok {
				continue
			}
			props := map[string]string{
				"origin":     edgeOrigin,
				"rule":       "image_ownership",
				"confidence": confidenceMedium,
				"provenance": evidence,
				"path":       d.Metadata["path"],
				"image":      img,
			}
			if evidence == imageBuildPush {
				props["confidence"] = confidenceHigh
			}
			if df := d.Metadata["dockerfile"]; df != "" {
				props["dockerfile"] = df
			}
			if n := len(declarers[img]); n > 1 {
				props["confidence"] = confidenceLow
				props["declaring_repos"] = strconv.Itoa(n)
			}
			for _, live := range images {
				if !yield(asset.Edge{
					SrcID: live.ID, SrcType: "container_image",
					DstID: repo.ID, DstType: "github_repo",
					EdgeType:   EdgeDefinedIn,
					Properties: maps.Clone(props),
				}) {
					return
				}
			}
		}
		imageCommitEdges(g, yield)
	}
}

// The build_evidence values of a declared_image_build row that are build
// sites (internal/collect/github image_evidence.go); "reference", a mention,
// is not.
const (
	imageBuildPush    = "build_push"
	imageComposeBuild = "compose_build"
)

var imageBuildSites = map[string]bool{imageBuildPush: true, imageComposeBuild: true}

// imageCommitEdges links each image whose tag was found to be a commit to that
// commit's repository, when exactly one GitHub connector matched it and no
// connector found the tag ambiguous: two installations disagreeing, or one
// seeing a second commit, means the tag names no single repository. The grade
// follows the prefix length (asset.StrongCommitPrefix), raised to medium when
// the image's own OCI annotation names the same repository and a revision
// that agrees with the commit (ociSourceAgrees).
func imageCommitEdges(g Graph, yield func(asset.Edge) bool) {
	sources := map[string]asset.Asset{}
	for _, d := range g.DeclaredImageSources() {
		sources[d.Metadata["target_id"]] = d
	}
	builds := map[string]bool{}
	for _, d := range g.DeclaredImageBuilds() {
		if img := asset.NormalizeImageRef(d.Metadata["image"]); img != "" {
			builds[strings.ToLower(d.Metadata["repo"])+"\x00"+img] = true
		}
	}
	byImage := map[string][]asset.Asset{}
	var images []string
	for _, d := range g.DeclaredImageCommits() {
		id := d.Metadata["target_id"]
		if byImage[id] == nil {
			images = append(images, id)
		}
		byImage[id] = append(byImage[id], d)
	}
	sort.Strings(images)
	for _, id := range images {
		var match asset.Asset
		matches, ambiguous := 0, false
		for _, d := range byImage[id] {
			switch d.Metadata["verdict"] {
			case asset.ImageCommitMatch:
				matches++
				match = d
			case asset.ImageCommitAmbiguous:
				ambiguous = true
			}
		}
		sha := match.Metadata["commit"]
		if matches != 1 || ambiguous || sha == "" {
			continue
		}
		img, ok := g.AssetByID(id)
		if !ok || img.Type != "container_image" {
			continue
		}
		repo, ok := g.RepoByFullName(match.Metadata["repo"])
		if !ok {
			continue
		}
		tag := match.Metadata["tag"]
		props := map[string]string{
			"origin":         edgeOrigin,
			"rule":           "image_ownership",
			"confidence":     confidenceLow,
			"provenance":     "tag_commit",
			"commit":         sha,
			"tag":            tag,
			"searched_repos": match.Metadata["searched_repos"],
		}
		if match.Metadata[asset.MetaImageCommitVia] == asset.ImageCommitViaRevision {
			// The commit came from the image's own revision annotation, found
			// in the repository its source annotation names. That is one
			// signal, so it cannot corroborate itself: low, unless the tag is
			// the same commit or a file of the same repository names the image
			// it pushes; and it needs the push time the commit was compared to.
			if match.Metadata[asset.MetaPushedAt] == "" {
				continue
			}
			props["provenance"] = asset.ImageCommitViaRevision
			if by := revisionCorroboration(tag, sha, match.Metadata["image"], match.Metadata["repo"], builds); by != "" {
				props["confidence"], props["corroborated_by"] = confidenceMedium, by
			}
		} else {
			if prefix, ok := asset.CommitPrefix(tag); ok && len(prefix) >= asset.StrongCommitPrefix {
				props["confidence"] = confidenceMedium
			}
			if ociSourceAgrees(sources[id], match.Metadata["repo"], sha) {
				props["confidence"], props["oci_source"] = confidenceMedium, "agrees"
			}
		}
		if !yield(asset.Edge{
			SrcID: img.ID, SrcType: "container_image",
			DstID: repo.ID, DstType: "github_repo",
			EdgeType:   EdgeDefinedIn,
			Properties: props,
		}) {
			return
		}
	}
}

// ociSourceAgrees reports whether an image's OCI source corroborates a commit
// match: a manifest annotation (the image's own, never a label a base image
// may have set) naming the same repository, with a revision that is the
// matched commit or a prefix of it at least asset.StrongCommitPrefix long.
func ociSourceAgrees(src asset.Asset, repo, sha string) bool {
	rev := strings.ToLower(src.Metadata["commit"])
	return src.Metadata["source_origin"] == asset.ImageSourceAnnotation &&
		strings.EqualFold(src.Metadata["repo"], repo) &&
		len(rev) >= asset.StrongCommitPrefix && strings.HasPrefix(strings.ToLower(sha), rev)
}

// revisionCorroboration is what independently backs an OCI revision link:
// "tag" when the image's tag is a commit prefix of the same commit, "image_ref"
// when a file of the same repository names the image path (the repository
// pushes it), "" when nothing does.
func revisionCorroboration(tag, sha, image, repo string, builds map[string]bool) string {
	if prefix, ok := asset.CommitPrefix(tag); ok && strings.HasPrefix(strings.ToLower(sha), prefix) {
		return "tag"
	}
	if img := asset.NormalizeImageRef(image); img != "" && builds[strings.ToLower(repo)+"\x00"+img] {
		return "image_ref"
	}
	return ""
}
