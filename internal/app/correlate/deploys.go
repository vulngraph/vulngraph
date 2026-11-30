package correlate

import (
	"iter"
	"slices"
	"strconv"
	"strings"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// DeploysTo links a github_repo to the workloads it ships, the supply-chain
// lineage that lets the reasoner say "this workload came from org/payments-api,
// an owned prod repo" rather than treating it as origin-less. The match
// strength is recorded on the edge so the reasoner can weigh it:
//
//   - medium — a container image is ghcr.io/<org>/<repo>..., or an image's
//     name equals a repo's short name AND the image reference shows the repo's
//     org publishes it (see imageNameEvidence).
//   - low    — the name is the only evidence (evidence=name_only): a workload
//     label, a compute service's name, or an image on a registry that says
//     nothing about who owns it. Also any name more than one repo shares
//     (ambiguous_repos=<n>): orgA/api and orgB/api cannot both ship "api".
//
// An image in a public registry namespace the repo's org does not own is never
// matched by name: docker.io/bitnami/redis is not built from acme/redis.
//
// Nothing here is high confidence. A GHCR package is named within its org, not
// after the repo that builds it (ghcr.io/acme/api can come from acme/monorepo),
// and the view holds no build provenance to tell the two apart.
type DeploysTo struct{}

func (DeploysTo) Name() string { return "deploys_to" }

func (DeploysTo) InterestedIn() []string {
	return []string{
		"github_repo",
		"k8s_pod", "k8s_deployment",
		"ecs_service", "lambda_function", "cloud_function",
		"cloudrun_service", "azure_webapp", "azure_function",
	}
}

func (r DeploysTo) Correlate(g Graph) []asset.Edge { return slices.Collect(r.Edges(g)) }

func (DeploysTo) Edges(g Graph) iter.Seq[asset.Edge] {
	return func(yield func(asset.Edge) bool) {

		for _, w := range g.Workloads() {
			for _, e := range workloadDeployEdges(g, w) {
				if !yield(e) {
					return
				}
			}
		}
		// Compute services (ECS, Lambda, Cloud Run, Azure Web Apps):
		// match by service/function name = repo short name. No image metadata
		// available for most; name is the only reliable signal.
		for _, svc := range g.ComputeServices() {
			seen := map[string]bool{}
			repos := g.ReposByName(svc.Name)
			for _, repo := range repos {
				if seen[repo.ID] {
					continue
				}
				seen[repo.ID] = true
				if !yield(demoteAmbiguous(nameOnlyEdge(repo, svc, "service_name"), len(repos))) {
					return
				}
			}
		}

	}
}

// workloadDeployEdges returns one edge per repo that matches the workload:
// the strongest evidence any of its images or labels gives for that repo, in
// repo order, so neither the image list's order nor the view's decides it.
func workloadDeployEdges(g Graph, w asset.Asset) []asset.Edge {
	best := map[string]asset.Edge{}
	offer := func(e asset.Edge) {
		if cur, ok := best[e.SrcID]; !ok || deployEvidenceRank(e) > deployEvidenceRank(cur) {
			best[e.SrcID] = e
		}
	}

	for _, img := range splitValues(w.Metadata["images"]) {
		if full, ok := ghcrRepo(img); ok {
			if repo, ok := g.RepoByFullName(full); ok {
				offer(deploysEdge(repo, w, "ghcr_image", confidenceMedium))
			}
			continue
		}
		host, namespace, name, ok := splitImageRef(img)
		if !ok {
			continue
		}
		var matched []asset.Edge
		for _, repo := range g.ReposByName(name) {
			switch imageNameEvidence(host, namespace, repo) {
			case imageOwned:
				matched = append(matched, deploysEdge(repo, w, imageMatchVia(repo, name), confidenceMedium))
			case imageUnproven:
				matched = append(matched, nameOnlyEdge(repo, w, imageMatchVia(repo, name)))
			}
		}
		for _, e := range matched {
			offer(demoteAmbiguous(e, len(matched)))
		}
	}

	// Standard k8s app labels. Add your own org's service-registry label here
	// too if you have one (e.g. "example.com/service-name") — it's an additional
	// signal alongside these, not a replacement for them.
	for _, label := range []string{
		"app.kubernetes.io/name",
		"app.kubernetes.io/part-of",
	} {
		repos := g.ReposByName(w.Tags[label])
		for _, repo := range repos {
			offer(demoteAmbiguous(nameOnlyEdge(repo, w, "label"), len(repos)))
		}
	}

	edges := make([]asset.Edge, 0, len(best))
	for _, e := range best {
		edges = append(edges, e)
	}
	slices.SortFunc(edges, func(a, b asset.Edge) int { return strings.Compare(a.SrcID, b.SrcID) })
	return edges
}

// deployEvidenceRank orders the candidate edges for one repo → workload link.
// Confidence decides; at equal confidence a GHCR path, which names the repo's
// org as well as its name, outranks a match on the short name alone.
func deployEvidenceRank(e asset.Edge) int {
	rank := 2 * confidenceRank[e.Properties["confidence"]]
	if e.Properties["matched_via"] == "ghcr_image" {
		rank++
	}
	return rank
}

// imageMatchVia records HOW a cloud-registry image name matched a repo, so the
// reasoner can tell an exact short-name hit from one that only landed after the
// "<domain>_" ownership prefix was stripped (see
// correlate.repoNameWithoutDomainPrefix). They grade alike — a name match is a
// convention either way — but they are not the same evidence, and flattening
// them would hide which convention the estate actually follows.
func imageMatchVia(repo asset.Asset, matchedName string) string {
	if strings.EqualFold(repoShortName(repo.ID), matchedName) {
		return "gcr_image"
	}
	return "gcr_image_domain_prefix"
}

func deploysEdge(repo, workload asset.Asset, via, confidence string) asset.Edge {
	return asset.Edge{
		SrcID: repo.ID, SrcType: "github_repo",
		DstID: workload.ID, DstType: workload.Type,
		EdgeType: EdgeDeploysTo,
		Properties: map[string]string{
			"origin":      edgeOrigin,
			"rule":        "deploys_to",
			"matched_via": via,
			"confidence":  confidence,
		},
	}
}

// nameOnlyEdge is a link whose whole evidence is that a name equals a repo's
// short name (or its prefix-stripped form). Nothing ties the workload to the
// repo's org, so it is a hint to verify, never an ownership statement.
func nameOnlyEdge(repo, workload asset.Asset, via string) asset.Edge {
	e := deploysEdge(repo, workload, via, confidenceLow)
	e.Properties["evidence"] = "name_only"
	return e
}

// demoteAmbiguous lowers a name match that more than one repo shares: the name
// then identifies none of them, whatever else the reference shows. Every
// candidate still gets its edge, with the count, so no winner is picked.
func demoteAmbiguous(e asset.Edge, repos int) asset.Edge {
	if repos < 2 {
		return e
	}
	e.Properties["confidence"] = confidenceLow
	e.Properties["ambiguous_repos"] = strconv.Itoa(repos)
	return e
}

// splitImageRef splits a non-GHCR image reference into its registry host, the
// namespace segments between host and image, and the image name (the last
// path segment, tag and digest removed), all lowercased. ok is false for GHCR
// (handled by ghcrRepo) and for a bare name with no namespace at all
// ("redis:7"), which is a Docker Hub official image.
func splitImageRef(image string) (host string, namespace []string, name string, ok bool) {
	segs := strings.Split(asset.NormalizeImageRef(image), "/")
	if len(segs) < 2 || segs[0] == "ghcr.io" {
		return "", nil, "", false
	}
	// A first segment is a registry host only when it looks like one; otherwise
	// the reference is Docker Hub shorthand ("bitnami/redis").
	host = "docker.io"
	if strings.ContainsAny(segs[0], ".:") || segs[0] == "localhost" {
		host, segs = segs[0], segs[1:]
	}
	name = segs[len(segs)-1]
	if name == "" || name == "." {
		return "", nil, "", false
	}
	return host, segs[:len(segs)-1], name, true
}

// What an image reference says about whether a repo's org publishes it.
const (
	imageForeign  = iota // public registry, a namespace that is not the repo's org
	imageUnproven        // unrecognised registry: no evidence either way
	imageOwned           // owner-push registry, or the repo's org is the namespace
)

// publicRegistries are hosts where anyone can publish under their own
// namespace, so an image there belongs to its namespace's owner.
var publicRegistries = map[string]bool{
	"docker.io": true, "index.docker.io": true, "registry-1.docker.io": true,
	"registry.hub.docker.com": true, "quay.io": true, "registry.k8s.io": true,
	"k8s.gcr.io": true, "public.ecr.aws": true, "mcr.microsoft.com": true,
	"docker.elastic.co": true, "nvcr.io": true, "lscr.io": true, "cgr.dev": true,
	"registry.gitlab.com": true,
}

// ownerPushRegistry reports whether host is a cloud registry only the owning
// project or account can push to (GCR, Artifact Registry, ECR, ACR) — the same
// set the GitHub image harvest treats as private.
func ownerPushRegistry(host string) bool {
	switch {
	case publicRegistries[host]:
		return false
	case host == "gcr.io", strings.HasSuffix(host, ".gcr.io"):
		return true
	case strings.HasSuffix(host, "-docker.pkg.dev"), strings.HasSuffix(host, ".azurecr.io"):
		return true
	}
	return strings.Contains(host, ".dkr.ecr.") && strings.HasSuffix(host, ".amazonaws.com")
}

// imageNameEvidence grades an image whose name matched repo's short name. The
// only ownership evidence an image reference carries is where it is hosted:
// the repo's GitHub org as a namespace segment, or an owner-push registry.
func imageNameEvidence(host string, namespace []string, repo asset.Asset) int {
	org, _, _ := strings.Cut(strings.ToLower(repo.ID), "/")
	switch {
	case slices.Contains(namespace, org), ownerPushRegistry(host):
		return imageOwned
	case publicRegistries[host]:
		return imageForeign
	}
	return imageUnproven
}

// ghcrRepo extracts the "org/name" a GitHub Container Registry image reference
// (ghcr.io/org/name[/path][:tag|@digest]) is published under, if it is one. The
// org is the owning GitHub org; the name is the package's, which equals the
// building repo's only by convention.
func ghcrRepo(image string) (string, bool) {
	const prefix = "ghcr.io/"
	if !strings.HasPrefix(image, prefix) {
		return "", false
	}
	path := image[len(prefix):]
	if i := strings.IndexByte(path, '@'); i >= 0 {
		path = path[:i]
	}
	if i := strings.IndexByte(path, ':'); i >= 0 {
		path = path[:i]
	}
	segs := strings.Split(path, "/")
	if len(segs) < 2 || segs[0] == "" || segs[1] == "" {
		return "", false
	}
	return segs[0] + "/" + segs[1], true
}
