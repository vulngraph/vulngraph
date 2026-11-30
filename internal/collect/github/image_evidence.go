package github

import (
	"fmt"
	"path"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// How a repository's files name an image, on the declared_image_build row's
// build_evidence key. A file that mentions an image says nothing about who
// built it — a gitops repo's values file and a README mention it too — so a
// reference is the weakest evidence and a build site the strongest.
const (
	// evidenceBuildPush: a GitHub Actions workflow step pushes the image
	// (docker/build-push-action with push enabled, docker/buildah/podman
	// push, docker build --push, ko).
	evidenceBuildPush = "build_push"
	// evidenceComposeBuild: a compose service has both build: and image:.
	evidenceComposeBuild = "compose_build"
	// evidenceReference: the image path is written in a file, nothing more.
	evidenceReference = "reference"
)

func evidenceRank(kind string) int {
	switch kind {
	case evidenceBuildPush:
		return 2
	case evidenceComposeBuild:
		return 1
	default:
		return 0
	}
}

// imageEvidence is the strongest way one repository names one image.
type imageEvidence struct {
	Kind string
	// Path is the file holding the evidence.
	Path string
	// Dockerfile is the Dockerfile the build site names, as a repository
	// path; empty when it names none that can be resolved statically.
	Dockerfile string
}

// stronger reports whether e should replace prev as an image's evidence.
// Among equals a named Dockerfile beats none, then the alphabetically first
// one and the alphabetically first path win, so the row is stable across
// syncs whatever order files and jobs are visited in.
func (e imageEvidence) stronger(prev imageEvidence) bool {
	if evidenceRank(e.Kind) != evidenceRank(prev.Kind) {
		return evidenceRank(e.Kind) > evidenceRank(prev.Kind)
	}
	if (e.Dockerfile == "") != (prev.Dockerfile == "") {
		return e.Dockerfile != ""
	}
	if e.Path != prev.Path {
		return e.Path < prev.Path
	}
	return e.Dockerfile < prev.Dockerfile
}

// isDockerfile reports whether a repository path is a container build recipe
// by name: Dockerfile, Dockerfile.<x>, <x>.dockerfile, Containerfile. A name
// whose extension the harvest already sweeps (Dockerfile.md) stays an ordinary
// harvested file.
func isDockerfile(p string) bool {
	base := path.Base(p)
	switch {
	case base == "Dockerfile", base == "Containerfile", strings.HasSuffix(strings.ToLower(base), ".dockerfile"):
		return true
	case strings.HasPrefix(base, "Dockerfile."), strings.HasPrefix(base, "Containerfile."):
		return !harvestExtensions[strings.ToLower(path.Ext(base))]
	}
	return false
}

var dockerfileFromRE = regexp.MustCompile(`(?im)^\s*FROM\s+\S`)

// isBuildRecipe reports whether a Dockerfile's content has a FROM instruction.
// That is all that is read from it: the image a FROM names is a base image the
// repository consumes, never the image it builds.
func isBuildRecipe(content string) bool {
	return dockerfileFromRE.MatchString(content)
}

func isWorkflowPath(p string) bool {
	return strings.HasPrefix(p, ".github/workflows/") && (strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".yaml"))
}

func isComposePath(p string) bool {
	base := strings.ToLower(path.Base(p))
	if !strings.HasSuffix(base, ".yml") && !strings.HasSuffix(base, ".yaml") {
		return false
	}
	return strings.HasPrefix(base, "docker-compose") || strings.HasPrefix(base, "compose")
}

// imageBuildSites returns the images one file builds, keyed by image path.
// Only workflow and compose files can hold a build site; a file that does not
// parse holds none, which leaves its images as references.
func imageBuildSites(filePath, content, repoFullName string) map[string]imageEvidence {
	var doc map[string]any
	switch {
	case isWorkflowPath(filePath):
		if yaml.Unmarshal([]byte(content), &doc) != nil {
			return nil
		}
		return workflowBuildSites(filePath, doc, repoFullName)
	case isComposePath(filePath):
		if yaml.Unmarshal([]byte(content), &doc) != nil {
			return nil
		}
		return composeBuildSites(filePath, doc)
	}
	return nil
}

var (
	// pushCommandRE matches a shell command that publishes an image.
	pushCommandRE = regexp.MustCompile(`\b(?:docker\s+(?:image\s+)?push\b|docker\s+(?:buildx\s+)?build\b.*\s--push\b|(?:buildah|podman)\s+push\b|ko\s+(?:build|publish|apply|resolve)\b)`)
	koCommandRE   = regexp.MustCompile(`\bko\s+(?:build|publish|apply|resolve)\b`)
	shellAssignRE = regexp.MustCompile(`(?m)^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=["']?([^\s"']+)`)
	shellVarRE    = regexp.MustCompile(`\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?`)
	envExprRE     = regexp.MustCompile(`\$\{\{\s*env\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}`)
	repoExprRE    = regexp.MustCompile(`\$\{\{\s*github\.repository\s*\}\}`)
	ownerExprRE   = regexp.MustCompile(`\$\{\{\s*github\.repository_owner\s*\}\}`)
)

// workflowBuildSites finds the images a workflow's steps push. A
// docker/build-push-action step names them in tags:, or takes them from a
// docker/metadata-action step in the same job; a run: step names them on the
// line of its push command.
func workflowBuildSites(filePath string, doc map[string]any, repoFullName string) map[string]imageEvidence {
	out := map[string]imageEvidence{}
	note := func(text, dockerfile string) {
		for _, img := range HarvestImageRefs([]byte(text)) {
			ev := imageEvidence{Kind: evidenceBuildPush, Path: filePath, Dockerfile: dockerfile}
			if prev, ok := out[img]; !ok || ev.stronger(prev) {
				out[img] = ev
			}
		}
	}
	workflowEnv := stringMap(doc["env"])
	jobs, _ := doc["jobs"].(map[string]any)
	for _, rawJob := range jobs {
		job, _ := rawJob.(map[string]any)
		jobEnv := stringMap(job["env"])
		steps, _ := job["steps"].([]any)
		var metadataImages, pushedDockerfiles []string
		for _, rawStep := range steps {
			step, _ := rawStep.(map[string]any)
			env := mergedEnv(workflowEnv, jobEnv, stringMap(step["env"]))
			expand := func(s string) string { return expandWorkflowText(s, env, repoFullName) }
			uses, _ := step["uses"].(string)
			with, _ := step["with"].(map[string]any)
			switch {
			case strings.HasPrefix(uses, "docker/metadata-action@"):
				metadataImages = append(metadataImages, expand(scalarText(with["images"])))
			case strings.HasPrefix(uses, "docker/build-push-action@"):
				if !pushEnabled(with["push"]) {
					continue
				}
				// file: is relative to the repository, and defaults to the
				// context's Dockerfile.
				dockerfile := repoPath(scalarText(with["file"]))
				if scalarText(with["file"]) == "" {
					dockerfile = repoPath(scalarText(with["context"]), "Dockerfile")
				}
				pushedDockerfiles = append(pushedDockerfiles, dockerfile)
				note(expand(scalarText(with["tags"])), dockerfile)
			}
			run, _ := step["run"].(string)
			if run == "" {
				continue
			}
			script := strings.ReplaceAll(run, "\\\n", " ")
			for _, m := range shellAssignRE.FindAllStringSubmatch(script, -1) {
				env[m[1]] = m[2]
			}
			for _, line := range strings.Split(script, "\n") {
				if !pushCommandRE.MatchString(line) {
					continue
				}
				note(expand(line), "")
				if koCommandRE.MatchString(line) {
					note(expand(env["KO_DOCKER_REPO"]), "")
				}
			}
		}
		// docker/metadata-action only computes tags; the images are pushed
		// when a build-push step in the same job pushes them.
		if len(pushedDockerfiles) > 0 {
			for _, images := range metadataImages {
				note(images, pushedDockerfiles[0])
			}
		}
	}
	return out
}

// composeBuildSites finds compose services that both build and name an image.
func composeBuildSites(filePath string, doc map[string]any) map[string]imageEvidence {
	out := map[string]imageEvidence{}
	services, _ := doc["services"].(map[string]any)
	for _, rawService := range services {
		service, _ := rawService.(map[string]any)
		image, _ := service["image"].(string)
		if image == "" || service["build"] == nil {
			continue
		}
		// build: is a context directory, or a mapping whose dockerfile: is
		// relative to its context:. Both are relative to the compose file.
		context, file := scalarText(service["build"]), "Dockerfile"
		if build, ok := service["build"].(map[string]any); ok {
			context = scalarText(build["context"])
			if named := scalarText(build["dockerfile"]); named != "" {
				file = named
			}
		}
		ev := imageEvidence{Kind: evidenceComposeBuild, Path: filePath, Dockerfile: repoPath(path.Dir(filePath), context, file)}
		for _, img := range HarvestImageRefs([]byte(image)) {
			if prev, ok := out[img]; !ok || ev.stronger(prev) {
				out[img] = ev
			}
		}
	}
	return out
}

// repoPath joins parts into a repository-relative path. A part that is an
// expression, a URL or absolute, or a result outside the repository, cannot be
// resolved statically and yields nothing.
func repoPath(parts ...string) string {
	for _, part := range parts {
		if strings.ContainsAny(part, "${") || strings.Contains(part, "://") || path.IsAbs(part) {
			return ""
		}
	}
	joined := path.Join(parts...)
	if joined == "" || joined == "." || joined == ".." || strings.HasPrefix(joined, "../") {
		return ""
	}
	return joined
}

// pushEnabled reports whether a build-push-action step may push. An expression
// (push: ${{ github.event_name != 'pull_request' }}) is a conditional push,
// which is still a push site; absent means the action's default, false.
func pushEnabled(v any) bool {
	switch p := v.(type) {
	case bool:
		return p
	case string:
		return p != "" && !strings.EqualFold(strings.TrimSpace(p), "false")
	}
	return false
}

// expandWorkflowText substitutes what a workflow file fixes statically: env
// values, and the repository the workflow lives in (lowercased, as an image
// path must be). Anything else stays an unexpanded expression, which the
// image pattern does not match.
func expandWorkflowText(s string, env map[string]string, repoFullName string) string {
	repo := strings.ToLower(repoFullName)
	owner, _, _ := strings.Cut(repo, "/")
	for range 2 {
		s = envExprRE.ReplaceAllStringFunc(s, func(m string) string {
			if v, ok := env[envExprRE.FindStringSubmatch(m)[1]]; ok {
				return v
			}
			return m
		})
		s = repoExprRE.ReplaceAllString(s, repo)
		s = ownerExprRE.ReplaceAllString(s, owner)
		s = shellVarRE.ReplaceAllStringFunc(s, func(m string) string {
			if v, ok := env[shellVarRE.FindStringSubmatch(m)[1]]; ok {
				return v
			}
			return m
		})
	}
	return s
}

func mergedEnv(layers ...map[string]string) map[string]string {
	out := map[string]string{}
	for _, layer := range layers {
		for k, v := range layer {
			out[k] = v
		}
	}
	return out
}

// stringMap reads a YAML mapping of scalars; anything else is empty.
func stringMap(v any) map[string]string {
	m, _ := v.(map[string]any)
	out := make(map[string]string, len(m))
	for k, val := range m {
		out[k] = scalarText(val)
	}
	return out
}

// scalarText renders a YAML scalar, or a sequence of them one per line (tags:
// and images: accept both); a mapping or nil is empty.
func scalarText(v any) string {
	switch t := v.(type) {
	case nil, map[string]any:
		return ""
	case string:
		return t
	case []any:
		parts := make([]string, 0, len(t))
		for _, item := range t {
			parts = append(parts, scalarText(item))
		}
		return strings.Join(parts, "\n")
	}
	return fmt.Sprint(v)
}
