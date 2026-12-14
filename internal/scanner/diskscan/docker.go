package diskscan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"sort"
	"strings"
)

// The Docker engine records every image it holds in one small JSON file. Its
// repo-digest entries ("name@sha256:...") are the manifest digests the image
// sweep pulls by, so the images a VM runs can be listed from the disk without an
// agent. Only this file is read, never the engine's layer store.
const (
	dockerRepositoriesPath = "var/lib/docker/image/overlay2/repositories.json"
	maxDockerRepositories  = 4 << 20
	maxDockerImages        = 500
)

// ContainerImage is an image the disk's Docker engine holds, by the registry
// digest it was pulled with.
type ContainerImage struct {
	Ref    string `json:"ref"`
	Digest string `json:"digest"`
}

// readDockerImages lists the Docker images on the disk. Absent means no Docker
// engine state was found (none, and no gap). The gap is "" when every image the
// engine lists is accounted for, and says why not otherwise: an image with no
// registry digest (built locally) cannot be pulled and scanned, and a file that
// cannot be read or parsed leaves the list unknown.
func readDockerImages(ctx context.Context, raw RawFS) (images []ContainerImage, gap string) {
	ino, found, err := lookupPath(raw, dockerRepositoriesPath)
	if err != nil {
		return nil, "the Docker image list could not be located: " + err.Error()
	}
	if !found {
		return nil, ""
	}
	mode, size, err := raw.Stat(ino)
	if err != nil || mode&modeFmt != modeReg {
		return nil, "the Docker image list is not a readable file"
	}
	if size > maxDockerRepositories {
		return nil, fmt.Sprintf("the Docker image list is %d bytes, over the %d byte cap", size, maxDockerRepositories)
	}
	data, err := io.ReadAll(&inodeReader{ctx: ctx, raw: raw, ino: ino, size: size})
	if err != nil {
		return nil, "the Docker image list could not be read: " + err.Error()
	}
	return parseDockerRepositories(data)
}

var dockerManifestDigest = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

// parseDockerRepositories reads repositories.json:
// {"Repositories": {"<repo>": {"<repo>:<tag>": "<image id>", "<repo>@sha256:<digest>": "<image id>"}}}.
func parseDockerRepositories(data []byte) ([]ContainerImage, string) {
	var doc struct {
		Repositories map[string]map[string]string `json:"Repositories"`
	}
	if err := json.Unmarshal(data, &doc); err != nil || doc.Repositories == nil {
		return nil, "the Docker image list could not be parsed"
	}
	var out []ContainerImage
	seen := map[string]bool{}
	unpullable := map[string]bool{}
	capped := false
	repos := make([]string, 0, len(doc.Repositories))
	for r := range doc.Repositories {
		repos = append(repos, r)
	}
	sort.Strings(repos)
	for _, repo := range repos {
		entries := doc.Repositories[repo]
		tagOf := map[string]string{} // image id -> a tag naming it
		for ref, id := range entries {
			if !strings.Contains(ref, "@") {
				if cur, ok := tagOf[id]; !ok || ref < cur {
					tagOf[id] = ref
				}
			}
		}
		withDigest := map[string]bool{}
		refs := make([]string, 0, len(entries))
		for ref := range entries {
			refs = append(refs, ref)
		}
		sort.Strings(refs)
		for _, ref := range refs {
			id := entries[ref]
			name, digest, ok := strings.Cut(ref, "@")
			if !ok || !dockerManifestDigest.MatchString(digest) {
				continue
			}
			withDigest[id] = true
			if seen[digest] {
				continue
			}
			if len(out) >= maxDockerImages {
				capped = true
				continue
			}
			seen[digest] = true
			display := name
			if tag, ok := tagOf[id]; ok {
				display = tag
			}
			out = append(out, ContainerImage{Ref: qualifyDockerRef(display), Digest: digest})
		}
		for _, id := range entries {
			if !withDigest[id] {
				unpullable[id] = true
			}
		}
	}
	var notes []string
	if n := len(unpullable); n > 0 {
		notes = append(notes, fmt.Sprintf("%d images have no registry digest (built on the host or loaded from a file) and cannot be scanned", n))
	}
	if capped {
		notes = append(notes, fmt.Sprintf("more than %d images; the rest were not kept", maxDockerImages))
	}
	return out, strings.Join(notes, "; ")
}

// lookupPath resolves a slash-separated path from the root without following a
// symlink. found is false when a component does not exist.
func lookupPath(raw RawFS, p string) (ino uint64, found bool, err error) {
	ino = raw.Root()
	for _, part := range strings.Split(p, "/") {
		next, err := raw.Lookup(ino, part)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return 0, false, nil
			}
			return 0, false, fmt.Errorf("lookupPath %s: %w", p, err)
		}
		mode, _, err := raw.Stat(next)
		if err != nil {
			return 0, false, fmt.Errorf("lookupPath %s: %w", p, err)
		}
		if mode&modeFmt == modeLink {
			return 0, false, nil
		}
		ino = next
	}
	return ino, true, nil
}

// qualifyDockerRef spells out the registry Docker leaves implicit in a familiar
// name ("nginx" is docker.io/library/nginx), so the image sweep can pull it.
func qualifyDockerRef(ref string) string {
	first, rest, hasSlash := strings.Cut(ref, "/")
	switch {
	case !hasSlash:
		return "docker.io/library/" + ref
	case strings.ContainsAny(first, ".:") || first == "localhost":
		return ref
	default:
		return "docker.io/" + first + "/" + rest
	}
}
