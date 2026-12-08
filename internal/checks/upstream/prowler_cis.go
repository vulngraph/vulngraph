package upstream

import (
	"fmt"
	"io/fs"
	"strings"
)

// path identifies the exact file used for control IDs and framework links.
// While filling a bundle it also names the next missing file.
type cisMapping struct {
	path, version, liveVersion string
	data                       ProwlerFramework
}

func readProwlerMapping(b fs.FS, path string) (ProwlerFramework, error) {
	raw, err := fs.ReadFile(b, path)
	if err != nil {
		return ProwlerFramework{}, err
	}
	pf, err := decodeProwler(raw)
	if err != nil {
		return ProwlerFramework{}, fmt.Errorf("%s: %w", path, err)
	}
	return pf, nil
}

func loadCISMapping(b fs.FS, provider, file, fileVersion, pin string) (cisMapping, error) {
	m := cisMapping{path: ProwlerFilePath(provider, file), version: fileVersion, liveVersion: fileVersion}
	var err error
	m.data, err = readProwlerMapping(b, m.path)
	if err != nil {
		return m, err
	}
	edition := cisEditionSuffix.FindStringSubmatch(strings.TrimSpace(m.data.Name))
	if edition == nil || sameVersion(edition[1], fileVersion) {
		// Older recorded bundles can omit the edition in the title. Keep
		// the historical version spelling for the same edition (7.0/7.0.0).
		return m, nil
	}
	m.version, m.liveVersion = edition[1], edition[1]
	if nearestAtMost([]string{m.version}, pin) != "" {
		return m, nil
	}

	// A later CIS edition at a compatibility filename can renumber controls,
	// even when all IDs are still present. Never join it to the old catalogue.
	archivedPins := map[string]string{"aws": "7.0.0", "kubernetes": "2.0.1", "gcp": "5.0.0"}
	if !sameVersion(archivedPins[provider], pin) || !sameVersion(fileVersion, pin) {
		return m, fmt.Errorf("%s now contains CIS %s; no verified mapping for pinned CIS %s", m.path, m.liveVersion, pin)
	}
	m.path = "prowler/" + ProwlerPre554 + "/" + provider + "/" + file
	m.data, err = readProwlerMapping(b, m.path)
	if err != nil {
		return m, err
	}
	archived := cisEditionSuffix.FindStringSubmatch(strings.TrimSpace(m.data.Name))
	if archived == nil || !sameVersion(archived[1], pin) {
		return m, fmt.Errorf("%s: expected archived CIS %s, got %q", m.path, pin, m.data.Name)
	}
	m.version = fileVersion
	return m, nil
}
