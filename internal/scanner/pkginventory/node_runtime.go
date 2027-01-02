package pkginventory

import (
	"bytes"
	"fmt"
	"path"
	"strconv"
	"strings"
)

func nodeHeaderPackages(p string, data []byte) []InstalledPackage {
	values := map[string]int{}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != "#define" {
			continue
		}
		switch fields[1] {
		case "NODE_MAJOR_VERSION", "NODE_MINOR_VERSION", "NODE_PATCH_VERSION":
			n, err := strconv.Atoi(fields[2])
			if err != nil || n < 0 {
				return nil
			}
			values[fields[1]] = n
		}
	}
	if len(values) != 3 {
		return nil
	}
	return []InstalledPackage{{Ecosystem: "Node.js", Name: "node", Version: fmt.Sprintf("%d.%d.%d", values["NODE_MAJOR_VERSION"], values["NODE_MINOR_VERSION"], values["NODE_PATCH_VERSION"]), Source: p}}
}

func nodeBinaryPackages(p string, data []byte) []InstalledPackage {
	const marker = "node.js/v"
	for offset := 0; offset < len(data); {
		i := bytes.Index(data[offset:], []byte(marker))
		if i < 0 {
			break
		}
		i += offset
		offset = i + len(marker)
		end := bytes.IndexByte(data[offset:], 0)
		if end < 0 || end > 32 {
			continue
		}
		version := string(data[offset : offset+end])
		parts := strings.Split(version, ".")
		if len(parts) != 3 {
			continue
		}
		valid := true
		for _, part := range parts {
			if part == "" || strings.Trim(part, "0123456789") != "" {
				valid = false
			}
		}
		if valid {
			return []InstalledPackage{{Ecosystem: "Node.js", Name: "node", Version: version, Source: p}}
		}
	}
	return nil
}

func dedupeNodeRuntime(pkgs []InstalledPackage) []InstalledPackage {
	seen := map[string]int{}
	out := make([]InstalledPackage, 0, len(pkgs))
	for _, pkg := range pkgs {
		if pkg.Ecosystem == "Node.js" && pkg.Name == "node" {
			if i, ok := seen[pkg.Version]; ok {
				if path.Base(pkg.Source) == "node_version.h" {
					out[i] = pkg
				}
				continue
			}
			seen[pkg.Version] = len(out)
		}
		out = append(out, pkg)
	}
	return out
}
