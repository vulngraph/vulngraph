package pkginventory

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

func parseLockfile(kind ManifestKind, p string, data []byte) ([]InstalledPackage, error) {
	if len(data) > maxLangManifestBytes {
		return nil, fmt.Errorf("parse %s: manifest exceeds size limit", p)
	}
	switch kind {
	case KindNpmLock:
		var lock struct {
			Packages map[string]struct {
				Version string `json:"version"`
			} `json:"packages"`
		}
		if err := json.Unmarshal(data, &lock); err != nil || lock.Packages == nil {
			return nil, fmt.Errorf("parse %s: invalid package lock", p)
		}
		var out []InstalledPackage
		for key, item := range lock.Packages {
			if key == "" || item.Version == "" || !strings.Contains(key, "node_modules/") {
				continue
			}
			name := key
			if i := strings.LastIndex(key, "node_modules/"); i >= 0 {
				name = key[i+len("node_modules/"):]
			}
			out = append(out, InstalledPackage{Ecosystem: "npm", Name: name, Version: item.Version, Source: p})
		}
		return out, nil
	case KindPnpmLock:
		var lock struct {
			Packages map[string]yaml.Node `yaml:"packages"`
		}
		if err := yaml.Unmarshal(data, &lock); err != nil {
			return nil, fmt.Errorf("parse %s: %w", p, err)
		}
		var out []InstalledPackage
		for key := range lock.Packages {
			name, version := pnpmIdentity(key)
			if name != "" && version != "" {
				out = append(out, InstalledPackage{Ecosystem: "npm", Name: name, Version: version, Source: p})
			}
		}
		return out, nil
	default:
		return parseLineLock(kind, p, data)
	}
}

func pnpmIdentity(key string) (string, string) {
	key = strings.TrimPrefix(key, "/")
	key, _, _ = strings.Cut(key, "(")
	start := 0
	if strings.HasPrefix(key, "@") {
		slash := strings.IndexByte(key, '/')
		if slash < 0 {
			return "", ""
		}
		start = slash + 1
	}
	i := strings.IndexByte(key[start:], '@')
	if i >= 0 {
		i += start
	}
	if i <= 0 {
		return "", ""
	}
	name, version := key[:i], key[i+1:]
	version, _, _ = strings.Cut(version, "_")
	if !numericVersion(version) {
		return "", ""
	}
	return name, version
}

func numericVersion(v string) bool { return len(v) > 0 && v[0] >= '0' && v[0] <= '9' }

func parseLineLock(kind ManifestKind, p string, data []byte) ([]InstalledPackage, error) {
	var out []InstalledPackage
	var name, version string
	var active, specs bool
	eco := "PyPI"
	if kind == KindCargoLock {
		eco = "crates.io"
	}
	if kind == KindYarnLock || kind == KindPnpmLock {
		eco = "npm"
	}
	if kind == KindGemfileLock {
		eco = "RubyGems"
	}
	flush := func() {
		if name != "" && version != "" {
			out = append(out, InstalledPackage{Ecosystem: eco, Name: name, Version: version, Source: p})
		}
		name, version = "", ""
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 4096), 1<<20)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		trim := strings.TrimSpace(line)
		switch kind {
		case KindPyRequirements:
			if strings.HasPrefix(trim, "#") || strings.HasPrefix(trim, "-") {
				continue
			}
			trim, _, _ = strings.Cut(trim, "#")
			trim, _, _ = strings.Cut(trim, ";")
			trim = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(trim), "\\"))
			left, right, ok := strings.Cut(trim, "==")
			if ok {
				left, _, _ = strings.Cut(left, "[")
				if fields := strings.Fields(right); len(fields) > 0 {
					right = fields[0]
				}
				name, version = strings.TrimSpace(left), strings.TrimSpace(right)
				flush()
			}
		case KindUvLock, KindPoetryLock, KindCargoLock:
			if trim == "[[package]]" {
				flush()
				active = true
				continue
			}
			if strings.HasPrefix(trim, "[") {
				active = false
				continue
			}
			if !active {
				continue
			}
			key, value, ok := strings.Cut(trim, "=")
			if !ok {
				continue
			}
			value, ok = tomlString(value)
			if !ok {
				continue
			}
			switch strings.TrimSpace(key) {
			case "name":
				name = value
			case "version":
				version = value
			}
		case KindYarnLock:
			if line != "" && line[0] != ' ' && strings.HasSuffix(trim, ":") {
				flush()
				selector := strings.Trim(strings.Split(strings.TrimSuffix(trim, ":"), ",")[0], "\"'")
				i := strings.Index(selector[boolInt(strings.HasPrefix(selector, "@")):], "@")
				if i >= 0 {
					name = selector[:i+boolInt(strings.HasPrefix(selector, "@"))]
				}
				continue
			}
			if strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   ") && strings.HasPrefix(trim, "version ") {
				version = strings.Trim(strings.TrimSpace(strings.TrimPrefix(trim, "version ")), "\"'")
			}
			if strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "   ") && strings.HasPrefix(trim, "version:") {
				version = strings.Trim(strings.TrimSpace(strings.TrimPrefix(trim, "version:")), "\"'")
			}
		case KindGemfileLock:
			if line == "GEM" {
				active = true
				specs = false
				continue
			}
			if len(line) > 0 && line[0] != ' ' {
				active = false
				specs = false
			}
			if active && line == "  specs:" {
				specs = true
				continue
			}
			if specs && strings.HasPrefix(line, "    ") && !strings.HasPrefix(line, "     ") {
				left, right, ok := strings.Cut(strings.TrimSpace(line), " (")
				if ok {
					name, version = left, strings.TrimSuffix(right, ")")
					if i := strings.IndexByte(version, '-'); i >= 0 {
						platform := version[i+1:]
						for _, prefix := range []string{"x86", "x64", "arm", "aarch64", "java", "mswin", "mingw", "universal", "darwin", "linux"} {
							if strings.HasPrefix(platform, prefix) {
								version = version[:i]
								break
							}
						}
					}
					flush()
				}
			}
		}
	}
	flush()
	if err := sc.Err(); err != nil {
		return out, fmt.Errorf("parse %s: %w", p, err)
	}
	return out, nil
}

func tomlString(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 2 || (s[0] != '\'' && s[0] != '"') {
		return "", false
	}
	quote := s[0]
	for i := 1; i < len(s); i++ {
		if quote == '"' && s[i] == '\\' {
			i++
			continue
		}
		if s[i] != quote {
			continue
		}
		tail := strings.TrimSpace(s[i+1:])
		if tail != "" && !strings.HasPrefix(tail, "#") {
			return "", false
		}
		if quote == '\'' {
			return s[1:i], true
		}
		v, err := strconv.Unquote(s[:i+1])
		return v, err == nil
	}
	return "", false
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
