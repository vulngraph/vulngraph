package skill

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/vulngraph/vulngraph/internal/app/note"
)

var (
	nameRE     = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	versionRE  = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+-]*$`)
	xmlTagRE   = regexp.MustCompile(`</?[A-Za-z][^>]*>`)
	checkIDRE  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:/-]*\*?$`)
	assetTypRE = regexp.MustCompile(`^[a-z0-9_]+$`)
	toolRE     = regexp.MustCompile(`^[a-z0-9_]+$`)
)

// ValidName reports whether s is a skill name: lowercase letters, digits and
// single hyphens, at most MaxNameLen characters.
func ValidName(s string) bool { return len(s) <= MaxNameLen && nameRE.MatchString(s) }

// header is the YAML frontmatter as written.
type header struct {
	Name        string `yaml:"name"`
	Description string `yaml:"description"`
	Version     string `yaml:"version"`
	AppliesTo   struct {
		CheckIDs   []string `yaml:"check_ids"`
		AssetTypes []string `yaml:"asset_types"`
		Relations  []string `yaml:"relations"`
	} `yaml:"applies_to"`
	RequiresTools []string `yaml:"requires_tools"`
}

// Digest is the sha256 of a SKILL.md as stored (hex).
func Digest(content string) string {
	sum := sha256.Sum256([]byte(content))
	return hex.EncodeToString(sum[:])
}

// Normalize gives the text its stored form: LF line endings.
func Normalize(content string) string {
	return strings.ReplaceAll(strings.ReplaceAll(content, "\r\n", "\n"), "\r", "\n")
}

// Parse validates a SKILL.md and returns it. The digest is of the normalized
// text, so the same file digests the same wherever it was written. Every
// refusal is an InvalidError.
func Parse(raw string) (Skill, error) {
	content := Normalize(raw)
	if err := checkText(content); err != nil {
		return Skill{}, err
	}
	front, body, err := split(content)
	if err != nil {
		return Skill{}, err
	}
	var h header
	dec := yaml.NewDecoder(bytes.NewReader([]byte(front)))
	dec.KnownFields(true)
	if err := dec.Decode(&h); err != nil {
		return Skill{}, InvalidError{"the frontmatter is not valid YAML with only the known fields (name, description, version, applies_to, requires_tools): " + firstLine(err.Error())}
	}
	s := Skill{
		Manifest: Manifest{
			Name: h.Name, Description: h.Description, Version: h.Version,
			AppliesTo:     AppliesTo{CheckIDs: h.AppliesTo.CheckIDs, AssetTypes: h.AppliesTo.AssetTypes, Relations: h.AppliesTo.Relations},
			RequiresTools: h.RequiresTools,
		},
		Body: body, Content: content, Digest: Digest(content),
	}
	if err := validate(s); err != nil {
		return Skill{}, err
	}
	return s, nil
}

// checkText refuses invalid UTF-8 and control, format, line-separator and
// private-use characters (zero-width spaces, bidi overrides, escapes), which hide text from a reviewer
// while an agent still reads it. Newlines and tabs are allowed.
func checkText(s string) error {
	if !utf8.ValidString(s) {
		return InvalidError{"the file is not valid UTF-8"}
	}
	for _, r := range s {
		if r == '\n' || r == '\t' {
			continue
		}
		if r == '\u2028' || r == '\u2029' || unicode.In(r, unicode.Cc, unicode.Cf, unicode.Co) {
			return InvalidError{fmt.Sprintf("the file holds a control, invisible formatting, line-separator or private-use character (U+%04X)", r)}
		}
	}
	return nil
}

// split separates the frontmatter from the body.
func split(content string) (front, body string, err error) {
	rest, ok := strings.CutPrefix(content, "---\n")
	if !ok {
		return "", "", InvalidError{"the file must start with a --- line that opens the frontmatter"}
	}
	front, body, ok = strings.Cut(rest, "\n---\n")
	if !ok {
		front, ok = strings.CutSuffix(rest, "\n---")
		if !ok {
			return "", "", InvalidError{"the frontmatter must be closed by a --- line"}
		}
		body = ""
	}
	if len(front) > MaxFrontmatterBytes {
		return "", "", InvalidError{fmt.Sprintf("the frontmatter may be at most %d bytes", MaxFrontmatterBytes)}
	}
	return front, strings.TrimLeft(body, "\n"), nil
}

func validate(s Skill) error {
	switch {
	case !ValidName(s.Name):
		return InvalidError{fmt.Sprintf("name must be lowercase letters, digits and single hyphens, at most %d characters", MaxNameLen)}
	case strings.TrimSpace(s.Description) == "":
		return InvalidError{"description is required"}
	case len(s.Description) > MaxDescriptionLen:
		return InvalidError{fmt.Sprintf("description may be at most %d bytes", MaxDescriptionLen)}
	case xmlTagRE.MatchString(s.Description):
		return InvalidError{"description may not contain XML or HTML tags"}
	case s.Version == "" || len(s.Version) > MaxVersionLen || !versionRE.MatchString(s.Version):
		return InvalidError{fmt.Sprintf("version is required: letters, digits, . _ + -, at most %d characters", MaxVersionLen)}
	case strings.TrimSpace(s.Body) == "":
		return InvalidError{"the body is empty"}
	case len(s.Body) > MaxBodyBytes:
		return InvalidError{fmt.Sprintf("the body may be at most %d bytes", MaxBodyBytes)}
	}
	for _, l := range []struct {
		field   string
		entries []string
		ok      func(string) bool
		want    string
	}{
		{"applies_to.check_ids", s.AppliesTo.CheckIDs, checkIDRE.MatchString, "a check id, optionally ending in * for a prefix"},
		{"applies_to.asset_types", s.AppliesTo.AssetTypes, assetTypRE.MatchString, "lowercase letters, digits and underscores"},
		{"applies_to.relations", s.AppliesTo.Relations, func(r string) bool { return r != note.RelationNote && note.ValidRelation(r) }, "a claim relation such as deploys_from"},
		{"requires_tools", s.RequiresTools, toolRE.MatchString, "an MCP tool name"},
	} {
		if len(l.entries) > MaxListEntries {
			return InvalidError{fmt.Sprintf("%s may hold at most %d entries", l.field, MaxListEntries)}
		}
		for _, e := range l.entries {
			if e == "" || len(e) > MaxEntryLen || !l.ok(e) {
				return InvalidError{fmt.Sprintf("%s entry %q must be %s", l.field, e, l.want)}
			}
		}
	}
	return nil
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(s, "\n")
	return line
}
