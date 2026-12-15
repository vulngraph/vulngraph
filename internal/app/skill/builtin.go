package skill

import (
	"embed"
	"fmt"
	"sort"
)

//go:embed builtin/*.md
var builtinFS embed.FS

// Builtins parses the skills shipped in the binary. A file that does not parse
// is an error: a release never ships a skill the validator refuses.
func Builtins() ([]Skill, error) {
	files, err := builtinFS.ReadDir("builtin")
	if err != nil {
		return nil, fmt.Errorf("Builtins: %w", err)
	}
	out := make([]Skill, 0, len(files))
	for _, f := range files {
		raw, err := builtinFS.ReadFile("builtin/" + f.Name())
		if err != nil {
			return nil, fmt.Errorf("Builtins: %w", err)
		}
		s, err := Parse(string(raw))
		if err != nil {
			return nil, fmt.Errorf("Builtins: %s: %w", f.Name(), err)
		}
		if f.Name() != s.Name+".md" {
			return nil, fmt.Errorf("Builtins: %s: the file name must be the skill name, %s.md", f.Name(), s.Name)
		}
		out = append(out, s)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}
