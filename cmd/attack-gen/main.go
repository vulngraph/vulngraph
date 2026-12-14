// Command attack-gen regenerates docs/attack-coverage.md from the ATT&CK
// mapping in internal/checks/attack and the checks registry.
//
//	go run ./cmd/attack-gen
package main

import (
	"fmt"
	"os"

	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/internal/checks/attack"
)

const outPath = "docs/attack-coverage.md"

func main() {
	page, err := render()
	if err != nil {
		fmt.Fprintln(os.Stderr, "attack-gen:", err)
		os.Exit(1)
	}
	if err := os.WriteFile(outPath, []byte(page), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, "attack-gen:", err)
		os.Exit(1)
	}
}

func render() (string, error) {
	m, err := attack.Load()
	if err != nil {
		return "", fmt.Errorf("render: %w", err)
	}
	if err := attack.Validate(m); err != nil {
		return "", fmt.Errorf("render: %w", err)
	}
	reg := checks.Default()
	return attack.Render(m, func(id string) string {
		if c, ok := reg.ByID(id); ok {
			return c.Title
		}
		return id
	}), nil
}
