package main

import (
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/vulngraph/vulngraph/internal/scanner/imagevuln"
)

func imageExtractFingerprint(getenv func(string) string, maxStream int64) (string, error) {
	h := sha256.New()
	enabled := strings.ToLower(strings.TrimSpace(getenv("IMAGE_CONTENT_SCAN")))
	_, _ = fmt.Fprintf(h, "version=%d\nstream=%d\ncontent=%s\n", imagevuln.ExtractSchemaVersion, maxStream, enabled)
	if enabled == "on" || enabled == "true" || enabled == "1" {
		for _, key := range []string{"IMAGE_MALWARE_SHA256_FILE", "MALWARE_RULES_FILE"} {
			path := strings.TrimSpace(getenv(key))
			_, _ = fmt.Fprintf(h, "%s=", key)
			if path == "" {
				_, _ = io.WriteString(h, "unset\n")
				continue
			}
			f, err := os.Open(path)
			if err != nil {
				return "", fmt.Errorf("fingerprint %s: %w", key, err)
			}
			fileHash := sha256.New()
			_, err = io.Copy(fileHash, f)
			closeErr := f.Close()
			if err != nil {
				return "", fmt.Errorf("fingerprint %s: %w", key, err)
			}
			if closeErr != nil {
				return "", fmt.Errorf("fingerprint %s: close: %w", key, closeErr)
			}
			_, _ = fmt.Fprintf(h, "%x\n", fileHash.Sum(nil))
		}
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}
