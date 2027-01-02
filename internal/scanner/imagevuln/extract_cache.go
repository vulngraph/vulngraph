package imagevuln

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/scanner/contentscan"
	"github.com/vulngraph/vulngraph/internal/scanner/pkginventory"
)

// ExtractSchemaVersion changes when immutable extraction semantics change.
const ExtractSchemaVersion = 2

const maxExtractedBytes = 32 << 20

// ExtractedImage is the immutable inventory obtained from a complete walk.
type ExtractedImage struct {
	Installed           []pkginventory.InstalledPackage
	HasOSRelease        bool
	OSEcosystem         string
	StaticOSGap         string
	StaticOSDetail      string
	LanguageGap         string
	Base                BaseIdentity
	Source              SourceIdentity
	Executables         Executables
	ContentScanned      bool
	Content             contentscan.Result
	ManifestCommit      string
	HasManifestRevision bool
}

type ExtractCache interface {
	Get(ctx context.Context, digest, fingerprint string) (ExtractedImage, bool, error)
	Put(ctx context.Context, digest, fingerprint string, img ExtractedImage) error
}

func (s *Scanner) WithExtractCache(cache ExtractCache, fingerprint string) *Scanner {
	s.cache, s.fingerprint = cache, fingerprint
	return s
}

type extractedEnvelope struct {
	Version int            `json:"version"`
	Image   ExtractedImage `json:"image"`
}

func MarshalExtracted(img ExtractedImage) ([]byte, error) {
	data, err := json.Marshal(extractedEnvelope{Version: ExtractSchemaVersion, Image: img})
	if err != nil {
		return nil, fmt.Errorf("MarshalExtracted: %w", err)
	}
	if len(data) > maxExtractedBytes {
		return nil, fmt.Errorf("MarshalExtracted: inventory exceeds %d bytes", maxExtractedBytes)
	}
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write(data); err != nil {
		return nil, fmt.Errorf("MarshalExtracted: gzip: %w", err)
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("MarshalExtracted: gzip close: %w", err)
	}
	return buf.Bytes(), nil
}

func UnmarshalExtracted(data []byte) (ExtractedImage, error) {
	r, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return ExtractedImage{}, fmt.Errorf("UnmarshalExtracted: gzip: %w", err)
	}
	defer func() { _ = r.Close() }()
	raw, err := io.ReadAll(io.LimitReader(r, maxExtractedBytes+1))
	if err != nil {
		return ExtractedImage{}, fmt.Errorf("UnmarshalExtracted: read: %w", err)
	}
	if len(raw) > maxExtractedBytes {
		return ExtractedImage{}, fmt.Errorf("UnmarshalExtracted: inventory exceeds %d bytes", maxExtractedBytes)
	}
	var envelope extractedEnvelope
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return ExtractedImage{}, fmt.Errorf("UnmarshalExtracted: JSON: %w", err)
	}
	if envelope.Version != ExtractSchemaVersion || envelope.Image.Base.Source == "" ||
		envelope.Image.StaticOSGap == asset.CVEGapScanIncomplete || envelope.Image.LanguageGap != "" || !envelope.Image.Executables.Complete ||
		(envelope.Image.ContentScanned && !envelope.Image.Content.Complete) {
		return ExtractedImage{}, fmt.Errorf("UnmarshalExtracted: invalid or incomplete inventory")
	}
	return envelope.Image, nil
}
