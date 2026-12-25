package asset

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"sort"
	"strconv"
	"strings"
	"time"
)

// hashVersion prefixes the content hash input so a change to what is hashed,
// or to how, invalidates every stored fingerprint without a migration. Bumping
// it makes each connector's next sync treat all its assets as changed, once.
//
// v2: every field is length-prefixed and each map is preceded by its entry
// count. v1 separated fields with newlines and wrote Tags and Metadata as two
// runs of key=value lines with nothing between them, so moving a key from one
// map to the other, or a value that contained a newline, produced the same
// hash as a different asset. An asset whose hash did not move is not written.
const hashVersion = "asset:v2"

// ContentHash computes a stable 8-byte (16 hex char) SHA-256 over an asset's
// semantic fields. Excludes operational timestamps (DiscoveredAt, LastSeen) and
// score outputs (RiskScore IS included since CIEM scores it based on IAM policy
// analysis — it reflects the asset's security posture, not enrichment state).
//
// The encoding is injective: two assets hash the same input only if every
// hashed field is equal. Map keys are sorted so insertion order never matters.
func ContentHash(a Asset) string {
	sum := sha256.Sum256([]byte(contentHashInput(a)))
	return hex.EncodeToString(sum[:8]) // 64-bit — collision probability negligible at ~100k-asset scale
}

// contentHashInput is the canonical encoding ContentHash hashes. The load-set
// digest hashes it whole: a write left out on the strength of a digest must
// not rest on a 64-bit truncation that a chosen tag value could collide.
func contentHashInput(a Asset) string {
	var b strings.Builder
	for _, field := range []string{hashVersion, a.ID, a.Name, a.Type, string(a.Provider), a.Region,
		a.AccountID, a.Endpoint, a.PublicIP, a.PrivateIP, a.Domain} {
		writeField(&b, field)
	}
	writeMap(&b, a.Tags)
	writeMap(&b, hashMetadata(a.Metadata))
	writeField(&b, strconv.Itoa(int(a.RiskScore)))
	return b.String()
}

// ObservationStampedMetadataKeys are the metadata keys whose embedded
// observed_at ContentHash ignores. The load-set digest inherits that, so none
// of them may be a key the graph loads: a change confined to the timestamp
// would then be called a restamp.
var ObservationStampedMetadataKeys = []string{"organization_policies", "organization_membership"}

// UnhashedMetadataKeys are metadata keys ContentHash leaves out entirely:
// per-sweep read markers whose flip is not a change to the resource. None may
// be a key the graph loads or a check reads.
var UnhashedMetadataKeys = []string{"running_images_complete"}

// Organization observations are refreshed even on unchanged sweeps. Their
// collection time controls evidence freshness, not semantic change detection.
// CIEM evaluates freshness before the sync fingerprint; its resulting tier and
// coverage remain hashed. Keep the original timestamp in the stored metadata.
func hashMetadata(metadata map[string]string) map[string]string {
	var normalized map[string]string
	// Sweep claim markers: they say how this sweep read the asset, not what
	// it is, so a flip must not count as a change (and re-check the asset).
	for _, key := range UnhashedMetadataKeys {
		if _, ok := metadata[key]; ok {
			if normalized == nil {
				normalized = maps.Clone(metadata)
			}
			delete(normalized, key)
		}
	}
	for _, key := range ObservationStampedMetadataKeys {
		raw := metadata[key]
		if normalized != nil {
			raw = normalized[key]
		}
		if raw == "" {
			continue
		}
		var object map[string]json.RawMessage
		if json.Unmarshal([]byte(raw), &object) != nil || object == nil {
			continue
		}
		var observed time.Time
		if json.Unmarshal(object["observed_at"], &observed) != nil || observed.IsZero() {
			continue
		}
		object["observed_at"] = json.RawMessage(`"observed"`)
		encoded, err := json.Marshal(object)
		if err != nil {
			continue
		}
		if normalized == nil {
			normalized = maps.Clone(metadata)
		}
		normalized[key] = string(encoded)
	}
	if normalized != nil {
		return normalized
	}
	return metadata
}

// ConnectorFingerprint computes a combined fingerprint over all assets a
// connector returned. If this matches the stored connector.SyncFingerprint, no
// asset changed since the last sweep — skip ingest + enrich entirely.
func ConnectorFingerprint(assets []Asset) string {
	if len(assets) == 0 {
		return ""
	}
	// Sort by id so the fingerprint is insertion-order independent.
	pairs := make([]string, len(assets))
	for i, a := range assets {
		pairs[i] = a.ID + ":" + ContentHash(a)
	}
	sort.Strings(pairs)
	sum := sha256.Sum256([]byte(strings.Join(pairs, "\n")))
	return hex.EncodeToString(sum[:8])
}

// writeField appends s preceded by its length, so no field can be read as
// part of its neighbour.
func writeField(b *strings.Builder, s string) {
	b.WriteString(strconv.Itoa(len(s)))
	b.WriteByte(':')
	b.WriteString(s)
}

// writeMap appends the entry count of m and then its entries in key order,
// each key and value as its own field.
func writeMap(b *strings.Builder, m map[string]string) {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	writeField(b, strconv.Itoa(len(keys)))
	for _, k := range keys {
		writeField(b, k)
		writeField(b, m[k])
	}
}
