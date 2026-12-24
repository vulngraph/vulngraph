package correlate

import (
	"encoding/binary"
	"fmt"
	"maps"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// Private, process-local frames avoid reparsing JSON on every rule replay.
// References keep the original JSON byte charge for context/page admission.
// The encoding is not a durable format or an external input protocol.
//
// A row whose identity policies a projected read drops (projectsContextPolicies)
// is a version 2 frame: the row without `policies`, then the policies alone.
// A version 3 frame is an IAM user's whose group_policies follow them.
// head is the length of everything before them, so a projected read reads and
// decodes only the head, never the documents that are the bulk of the row.
// For a version 1 frame head is the whole frame.
func appendStagedSourceFrame(dst []byte, row asset.Asset) (frame []byte, head int) {
	start := len(dst)
	split := projectsContextPolicies(row)
	_, groups := row.Metadata["group_policies"]
	groups = split && groups
	metadata := row.Metadata
	switch {
	case groups:
		dst = append(dst, 3)
	case split:
		dst = append(dst, 2)
	default:
		dst = append(dst, 1)
	}
	if split {
		metadata = maps.Clone(row.Metadata)
		delete(metadata, "policies")
		delete(metadata, "group_policies")
	}
	for _, value := range []string{row.ID, row.Name, row.Type, row.AccountID, row.PublicIP, row.PrivateIP, row.Domain} {
		dst = appendFrameString(dst, value)
	}
	dst = appendFrameMap(dst, row.Tags)
	dst = appendFrameMap(dst, metadata)
	head = len(dst) - start
	if split {
		dst = appendFrameString(dst, row.Metadata["policies"])
	}
	if groups {
		dst = appendFrameString(dst, row.Metadata["group_policies"])
	}
	return dst, head
}

func appendFrameString(dst []byte, value string) []byte {
	dst = binary.AppendUvarint(dst, uint64(len(value)))
	return append(dst, value...)
}

func appendFrameMap(dst []byte, values map[string]string) []byte {
	if values == nil {
		return append(dst, 0)
	}
	dst = binary.AppendUvarint(dst, uint64(len(values))+1)
	for key, value := range values {
		dst = appendFrameString(dst, key)
		dst = appendFrameString(dst, value)
	}
	return dst
}

type stagedFrameReader struct {
	data []byte
	err  error
}

func (r *stagedFrameReader) integer() uint64 {
	if r.err != nil {
		return 0
	}
	value, n := binary.Uvarint(r.data)
	if n <= 0 {
		r.err = fmt.Errorf("invalid staged frame length")
		return 0
	}
	r.data = r.data[n:]
	return value
}

func (r *stagedFrameReader) text() string {
	size := r.integer()
	if r.err != nil {
		return ""
	}
	if size > uint64(len(r.data)) {
		r.err = fmt.Errorf("staged frame string exceeds remaining bytes")
		return ""
	}
	// Conversion owns the bytes; no decoded field pins or aliases the cache.
	value := string(r.data[:size])
	r.data = r.data[size:]
	return value
}

func (r *stagedFrameReader) values() map[string]string {
	count := r.integer()
	if r.err != nil || count == 0 {
		return nil
	}
	count--
	// Every pair requires at least two length bytes. Validate before make.
	if count > uint64(len(r.data))/2 {
		r.err = fmt.Errorf("staged frame map exceeds remaining bytes")
		return nil
	}
	values := make(map[string]string, int(count))
	for range count {
		key, value := r.text(), r.text()
		if r.err != nil {
			return nil
		}
		if _, duplicate := values[key]; duplicate {
			r.err = fmt.Errorf("duplicate staged frame map key")
			return nil
		}
		values[key] = value
	}
	return values
}

// decodeStagedSourceFrame decodes a whole frame.
func decodeStagedSourceFrame(data []byte, row *asset.Asset) error {
	return decodeFrame(data, row, false)
}

// decodeStagedSourceHead decodes the head of a frame (appendStagedSourceFrame):
// a version 2 row without its identity policies, a version 1 row whole.
func decodeStagedSourceHead(data []byte, row *asset.Asset) error {
	return decodeFrame(data, row, true)
}

func decodeFrame(data []byte, row *asset.Asset, headOnly bool) error {
	if len(data) == 0 || data[0] < 1 || data[0] > 3 {
		return fmt.Errorf("invalid staged source frame version")
	}
	split, groups := data[0] >= 2, data[0] == 3
	r := stagedFrameReader{data: data[1:]}
	*row = asset.Asset{ID: r.text(), Name: r.text(), Type: r.text(), AccountID: r.text(), PublicIP: r.text(), PrivateIP: r.text(), Domain: r.text()}
	row.Tags, row.Metadata = r.values(), r.values()
	if split && !headOnly && r.err == nil {
		if _, duplicate := row.Metadata["policies"]; row.Metadata == nil || duplicate {
			return fmt.Errorf("invalid split staged frame metadata")
		}
		if policies := r.text(); r.err == nil {
			row.Metadata["policies"] = policies
		}
		if groups {
			if _, duplicate := row.Metadata["group_policies"]; duplicate {
				return fmt.Errorf("invalid split staged frame metadata")
			}
			if groupPolicies := r.text(); r.err == nil {
				row.Metadata["group_policies"] = groupPolicies
			}
		}
	}
	if r.err != nil {
		return r.err
	}
	if len(r.data) != 0 {
		return fmt.Errorf("trailing staged frame bytes")
	}
	return nil
}
