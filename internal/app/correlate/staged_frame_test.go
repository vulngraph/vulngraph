package correlate

import (
	"encoding/binary"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
)

func TestStagedSourceFrameOwnsEveryProjectedField(t *testing.T) {
	for _, values := range []map[string]string{nil, {}, {"nul\x00key": "value\x00quoted\" café", "invalid": string([]byte{255, 254})}} {
		want := asset.Asset{ID: "id", Name: "name", Type: "ec2_instance", AccountID: "account", PublicIP: "203.0.113.1", PrivateIP: "10.0.0.1", Domain: "example.invalid", Tags: values, Metadata: values}
		data, head := appendStagedSourceFrame(nil, want)
		require.Equal(t, len(data), head, "a row with nothing to project is one whole head")
		var got asset.Asset
		require.NoError(t, decodeStagedSourceFrame(data, &got))
		clear(data)
		require.Equal(t, want, got, "decoded data owns its strings/maps; nil and empty remain distinct")
	}
}

func TestStagedSourceFrameRejectsMalformedLengths(t *testing.T) {
	valid, _ := appendStagedSourceFrame(nil, asset.Asset{ID: "id", Tags: map[string]string{"key": "value"}})
	var row asset.Asset
	for i := range len(valid) {
		require.Error(t, decodeStagedSourceFrame(valid[:i], &row), "truncation at %d", i)
	}
	require.Error(t, decodeStagedSourceFrame(append(valid, 0), &row))
	require.Error(t, decodeStagedSourceFrame([]byte{3}, &row))
	require.Error(t, decodeStagedSourceFrame([]byte{2}, &row))
	tooLong := binary.AppendUvarint([]byte{1}, ^uint64(0))
	require.Error(t, decodeStagedSourceFrame(tooLong, &row))
	// Seven empty source fields followed by an impossible map size.
	mapCount := binary.AppendUvarint([]byte{1, 0, 0, 0, 0, 0, 0, 0}, ^uint64(0))
	require.Error(t, decodeStagedSourceFrame(mapCount, &row))
}

func TestCompactFrameKeepsOriginalContextAdmissionCharge(t *testing.T) {
	s, err := newStagedFile(DefaultStagedViewLimits())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, s.Close()) })
	row := asset.Asset{ID: "id", Type: "ec2_instance", Metadata: map[string]string{"escaped": strings.Repeat("\x00", 100)}}
	require.NoError(t, s.appendInput(s.input, row))
	ref := s.groups[row.Type][""][0]
	require.Less(t, ref.size, ref.charge)
	require.ErrorIs(t, s.CheckContext([]string{row.Type}, nil, 2, ref.charge-1, true), ErrStagedBudget)
	require.NoError(t, s.CheckContext([]string{row.Type}, nil, 2, ref.charge, true))
	require.Equal(t, dbutil.CHWriteMaxRows, DefaultStagedViewLimits().PageRows, "avoid a partial second insert per publication page")
}

// A principal's identity policies follow the rest of its frame, so a projected
// read reads only the head; a whole read decodes the row exactly as stored.
func TestSplitFrameHeadOmitsOnlyIdentityPolicies(t *testing.T) {
	policies := strings.Repeat("p", 8192)
	for _, row := range []asset.Asset{
		{ID: "role", Type: "iam_role", AccountID: "1", Tags: map[string]string{"t": "v"}, Metadata: map[string]string{"trust_policy": "{}", "policies": policies, "k": "v"}},
		{ID: "user", Type: "iam_user", Metadata: map[string]string{"policies": policies}},
		{ID: "empty", Type: "iam_user", Metadata: map[string]string{"policies": ""}},
	} {
		data, head := appendStagedSourceFrame(nil, row)
		require.Equal(t, byte(2), data[0], row.ID)
		require.Len(t, appendFrameString(nil, row.Metadata["policies"]), len(data)-head, "%s: the tail is the policies alone", row.ID)
		var whole, projected asset.Asset
		require.NoError(t, decodeStagedSourceFrame(data, &whole))
		require.Equal(t, row, whole, row.ID)
		require.NoError(t, decodeStagedSourceHead(data[:head], &projected))
		want, ok := projectedContextMetadata(row)
		require.True(t, ok)
		require.Equal(t, want, projected.Metadata, "%s: the head is the context projection", row.ID)
		require.Error(t, decodeStagedSourceFrame(data[:head], &whole), "%s: a whole read needs the tail", row.ID)
		require.Error(t, decodeStagedSourceHead(data, &projected), "%s: a head read is exactly the head", row.ID)
	}
	// A user's group documents are as large as its own and leave the head too.
	user := asset.Asset{ID: "grouped", Type: "iam_user", Metadata: map[string]string{"policies": policies, "group_policies": policies + "g", "group_policies_complete": "true"}}
	data, head := appendStagedSourceFrame(nil, user)
	require.Equal(t, byte(3), data[0])
	require.Len(t, append(appendFrameString(nil, user.Metadata["policies"]), appendFrameString(nil, user.Metadata["group_policies"])...), len(data)-head)
	var whole, projected asset.Asset
	require.NoError(t, decodeStagedSourceFrame(data, &whole))
	require.Equal(t, user, whole)
	require.NoError(t, decodeStagedSourceHead(data[:head], &projected))
	require.Equal(t, map[string]string{"group_policies_complete": "true"}, projected.Metadata)

	for _, row := range []asset.Asset{
		{ID: "legacy-role", Type: "iam_role", Metadata: map[string]string{"policies": policies}},
		{ID: "sa", Type: "gcp_service_account", Metadata: map[string]string{"policies": policies}},
	} {
		data, head := appendStagedSourceFrame(nil, row)
		require.Len(t, data, head, "%s keeps its policies in every read", row.ID)
		var got asset.Asset
		require.NoError(t, decodeStagedSourceHead(data, &got))
		require.Equal(t, row, got)
	}
}
