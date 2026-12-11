package graphmem

import (
	"math"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// TestCopyValue pins the value the graph engine's COPY stores for each loader value,
// as observed on liblbug: an empty field is NULL for every type, the literal
// text NULL is a string, and only the pipe and line breaks are rewritten.
func TestCopyValue(t *testing.T) {
	tests := []struct {
		name string
		in   any
		want Value
	}{
		{"nil is NULL", nil, Null()},
		{"empty string is NULL", "", Null()},
		{"literal NULL text is a string", "NULL", Str("NULL")},
		{"plain string", "web-1", Str("web-1")},
		{"pipe becomes space", "x|y", Str("x y")},
		{"CRLF becomes one space", "a\r\nb", Str("a b")},
		{"CR becomes space", "a\rb", Str("a b")},
		{"LF becomes space", "a\nb", Str("a b")},
		{"leading space kept", " lead", Str(" lead")},
		{"trailing space kept", "trail ", Str("trail ")},
		{"single space kept", " ", Str(" ")},
		{"quotes kept", `say "hi"`, Str(`say "hi"`)},
		{"backslash kept", `back\slash`, Str(`back\slash`)},
		{"backslash quote kept", `back\"q`, Str(`back\"q`)},
		{"comma kept", `web,"prod"`, Str(`web,"prod"`)},
		{"unicode kept", "uni é 漢", Str("uni é 漢")},
		{"int32", int32(-2), Int(-2)},
		{"int", 42, Int(42)},
		{"int64", int64(7), Int(7)},
		{"uint8", uint8(200), Int(200)},
		{"zero int is a value", int32(0), Int(0)},
		{"true", true, Int(1)},
		{"false", false, Int(0)},
		{"float", 0.97, Float(0.97)},
		{"zero float is a value", float64(0), Float(0)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := CopyValue(tt.in)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestCopyValueRejects(t *testing.T) {
	for name, in := range map[string]any{
		"int64 over INT32":  int64(math.MaxInt32) + 1,
		"int64 under INT32": int64(math.MinInt32) - 1,
		"unsupported type":  []string{"x"},
		"float32":           float32(1),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := CopyValue(in)
			require.Error(t, err)
		})
	}
	_, err := CopyValues([]any{"ok", struct{}{}})
	require.ErrorContains(t, err, "column 1")
}

// assetLoaderRow is what graphstore's appendNodeValues emits for a plain
// non-certificate Asset: empty strings where the asset has no value, zeros in
// every numeric column, encrypted = 2 (unknown), internet_hops = -1.
func assetLoaderRow(id string) []any {
	return []any{id, "", "ec2_instance", "aws", "", "", int32(0),
		int32(0), int32(0), int32(0), int32(0), int32(0), int32(0), int32(-1),
		int32(2), int32(0), int32(0), "", int32(0), int32(0)}
}

func propOf(t *testing.T, l LabelID, name string) int {
	t.Helper()
	i, ok := l.Prop(name)
	require.True(t, ok, "%s.%s", l.Name(), name)
	return i
}

// TestLoadNullSemantics is the NULL/default table for a COPY-loaded graph
// with its sentinels, then refreshed: which columns read NULL and which read
// an empty string or a zero. Each expectation was observed on liblbug with
// graphstore's own loader (bulkSyncCopy, seedSentinels, the refresh SETs).
func TestLoadNullSemantics(t *testing.T) {
	asset, _ := LabelByName(graphschema.NodeAsset)
	pkg, _ := LabelByName(graphschema.NodePackage)

	b := NewBuilder()
	vals, err := CopyValues(assetLoaderRow("i-1"))
	require.NoError(t, err)
	require.NoError(t, b.AddNode(graphschema.NodeAsset, vals))
	pv, err := CopyValues([]any{"pkg:npm/x@1", "x", "", "", int32(0), int32(0), int32(0), "", float64(0)})
	require.NoError(t, err)
	require.NoError(t, b.AddNode(graphschema.NodePackage, pv))
	// seedSentinels: MERGE ... SET name, type, provider = '', region = '',
	// account_id = '', score.
	require.NoError(t, b.MergeNode(graphschema.NodeAsset, "internet", map[string]Value{
		"name": Str("internet"), "type": Str("internet"), "provider": Str(""),
		"region": Str(""), "account_id": Str(""), "score": Int(0),
	}))
	snap, err := b.Build()
	require.NoError(t, err)
	var st Store
	_, err = st.Publish(snap)
	require.NoError(t, err)

	tests := []struct {
		label LabelID
		id    string
		prop  string
		want  Value
	}{
		{asset, "i-1", "name", Null()},
		{asset, "i-1", "region", Null()},
		{asset, "i-1", "account_id", Null()},
		{asset, "i-1", "expires_at", Null()},
		{asset, "i-1", "provider", Str("aws")},
		{asset, "i-1", "score", Int(0)},
		{asset, "i-1", "exposed", Int(0)},
		{asset, "i-1", "internet_hops", Int(-1)},
		{asset, "i-1", "encrypted", Int(2)},
		{asset, "i-1", "days_until_expiry", Int(0)},
		{asset, "internet", "provider", Str("")},
		{asset, "internet", "region", Str("")},
		{asset, "internet", "score", Int(0)},
		{asset, "internet", "exposed", Null()},
		{asset, "internet", "has_kev", Null()},
		{asset, "internet", "internet_hops", Null()},
		{asset, "internet", "encrypted", Null()},
		{asset, "internet", "public_tier", Null()},
		{asset, "internet", "expires_at", Null()},
		{asset, "internet", "days_until_expiry", Null()},
		{pkg, "pkg:npm/x@1", "ecosystem", Null()},
		{pkg, "pkg:npm/x@1", "cve_id", Null()},
		{pkg, "pkg:npm/x@1", "epss_score", Float(0)},
	}
	for _, tt := range tests {
		n, ok := st.Current().Lookup(tt.label, tt.id)
		require.True(t, ok, tt.id)
		assert.Equal(t, tt.want, st.Current().NodeProp(n, propOf(t, tt.label, tt.prop)), "%s %s.%s", tt.label.Name(), tt.id, tt.prop)
	}

	// The signal refresh SETs cve_id from a Go string: an empty one is stored
	// as '' (IS NULL false, = '' true), unlike the NULL COPY loaded.
	_, err = st.ApplyUpdates([]UpdateBatch{
		{Label: graphschema.NodePackage, Cols: []string{"cve_id", "epss_score"}, Rows: []NodeUpdate{{ID: "pkg:npm/x@1", Values: []Value{Str(""), Float(0)}}}},
		{Label: graphschema.NodeAsset, Cols: []string{"has_kev", "toxic_combo"}, Rows: []NodeUpdate{{ID: "internet", Values: []Value{Int(1), Int(0)}}}},
	})
	require.NoError(t, err)
	n, _ := st.Current().Lookup(pkg, "pkg:npm/x@1")
	assert.Equal(t, Str(""), st.Current().NodeProp(n, propOf(t, pkg, "cve_id")))
	n, _ = st.Current().Lookup(asset, "internet")
	assert.Equal(t, Int(1), st.Current().NodeProp(n, propOf(t, asset, "has_kev")))
	assert.Equal(t, Null(), st.Current().NodeProp(n, propOf(t, asset, "exposed")), "a refresh never touches exposed")
}

// TestMergeNodeOverwritesOnlyNamedColumns: when an asset already claimed the
// sentinel id on the same label, MERGE keeps its loaded columns and rewrites
// only the ones SET names.
func TestMergeNodeOverwritesOnlyNamedColumns(t *testing.T) {
	asset, _ := LabelByName(graphschema.NodeAsset)
	b := NewBuilder()
	row := assetLoaderRow("internet")
	row[1], row[7] = "collected", int32(1)
	vals, err := CopyValues(row)
	require.NoError(t, err)
	require.NoError(t, b.AddNode(graphschema.NodeAsset, vals))
	require.NoError(t, b.MergeNode(graphschema.NodeAsset, "internet", map[string]Value{"name": Str("internet"), "region": Str("")}))
	snap, err := b.Build()
	require.NoError(t, err)
	require.Equal(t, 1, snap.NodeCount(asset))
	n, _ := snap.Lookup(asset, "internet")
	assert.Equal(t, Str("internet"), snap.NodeProp(n, propOf(t, asset, "name")))
	assert.Equal(t, Str(""), snap.NodeProp(n, propOf(t, asset, "region")))
	assert.Equal(t, Int(1), snap.NodeProp(n, propOf(t, asset, "exposed")))
	assert.Equal(t, Str("aws"), snap.NodeProp(n, propOf(t, asset, "provider")))
}
