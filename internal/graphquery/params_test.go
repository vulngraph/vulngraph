package graphquery

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSafeParamValue(t *testing.T) {
	for _, tc := range []struct {
		v    string
		want bool
	}{
		{"arn:aws:iam::123456789012:role/app-role", true},
		{"image/sha256:abc123", true},
		{"org/repo", true},
		{"user@example.com", true},
		{"", false},
		{"x' OR 1=1 //", false},
		{"a b", false},
		{"a\\b", false},
		{"a\nb", false},
		{"a}RETURN", false},
	} {
		assert.Equal(t, tc.want, SafeParamValue(tc.v), tc.v)
	}
}

func TestBindParam_OnlyWholePlaceholders(t *testing.T) {
	got := BindParam("MATCH (a {id: $id}) WHERE a.x IN $id_list RETURN a, $id", "id", "x-1")
	assert.Equal(t, "MATCH (a {id: 'x-1'}) WHERE a.x IN $id_list RETURN a, 'x-1'", got)
}

func TestBindParams(t *testing.T) {
	q := "MATCH p = (s {id: $src_id})-[*1..4]->(d {id: $dst_id}) RETURN p"

	got, err := BindParams(q, []string{"src_id", "dst_id"}, map[string]string{"src_id": "a", "dst_id": "b"})
	require.NoError(t, err)
	assert.Equal(t, "MATCH p = (s {id: 'a'})-[*1..4]->(d {id: 'b'}) RETURN p", got)

	for _, tc := range []struct {
		name     string
		provided map[string]string
		want     string
	}{
		{"missing", map[string]string{"src_id": "a"}, `missing parameter "dst_id" (the query takes: src_id, dst_id)`},
		{"unsafe", map[string]string{"src_id": "a'", "dst_id": "b"}, `parameter "src_id" has a character`},
		{"unknown", map[string]string{"src_id": "a", "dst_id": "b", "id": "c"}, `unknown parameter "id" (the query takes: src_id, dst_id)`},
	} {
		_, err := BindParams(q, []string{"src_id", "dst_id"}, tc.provided)
		require.Error(t, err, tc.name)
		assert.Contains(t, err.Error(), tc.want, tc.name)
	}

	_, err = BindParams("MATCH (a) RETURN a", nil, map[string]string{"id": "x"})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "the query takes: no parameters")
}
