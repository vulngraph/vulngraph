package corpus

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/cypher"
)

func TestFormatParseRoundTrip(t *testing.T) {
	entries := []Entry{{"a", "MATCH (n) RETURN n"}, {"b", "RETURN 1\nLIMIT 2"}}
	src := Format("// header\n", entries)
	require.Equal(t, entries, Parse(src))

	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "x.cypher"), []byte(src), 0o600))
	got, err := ReadFiles(filepath.Join(dir, "*.cypher"), filepath.Join(dir, "none", "*.cypher"))
	require.NoError(t, err)
	require.Equal(t, []Entry{{"x.cypher a", "MATCH (n) RETURN n"}, {"x.cypher b", "RETURN 1\nLIMIT 2"}}, got)
}

// Ids, account numbers, ARNs and emails become placeholders, the same value
// the same placeholder across queries; schema words and plain words stay,
// and the scrubbed query still parses.
func TestScrubReplacesIdentifiersDeterministically(t *testing.T) {
	s := NewScrubber()
	q1 := `MATCH (a:Asset {id: 'arn:aws:iam::123456789012:role/admin'})-[:HasRole]->(r:IamRole)
WHERE r.account_id = "123456789012" AND a.type = 'ec2_instance' AND a.provider = 'aws'
  AND r.name CONTAINS 'alice@example.com' // 'arn:in-a-comment'
RETURN a.id, 'dataclass:pii' AS dc, 'high' AS c`
	got, err := s.Scrub(q1)
	require.NoError(t, err)
	require.Equal(t, `MATCH (a:Asset {id: 'id-1'})-[:HasRole]->(r:IamRole)
WHERE r.account_id = 'id-2' AND a.type = 'ec2_instance' AND a.provider = 'aws'
  AND r.name CONTAINS 'user-1@example.invalid' // 'arn:in-a-comment'
RETURN a.id, 'dataclass:pii' AS dc, 'high' AS c`, got)
	_, err = cypher.Parse(got)
	require.NoError(t, err)

	got2, err := s.Scrub(`MATCH (r:IamRole {account_id: '123456789012'}) RETURN r, 'i-0abc'`)
	require.NoError(t, err)
	require.Equal(t, `MATCH (r:IamRole {account_id: 'id-2'}) RETURN r, 'id-3'`, got2)

	_, err = s.Scrub("RETURN 'open")
	require.Error(t, err)
}
