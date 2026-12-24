package reason

import (
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/graphschema"
)

// promptExample is one Q/A pair of the NL→Cypher prompt: the translation the
// model is shown to copy.
type promptExample struct{ question, cypher string }

func cypherPromptPairs() []promptExample {
	var out []promptExample
	var cur *promptExample
	for _, line := range strings.Split(cypherPromptExamples, "\n") {
		switch {
		case strings.HasPrefix(line, "Q: "):
			out = append(out, promptExample{question: strings.TrimPrefix(line, "Q: ")})
			cur = &out[len(out)-1]
		case strings.HasPrefix(line, "A: ") && cur != nil:
			cur.cypher = strings.TrimPrefix(line, "A: ")
		case strings.TrimSpace(line) == "":
			cur = nil
		case cur != nil:
			cur.cypher += "\n" + line
		}
	}
	return out
}

var (
	exposureQuestion = regexp.MustCompile(`(?i)\b(internet-exposed|exposed to the internet|internet-facing|public-facing)\b`)
	confirmedFlag    = regexp.MustCompile(`exposed:\s*1|exposed\s*=\s*1`)
)

// The expected translations: an exposure question matches the exposure edge
// at every tier, and only a question that asks for confirmed exposure adds the
// confirmed-tier flag. A model shown exposed = 1 for "internet-exposed"
// returned no load balancer, ECS service or API gateway, all possible-tier.
func TestCypherPromptExposureMeansEveryTier(t *testing.T) {
	var everyTier, confirmed int
	for _, ex := range cypherPromptPairs() {
		q := strings.ToLower(ex.question)
		switch {
		case strings.Contains(q, "confirmed"):
			confirmed++
			require.Regexp(t, confirmedFlag, ex.cypher, ex.question)
		case exposureQuestion.MatchString(q):
			everyTier++
			require.Contains(t, ex.cypher, "ExposedToInternet", ex.question)
			require.NotRegexp(t, confirmedFlag, ex.cypher, "%q narrows exposure to the confirmed tier", ex.question)
		}
	}
	require.GreaterOrEqual(t, everyTier, 5, "the exposure examples went missing")
	require.Equal(t, 1, confirmed)
	require.Contains(t, cypherPromptSentinel, "EVERY exposure tier")
}

// A world-open question is answered from the exposure edge's via: no edge runs
// from a security group to the internet, so a query for one returns nothing.
func TestCypherPromptWorldOpenViasMatchSchema(t *testing.T) {
	require.Equal(t, graphschema.WorldOpenViaList(), worldOpenVias)
	var found bool
	for _, ex := range cypherPromptPairs() {
		if strings.Contains(ex.question, "0.0.0.0/0") {
			found = true
			require.Contains(t, ex.cypher, "e.via IN "+worldOpenVias)
			require.NotRegexp(t, `security_group'\}\)-\[[^\]]*ExposedToInternet`, ex.cypher)
		}
	}
	require.True(t, found, "no world-open example")
}

// A relationship question and a blast-radius question leave the generic spec
// shape: the first goes to Cypher, the second to the blast walk.
func TestGraphPrompt_RelationshipAndBlastRadiusGuidance(t *testing.T) {
	require.Contains(t, graphSystemPrompt, specRelationship)
	require.Contains(t, graphSystemPrompt, specBlastRadius)
	require.Contains(t, graphSystemPrompt, `direction "both" always names edge_types`)
	var relationship bool
	for _, ex := range cypherPromptPairs() {
		if strings.Contains(ex.question, "escalate to another role") {
			relationship = true
			require.Contains(t, ex.cypher, "MATCH (a:IamRole)-[r:CanEscalateTo]->(b:IamRole)")
		}
	}
	require.True(t, relationship)
}
