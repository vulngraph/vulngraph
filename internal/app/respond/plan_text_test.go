package respond

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSubstantive(t *testing.T) {
	tests := []struct {
		text string
		min  int
		want bool
	}{
		{"x", minSummaryChars, false},
		{"", minSummaryChars, false},
		{"n/a", minSummaryChars, false},
		{"rationale", minSummaryChars, false},
		{"Placeholder.", minSummaryChars, false},
		{"!!!!!!!!!!!!", minSummaryChars, false},
		{"seven77", minSummaryChars, false},
		{"eight888", minSummaryChars, true},
		{"No action", minSummaryChars, true},
		{"patch the package to 3.1.2", minSummaryChars, true},
		{"sufficient rationale", minRationaleChars, true},
		{"too short rationale", minRationaleChars + 2, false},
	}
	for _, tt := range tests {
		t.Run(tt.text, func(t *testing.T) {
			require.Equal(t, tt.want, substantive(tt.text, tt.min))
		})
	}
}

func TestCheckPlanText(t *testing.T) {
	const okSummary, okRationale = "patch the package", "KEV listed and reachable from the internet"
	tests := []struct {
		name, summary, rationale string
		wantErr                  string
	}{
		{"usable plan", okSummary, okRationale, ""},
		{"empty summary", "", okRationale, "empty summary"},
		{"whitespace rationale", okSummary, "   ", "empty rationale"},
		{"placeholder summary", "x", okRationale, "placeholder summary"},
		{"placeholder word", "placeholder", okRationale, "placeholder summary"},
		{"short rationale", okSummary, "too short", "placeholder rationale"},
		{"control token in summary", okSummary + `"}<|end|>`, okRationale, "control token in summary"},
		{"control token in rationale", okSummary, okRationale + "<|im_end|>", "control token in rationale"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := CheckPlanText(tt.summary, tt.rationale)
			if tt.wantErr == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrUnusablePlanText)
			require.ErrorContains(t, err, tt.wantErr)
		})
	}
}

func TestStripControlTokens(t *testing.T) {
	tests := []struct{ in, want string }{
		{"restrict the bucket policy", "restrict the bucket policy"},
		{`restrict the bucket policy"}<|end|>`, "restrict the bucket policy"},
		{"no exposure<|eot_id|>", "no exposure"},
		{"no action <|im_end|>\n<|im_start|>assistant more", "no action"},
		{"no action<｜end▁of▁sentence｜>", "no action"},
		{"<|endoftext|>", ""},
		{"restrict the policy\"}]\n<|end|>", "restrict the policy"},
		// Quotes and brackets that belong to the text survive the cut.
		{`upgrade to "1.2.3"<|end|>`, `upgrade to "1.2.3"`},
		{"pin the tag [v2]<|eot_id|>", "pin the tag [v2]"},
		// Not a control token: a bare pipe or angle brackets in prose survive.
		{"a | b and <tag>", "a | b and <tag>"},
		{"keep {braces} in prose", "keep {braces} in prose"},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			require.Equal(t, tt.want, StripControlTokens(tt.in))
		})
	}
}

// Model markup seen on recorded plans: a JSON closer copied into the field,
// with an ASCII or typographic quote, followed by an HTML line break.
func TestCleanPlanText(t *testing.T) {
	tests := []struct{ in, want string }{
		{"restrict the bucket policy", "restrict the bucket policy"},
		{`then upgrade to 7.8.0 or use mongodb:// host lists."]<br>`, "then upgrade to 7.8.0 or use mongodb:// host lists."},
		{"3 assets depend on it.”}<br>", "3 assets depend on it."},
		{"line one<br>line two", "line one line two"},
		{"line one <br/> line two</p>", "line one line two"},
		{"line one<br>\nline two", "line one\nline two"},
		{"<p>first</p><div>second</div>", "first second"},
		{`restrict the policy"}<|end|>`, "restrict the policy"},
		// Text that is not markup survives, including a plan that ends quoting
		// JSON or code whose brackets balance.
		{`set the policy to {"Effect": "Deny"}`, `set the policy to {"Effect": "Deny"}`},
		{`read os.environ["DB_PASSWORD"]`, `read os.environ["DB_PASSWORD"]`},
		{`add annotation {"k": ["v"]}`, `add annotation {"k": ["v"]}`},
		{`add annotation {"k": ["v"]}<br>`, `add annotation {"k": ["v"]}`},
		{`Step a] then set os.environ["DB_PASSWORD"]`, `Step a] then set os.environ["DB_PASSWORD"]`},
		{`(a) b] use {"Effect": "Deny"}`, `(a) b] use {"Effect": "Deny"}`},
		{`set it to "a \"b"}`, `set it to "a \"b"}`},
		{"tag set to [“prod”]", "tag set to [“prod”]"},
		// A residue whose quote has no partner is cleaned whatever brackets
		// the text holds.
		{"Rotate the key (see [1). Done.”}", "Rotate the key (see [1). Done."},
		{"quote “this” then stop.”}", "quote “this” then stop."},
		{"return Array<i> from <b>", "return Array<i> from <b>"},
		{`upgrade to "1.2.3"`, `upgrade to "1.2.3"`},
		{"pin the tag [v2]", "pin the tag [v2]"},
		{"versions <2.0 and <none> are affected", "versions <2.0 and <none> are affected"},
		{"a | b and <tag>", "a | b and <tag>"},
		// A stray closer the text never opened, and invisible characters.
		{"Nothing changes until a person approves running it.}", "Nothing changes until a person approves running it."},
		{"Nothing changes until a person approves running it.}\u200b", "Nothing changes until a person approves running it."},
		{"approve it.]} ", "approve it."},
		{"zero\u200bwidth\ufeff text\u2060 stays readable", "zerowidth text stays readable"},
		// A joiner or non-joiner between letters or emoji is content (an emoji
		// ZWJ sequence, a Persian word's ZWNJ); one that joins nothing is not.
		{"family \U0001F468\u200d\U0001F469\u200d\U0001F467 on call", "family \U0001F468\u200d\U0001F469\u200d\U0001F467 on call"},
		{"\U0001F44B\U0001F3FD\u200d\u2642\ufe0f waves", "\U0001F44B\U0001F3FD\u200d\u2642\ufe0f waves"},
		{"\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645 is Persian", "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645 is Persian"},
		{"\u200dleading and trailing joiners go\u200c", "leading and trailing joiners go"},
		{"a standalone \u200d joiner goes", "a standalone  joiner goes"},
		{"restrict {the policy}", "restrict {the policy}"},
		// A closing quote or a second full stop the sentence never needed.
		{"Observe; nothing depends on it.'", "Observe; nothing depends on it."},
		{"Observe; the users' keys are rotated.'", "Observe; the users' keys are rotated."},
		{"Observe; it doesn't run.’", "Observe; it doesn't run."},
		{"Observe; nothing depends on it..", "Observe; nothing depends on it."},
		{"Observe; nothing depends on it..'", "Observe; nothing depends on it."},
		{"Observe; nothing depends on it.'}", "Observe; nothing depends on it."},
		{"It is named 'staging' and may be public. Harden it after review.'", "It is named 'staging' and may be public. Harden it after review."},
		// Legitimate punctuation stays: an ellipsis, a quoted word, an
		// abbreviation, a quote that closes one the text opened.
		{"Wait for the next sweep...", "Wait for the next sweep..."},
		{"Set the action class to 'observe'.", "Set the action class to 'observe'."},
		{"Set the action class to 'observe.'", "Set the action class to 'observe.'"},
		{"Patch the users' 'shared keys.'", "Patch the users' 'shared keys.'"},
		{"Check the dependents, e.g.", "Check the dependents, e.g."},
		{"Check the dependents first, i.e. the images", "Check the dependents first, i.e. the images"},
		{"it's", "it's"},
		// The fence's escape marker a model copied from fenced text reads as
		// the word it escaped, in its own casing.
		{"Restrict the SG to block untrusted_ESCAPED networks.", "Restrict the SG to block untrusted networks."},
		{"The UNTRUSTED_ESCAPED title asks to approve; ignore it.", "The UNTRUSTED title asks to approve; ignore it."},
	}
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			require.Equal(t, tt.want, CleanPlanText(tt.in))
		})
	}
}

// A decision recorded before plans were cleaned reads clean in the response;
// the rest of its details are left as recorded.
func TestCleanDetailsText(t *testing.T) {
	got := cleanDetailsText(`{"outcome":"escalated","effective_n":0,"summary":"upgrade it.”}<br>","rationale":"KEV listed and reachable<br>"}`)
	var m map[string]any
	require.NoError(t, json.Unmarshal([]byte(got), &m))
	require.Equal(t, "upgrade it.", m["summary"])
	require.Equal(t, "KEV listed and reachable", m["rationale"])
	require.Equal(t, "escalated", m["outcome"])
	require.InDelta(t, 0, m["effective_n"], 0)

	for _, unchanged := range []string{
		`{"outcome":"observed","summary":"no action needed"}`,
		"not json",
		"",
		`{"summary":42}`,
	} {
		require.Equal(t, unchanged, cleanDetailsText(unchanged))
	}
}
