package respond

import (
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
