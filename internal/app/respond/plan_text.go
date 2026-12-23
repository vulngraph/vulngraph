package respond

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

// ErrUnusablePlanText is the answer of CheckPlanText: a plan's summary or
// rationale is empty, a placeholder, or carries a leaked model control token.
var ErrUnusablePlanText = errors.New("respond: plan has an empty, placeholder or control-token summary or rationale")

// A summary is one line and a rationale cites graph signals, so text with
// fewer letters and digits than this carries no plan: the output schema is
// satisfied by "x", and an action class alone must not pass as a reasoned
// decision.
const (
	minSummaryChars   = 8
	minRationaleChars = 16
)

// placeholderTexts are what a model emits to satisfy the schema without
// saying anything, including the schema's own field names echoed back.
var placeholderTexts = map[string]bool{
	"n/a": true, "na": true, "none": true, "null": true, "nil": true,
	"tbd": true, "todo": true, "string": true, "summary": true, "rationale": true,
	"placeholder": true, "unknown": true, "no summary": true, "no rationale": true,
}

// controlToken matches a chat-template control token such as <|end|>,
// <|eot_id|>, <|im_end|> or <|endoftext|>, including the full-width bar
// form some templates use (<｜end▁of▁sentence｜>).
var controlToken = regexp.MustCompile(`<[|｜][^<>|｜\s]{1,64}[|｜]>`)

// StripControlTokens cuts text at the first leaked control token. A control
// token ends the model's turn, so nothing after it is part of the answer, and
// the JSON closers the model wrote just before it ("}) are residue of the
// reply, not of the field. Text without a control token is returned as is.
func StripControlTokens(text string) string {
	loc := controlToken.FindStringIndex(text)
	if loc == nil {
		return text
	}
	return strings.TrimRight(text[:loc[0]], " \t\r\n\"'}]")
}

// CheckPlanText reports, as ErrUnusablePlanText, a plan whose summary or
// rationale is empty, a placeholder, too short to say anything, or still
// carries a control token. The reasoner checks every fresh plan with it, and
// Decide checks a cached plan before reusing it, so a plan recorded before a
// rule existed is never replayed.
func CheckPlanText(summary, rationale string) error {
	if err := checkField("summary", summary, minSummaryChars); err != nil {
		return err
	}
	return checkField("rationale", rationale, minRationaleChars)
}

func checkField(name, text string, minChars int) error {
	switch {
	case strings.TrimSpace(text) == "":
		return fmt.Errorf("empty %s: %w", name, ErrUnusablePlanText)
	case controlToken.MatchString(text):
		return fmt.Errorf("control token in %s %q: %w", name, text, ErrUnusablePlanText)
	case !substantive(text, minChars):
		return fmt.Errorf("placeholder %s %q: %w", name, text, ErrUnusablePlanText)
	}
	return nil
}

// substantive reports whether text has at least minChars letters or digits and
// is not a bare placeholder.
func substantive(text string, minChars int) bool {
	if placeholderTexts[strings.ToLower(strings.Trim(strings.TrimSpace(text), ".!"))] {
		return false
	}
	n := 0
	for _, r := range text {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			n++
		}
	}
	return n >= minChars
}
