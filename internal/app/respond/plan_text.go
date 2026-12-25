package respond

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"

	"github.com/vulngraph/vulngraph/pkg/promptfence"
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

// jsonCloserResidue is the end of a JSON reply the model wrote before a
// control token: the field's closing quote followed by object or array
// closers ("} or "}]). A quote or bracket with no closer after it belongs to
// the text.
var jsonCloserResidue = regexp.MustCompile(`"\s*[}\]][\s}\]]*$`)

// StripControlTokens cuts text at the first leaked control token. A control
// token ends the model's turn, so nothing after it is part of the answer, nor
// is the JSON closer residue just before it. Text without a control token is
// returned as is.
func StripControlTokens(text string) string {
	loc := controlToken.FindStringIndex(text)
	if loc == nil {
		return text
	}
	head := strings.TrimRight(text[:loc[0]], " \t\r\n")
	return strings.TrimRight(jsonCloserResidue.ReplaceAllString(head, ""), " \t\r\n")
}

// lineBreak is a leaked <br>, with the newline written after it, if any.
var lineBreak = regexp.MustCompile(`(?i)[ \t]*<br\s*/?>[ \t]*(\r?\n)?`)

// leakedContainer is the other HTML a model leaks into plain text: block and
// span containers. Only these: <i>, <b> and other short tags stay, since in
// code-like text (Array<i>) they are content.
var leakedContainer = regexp.MustCompile(`(?i)[ \t]*(?:</?(?:p|div|span)\s*/?>[ \t]*)+`)

// trailingJSONResidue is the end of a JSON reply the model copied into the
// field itself: the closing quote, ASCII or typographic, and the object or
// array closers after it ("}, ”}, "]).
var trailingJSONResidue = regexp.MustCompile(`["”]\s*[}\]][\s}\]]*$`)

// invisibleChars are the zero-width and invisible format characters a model
// leaks into plain text and that carry no meaning in a plan's prose: zero-width
// space, word joiner, BOM and soft hyphen. They render as nothing and only
// break copying and matching.
var invisibleChars = strings.NewReplacer("\u200b", "", "\u2060", "", "\ufeff", "", "\u00ad", "")

// stripInvisible removes invisibleChars, and a zero-width non-joiner or joiner
// (U+200C, U+200D) that joins nothing: at the start or end of the text, or
// beside anything but a letter, mark or symbol. Between two of those it is
// content: an emoji ZWJ sequence or a Persian word's ZWNJ.
func stripInvisible(text string) string {
	rs := []rune(invisibleChars.Replace(text))
	out := make([]rune, 0, len(rs))
	for i, r := range rs {
		if (r == '\u200c' || r == '\u200d') && !joinsTwo(rs, i) {
			continue
		}
		out = append(out, r)
	}
	return string(out)
}

// joinsTwo reports whether the rune at i sits between two joinable runes.
func joinsTwo(rs []rune, i int) bool {
	return i > 0 && i+1 < len(rs) && joinable(rs[i-1]) && joinable(rs[i+1])
}

// joinable reports whether a zero-width (non-)joiner beside r can be content:
// a letter, a combining mark (an emoji variation selector is one) or a symbol
// (emoji are So).
func joinable(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsMark(r) || unicode.Is(unicode.So, r) || unicode.Is(unicode.Sk, r)
}

// strayCloser is a run of } and ] at the end of prose: after a letter,
// digit, sentence punctuation or a single quote, not after a double quote (a
// quoted value's closer is trailingJSONResidue's to judge).
var strayCloser = regexp.MustCompile(`([\pL\pN.!?)'’])[ \t]*[}\]][\s}\]]*$`)

// trimUnpairedClosers drops the } and ] prose ends with when the text opens
// neither: "…running it.}" is the end of a JSON object the field never
// opened. Text that opens a brace or bracket anywhere ({"Effect": "Deny"},
// [v2]) keeps its closers.
func trimUnpairedClosers(text string) string {
	if strings.ContainsAny(text, "{[") {
		return text
	}
	if loc := strayCloser.FindStringSubmatchIndex(text); loc != nil {
		return strings.TrimSpace(text[:loc[3]])
	}
	return text
}

// CleanPlanText is the text a plan's summary or rationale is recorded and
// shown with: cut at a leaked control token, invisible characters removed,
// leaked <br>, <p>, <div> and <span> tags dropped (a <br> before a newline
// keeps the newline), and JSON closer residue at the end removed ("…on
// it.”}<br>" reads "…on it."), as is a trailing } or ] that closes nothing
// ("…running it.}"), a closing single quote nothing opened ("…acting.'") and
// a doubled full stop ("…acting..").
// The prompt fence's escape marker the model copies from fenced text
// ("untrusted_ESCAPED") reads as the word it escaped (promptfence.Unescape).
// The residue is the close of a JSON string whose opening quote was never in
// the field, so it is removed only when its quote has no partner: an odd
// number of unescaped straight quotes, or a ” with no “ for it. A plan that
// ends quoting {"Effect": "Deny"} or os.environ["X"] keeps its quotes.
// The reasoner applies it to every fresh plan and Decide to every cached one;
// the decision and queue responses apply it to rows recorded before it.
func CleanPlanText(text string) string {
	text = lineBreak.ReplaceAllStringFunc(promptfence.Unescape(stripInvisible(StripControlTokens(text))), func(m string) string {
		if strings.HasSuffix(m, "\n") {
			return "\n"
		}
		return " "
	})
	text = strings.TrimSpace(leakedContainer.ReplaceAllString(text, " "))
	if loc := trailingJSONResidue.FindStringIndex(text); loc != nil && unpairedQuote(text, text[loc[0]:]) {
		text = strings.TrimSpace(text[:loc[0]])
	}
	return trimDoubledStop(trimStrayQuote(trimUnpairedClosers(text)))
}

// trimStrayQuote drops a single quote that ends a sentence and closes no quote
// the text opened: "…before acting.'" is the end of a string literal the field
// never opened. A quote that closes an opened one ("set it to 'observe.'")
// stays.
func trimStrayQuote(text string) string {
	rs := []rune(text)
	n := len(rs)
	if n < 2 || !isSingleQuote(rs[n-1]) || !strings.ContainsRune(".!?", rs[n-2]) {
		return text
	}
	if quoteClosesOpened(rs) {
		return text
	}
	return strings.TrimSpace(string(rs[:n-1]))
}

// quoteClosesOpened reports whether the single quote ending rs closes one
// opened before it. Scanning left to right, a quote after a space, an opening
// bracket or the start opens; any other closes the latest open one, or is an
// apostrophe ("users'", "don't") when none is open.
func quoteClosesOpened(rs []rune) bool {
	open := 0
	for i, r := range rs {
		if !isSingleQuote(r) {
			continue
		}
		if i == 0 || unicode.IsSpace(rs[i-1]) || strings.ContainsRune("([{\"“", rs[i-1]) {
			open++
			continue
		}
		if i == len(rs)-1 {
			return open > 0
		}
		if open > 0 && (i+1 == len(rs) || !unicode.IsLetter(rs[i+1])) {
			open--
		}
	}
	return false
}

func isSingleQuote(r rune) bool { return r == '\'' || r == '’' }

// doubledStop is a sentence that ends in exactly two full stops: one too many,
// never an ellipsis (three) or an abbreviation's own stop ("e.g.").
var doubledStop = regexp.MustCompile(`([^.])\.\.$`)

// trimDoubledStop ends "…before acting.." with one full stop.
func trimDoubledStop(text string) string {
	return doubledStop.ReplaceAllString(text, "$1.")
}

// unpairedQuote reports whether the quote opening residue closes a string
// that never opened in text.
func unpairedQuote(text, residue string) bool {
	if strings.HasPrefix(residue, "”") {
		return strings.Count(text, "”") > strings.Count(text, "“")
	}
	return unescapedQuotes(text)%2 == 1
}

// unescapedQuotes counts the straight double quotes not escaped by a
// backslash.
func unescapedQuotes(s string) int {
	n, backslashes := 0, 0
	for _, r := range s {
		switch {
		case r == '\\':
			backslashes++
			continue
		case r == '"' && backslashes%2 == 0:
			n++
		}
		backslashes = 0
	}
	return n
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
