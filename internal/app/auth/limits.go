package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/vulngraph/vulngraph/internal/estatescope"
	"github.com/vulngraph/vulngraph/pkg/errs"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// CredentialLimits narrow what a machine credential (an API key or an agent
// identity's tokens) may do below its role: the MCP tools it may call and
// the cloud accounts it may read. A nil list leaves that axis unlimited; an
// empty one is refused when the credential is created, so it never means
// "nothing" by accident. A limited credential reaches only the MCP endpoint
// (RequireAuth refuses it on every other route), where each tool honours the
// account limit or refuses the call.
type CredentialLimits struct {
	Tools    []string
	Skills   []string
	Accounts []string
}

// MaxLimitEntries caps each list.
const MaxLimitEntries = 100

// maxAccountIDLen bounds one account id (a GCP project id is at most 30, an
// Azure subscription id 36, an AWS account id 12).
const maxAccountIDLen = 128

// maxSkillNameLen and skillNameRE are what a skill name is (skill.ValidName).
const maxSkillNameLen = 64

var skillNameRE = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// ErrInvalidLimits is a CredentialLimits Validate refused.
var ErrInvalidLimits = errors.New("invalid credential limits")

// Limited reports whether either axis is limited.
func (l CredentialLimits) Limited() bool {
	return l.Tools != nil || l.Skills != nil || l.Accounts != nil
}

// AllowsTool reports whether the credential may call the MCP tool.
func (l CredentialLimits) AllowsTool(name string) bool {
	return l.Tools == nil || slices.Contains(l.Tools, name)
}

// AllowsSkill reports whether the credential may load the skill.
func (l CredentialLimits) AllowsSkill(name string) bool {
	return l.Skills == nil || slices.Contains(l.Skills, name)
}

// Normalize trims, sorts and deduplicates both lists, keeping nil as nil.
func (l CredentialLimits) Normalize() CredentialLimits {
	norm := func(in []string) []string {
		if in == nil {
			return nil
		}
		out := make([]string, 0, len(in))
		for _, s := range in {
			out = append(out, strings.TrimSpace(s))
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return CredentialLimits{Tools: norm(l.Tools), Skills: norm(l.Skills), Accounts: norm(l.Accounts)}
}

// Validate checks normalized limits: each list is nil or holds 1 to
// MaxLimitEntries entries, every tool is one knownTool accepts, every skill
// is a well-formed skill name (it need not be installed yet), and every
// account id is non-empty printable text without spaces.
func (l CredentialLimits) Validate(knownTool func(string) bool) error {
	if l.Tools != nil {
		if len(l.Tools) == 0 || len(l.Tools) > MaxLimitEntries {
			return fmt.Errorf("%w: tools must list 1 to %d tools, or be omitted for all", ErrInvalidLimits, MaxLimitEntries)
		}
		for _, t := range l.Tools {
			if knownTool == nil || !knownTool(t) {
				return fmt.Errorf("%w: unknown tool %q", ErrInvalidLimits, t)
			}
		}
	}
	if l.Skills != nil {
		if len(l.Skills) == 0 || len(l.Skills) > MaxLimitEntries {
			return fmt.Errorf("%w: skills must list 1 to %d skill names, or be omitted for all", ErrInvalidLimits, MaxLimitEntries)
		}
		for _, k := range l.Skills {
			if !skillNameRE.MatchString(k) || len(k) > maxSkillNameLen {
				return fmt.Errorf("%w: skill name %q", ErrInvalidLimits, k)
			}
		}
	}
	if l.Accounts != nil {
		if len(l.Accounts) == 0 || len(l.Accounts) > MaxLimitEntries {
			return fmt.Errorf("%w: accounts must list 1 to %d account ids, or be omitted for all", ErrInvalidLimits, MaxLimitEntries)
		}
		for _, a := range l.Accounts {
			if a == "" || len(a) > maxAccountIDLen || strings.IndexFunc(a, func(r rune) bool { return !unicode.IsPrint(r) || unicode.IsSpace(r) }) >= 0 {
				return fmt.Errorf("%w: account id %q", ErrInvalidLimits, a)
			}
		}
	}
	return nil
}

// limitedCredentialRoutes are the route patterns a limited credential, or an
// MCP OAuth token, may reach: the MCP endpoint, whose tools each honour the
// limits.
var limitedCredentialRoutes = map[string]bool{"POST /api/mcp": true}

// applyCredentialLimits puts a limited credential's account scope on the
// request's context and refuses the credential outside the MCP endpoint. It
// returns the context to serve with, or false once it has written the
// refusal.
func applyCredentialLimits(w http.ResponseWriter, r *http.Request, k APIKeyRecord) (context.Context, bool) {
	ctx := r.Context()
	if !k.Limits.Limited() && k.OAuthGrantID == "" {
		return ctx, true
	}
	if !limitedCredentialRoutes[r.Pattern] {
		log.FromContext(ctx).Warn().Str("api_key_id", k.ID).Str("route", r.Pattern).
			Msg("SECURITY: limited credential refused outside the MCP endpoint")
		errs.WriteHTTPError(w, errs.Forbidden("this credential was issued for the MCP endpoint, or is limited to some tools or accounts, and can only be used there"))
		return nil, false
	}
	if k.Limits.Accounts != nil {
		// Validate refused an empty list when the credential was made; were
		// one stored anyway, the zero Scope reads nothing, never everything.
		scope, _ := estatescope.New(k.Limits.Accounts)
		ctx = estatescope.With(ctx, scope)
	}
	return ctx, true
}

// challenge sets the WWW-Authenticate header of a 401 on the MCP endpoint
// when MCP OAuth is on, so a client finds the authorization server
// (RFC 9728 section 5.1). extra is an RFC 6750 error parameter, or "".
func (h *Handler) challenge(w http.ResponseWriter, r *http.Request, extra string) {
	if h.mcpResourceMetadata == "" || !limitedCredentialRoutes[r.Pattern] {
		return
	}
	// Every scope: a client asks for what the challenge names, and the person
	// then grants any role up to their own on the consent page.
	v := `Bearer resource_metadata="` + h.mcpResourceMetadata + `", scope="vulngraph:read vulngraph:write vulngraph:admin"`
	if extra != "" {
		v += ", " + extra
	}
	w.Header().Set("WWW-Authenticate", v)
}
