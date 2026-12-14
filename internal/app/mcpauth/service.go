package mcpauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/vulngraph/vulngraph/internal/app/auth"
)

// Repo persists clients, consents, grants and their secrets. PGRepo
// implements it.
type Repo interface {
	InsertClient(ctx context.Context, c Client, maxClients int) (Client, error)
	GetClient(ctx context.Context, id string) (Client, error)
	ListClients(ctx context.Context, now time.Time) ([]RegisteredClient, error)
	DeleteClient(ctx context.Context, id string) (Client, error)
	InsertAuthRequest(ctx context.Context, a AuthRequest, maxPending int, now time.Time) (AuthRequest, error)
	GetAuthRequest(ctx context.Context, id string, now time.Time) (AuthRequest, error)
	TakeAuthRequest(ctx context.Context, id string, now time.Time) (AuthRequest, error)
	InsertGrantWithCode(ctx context.Context, g Grant, codeHash, redirectURI, challenge string, codeExpires time.Time) (Grant, error)
	InsertTokens(ctx context.Context, grantID, accessHash string, accessExpires time.Time, refreshHash string, refreshExpires time.Time) error
	SpendSecret(ctx context.Context, hash, kind string, now time.Time) (spent, error)
	SpentGrant(ctx context.Context, hash, kind string) (string, error)
	VerifyAccessToken(ctx context.Context, hash string, now time.Time) (VerifiedToken, error)
	Revoke(ctx context.Context, id, userID string, anyUser bool, now time.Time) (Grant, error)
	ListGrants(ctx context.Context, userID string, anyUser bool, now time.Time) ([]Grant, error)
	Sweep(ctx context.Context, now time.Time) error
}

// AuditRecorder writes an audit_events row (audit.Service).
type AuditRecorder interface {
	Record(ctx context.Context, action, targetType, targetID string, details map[string]any)
}

// Service is the authorization server.
type Service struct {
	repo      Repo
	issuer    string // canonical, no trailing slash
	resource  string // issuer + MCPPath
	audit     AuditRecorder
	knownTool func(string) bool
	// extraSchemes are the operator's native-app redirect schemes
	// (MCP_OAUTH_EXTRA_REDIRECT_SCHEMES).
	extraSchemes map[string]bool
	now          func() time.Time
}

// MCPPath is the MCP endpoint, the one resource tokens are issued for.
const MCPPath = "/api/mcp"

// NewService returns the authorization server for issuer, the externally
// reachable base URL of Vulngraph (MCP_OAUTH_ISSUER). It must be https, or
// http on a loopback host for local use, with no query or fragment.
func NewService(repo Repo, issuer string) (*Service, error) {
	canon, err := canonicalOrigin(issuer)
	if err != nil {
		return nil, err
	}
	return &Service{repo: repo, issuer: canon, resource: canon + MCPPath, now: time.Now}, nil
}

// WithAudit records consents, revocations and replays.
func (s *Service) WithAudit(a AuditRecorder) *Service {
	s.audit = a
	return s
}

// WithExtraRedirectSchemes accepts more native-app redirect schemes, from
// ParseExtraRedirectSchemes.
func (s *Service) WithExtraRedirectSchemes(schemes map[string]bool) *Service {
	s.extraSchemes = schemes
	return s
}

// WithKnownTools sets the MCP tool names a tool limit may list.
func (s *Service) WithKnownTools(known func(string) bool) *Service {
	s.knownTool = known
	return s
}

// Issuer is the authorization server's issuer identifier.
func (s *Service) Issuer() string { return s.issuer }

// Resource is the canonical URI of the MCP endpoint.
func (s *Service) Resource() string { return s.resource }

// ResourceMetadataURL is where the protected resource metadata is served
// (RFC 9728, the path-suffixed form).
func (s *Service) ResourceMetadataURL() string {
	return s.issuer + "/.well-known/oauth-protected-resource" + MCPPath
}

func canonicalURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("MCP_OAUTH_ISSUER must be an absolute URL without credentials, query or fragment")
	}
	u.Scheme, u.Host = strings.ToLower(u.Scheme), strings.ToLower(u.Host)
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && isLoopback(u.Hostname()):
	default:
		return "", fmt.Errorf("MCP_OAUTH_ISSUER must be https (http only on localhost)")
	}
	return strings.TrimRight(u.Scheme+"://"+u.Host+u.Path, "/"), nil
}

// canonicalOrigin is canonicalURL for the issuer, which must be an origin:
// the RFC 8414 and RFC 9728 metadata is served at the root.
func canonicalOrigin(raw string) (string, error) {
	c, err := canonicalURL(raw)
	if err != nil {
		return "", err
	}
	if strings.Count(c, "/") > 2 {
		return "", fmt.Errorf("MCP_OAUTH_ISSUER must be the site's origin, without a path: the metadata is served at the root")
	}
	return c, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (s *Service) record(ctx context.Context, action, target, id string, details map[string]any) {
	if s.audit != nil {
		s.audit.Record(ctx, action, target, id, details)
	}
}

// ── Registration (RFC 7591) ─────────────────────────────────────────────────

// Register stores a public client. Only the authorization code grant, the
// "code" response type and no client authentication are accepted.
func (s *Service) Register(ctx context.Context, name string, redirectURIs []string, authMethod string, grantTypes, responseTypes []string) (Client, error) {
	name = strings.TrimSpace(name)
	switch {
	case !validClientName(name):
		return Client{}, oauthErr(ErrCodeInvalidClientMeta, fmt.Sprintf("client_name is required: at most %d printable characters, at least one visible", MaxClientNameRunes))
	case authMethod != "" && authMethod != "none":
		return Client{}, oauthErr(ErrCodeInvalidClientMeta, "only public clients are supported: token_endpoint_auth_method must be none")
	case len(redirectURIs) == 0 || len(redirectURIs) > MaxRedirectURIs:
		return Client{}, oauthErr(ErrCodeInvalidRedirectURI, fmt.Sprintf("redirect_uris must list 1 to %d URIs", MaxRedirectURIs))
	}
	for _, g := range grantTypes {
		if g != "authorization_code" && g != "refresh_token" {
			return Client{}, oauthErr(ErrCodeInvalidClientMeta, "grant_types may only be authorization_code and refresh_token")
		}
	}
	for _, rt := range responseTypes {
		if rt != "code" {
			return Client{}, oauthErr(ErrCodeInvalidClientMeta, "response_types may only be code")
		}
	}
	for _, u := range redirectURIs {
		if err := validRedirectURI(u, s.extraSchemes); err != nil {
			return Client{}, err
		}
	}
	id, err := randomToken(ClientIDPrefix, 16)
	if err != nil {
		return Client{}, fmt.Errorf("Register: %w", err)
	}
	c, err := s.repo.InsertClient(ctx, Client{ID: id, Name: name, RedirectURIs: slices.Compact(slices.Sorted(slices.Values(redirectURIs)))}, MaxClients)
	if errors.Is(err, ErrTooManyClients) {
		return Client{}, ErrTooManyClients
	}
	if err != nil {
		return Client{}, fmt.Errorf("Register: %w", err)
	}
	s.record(ctx, AuditRegister, AuditTargetClnt, c.ID, map[string]any{"client_name": c.Name, "redirect_uris": c.RedirectURIs})
	return c, nil
}

// validClientName reports whether a client name reads as what it is: at
// most MaxClientNameRunes printable characters, at least one of them visible,
// and no more than maxCombiningRun combining marks on one character.
func validClientName(name string) bool {
	if name == "" || utf8.RuneCountInString(name) > MaxClientNameRunes || strings.ContainsFunc(name, unprintable) {
		return false
	}
	visible, marks := false, 0
	for _, r := range name {
		if unicode.In(r, unicode.Mn, unicode.Me) {
			if marks++; marks > maxCombiningRun {
				return false
			}
			continue
		}
		marks = 0
		if !unicode.IsSpace(r) && !blankLetters[r] {
			visible = true
		}
	}
	return visible
}

// maxCombiningRun is enough for stacked diacritics in real scripts and too
// few for text that spills over the lines around it.
const maxCombiningRun = 3

// blankLetters are letters and symbols that render as nothing.
var blankLetters = map[rune]bool{
	'\u115f': true, '\u1160': true, '\u2800': true, '\u3164': true, '\uffa0': true,
}

// unprintable reports a rune a client name must not carry: a control
// character (C0, DEL, C1), a format character such as a bidi override or a
// zero-width joiner, a private-use one, a line or paragraph separator, or
// invalid UTF-8. Each can make the name on the consent page read as
// something it is not.
func unprintable(r rune) bool {
	return r == utf8.RuneError || unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Co, unicode.Zl, unicode.Zp)
}

// validRedirectURI accepts an https URI, an http one on a loopback host (a
// native client's local listener), or a native app's own scheme (extra adds
// the operator's), with no fragment or credentials.
func validRedirectURI(raw string, extra map[string]bool) error {
	bad := oauthErr(ErrCodeInvalidRedirectURI, "a redirect URI must be https, http on localhost, or a native app's reverse-DNS or known IDE scheme, with no fragment")
	if len(raw) > MaxRedirectURIBytes {
		return bad
	}
	u, err := url.Parse(raw)
	if err != nil || !u.IsAbs() || u.Opaque != "" || u.Fragment != "" || u.User != nil {
		return bad
	}
	switch {
	case u.Scheme == "https" && u.Host != "":
	case u.Scheme == "http" && isLoopback(u.Hostname()):
	// RFC 8252 section 7.1: com.example.app:/cb, with or without a host.
	case (privateUseScheme(u.Scheme) || extra[u.Scheme]) && (u.Host != "" || strings.HasPrefix(u.Path, "/")):
	default:
		return bad
	}
	return nil
}

// nativeAppSchemes are the IDE schemes MCP clients register that are not in
// reverse-DNS form.
var nativeAppSchemes = map[string]bool{
	"cursor": true, "vscode": true, "vscode-insiders": true, "windsurf": true, "claude": true, "zed": true,
}

// privateUseScheme accepts a native app's own URI scheme (RFC 8252 section
// 7.1): one in reverse-DNS form (com.example.app) or a known IDE's. Nothing
// else is accepted, so no scheme a browser runs or reads locally (javascript,
// data, file) and no operating-system handler (smb, search-ms, ms-msdt,
// x-safari-https, microsoft-edge, intent, jar, view-source, shell) can
// receive a code; osHandler also refuses dotted forms of the latter.
func privateUseScheme(scheme string) bool {
	if nativeAppSchemes[scheme] {
		return true
	}
	labels := strings.Split(scheme, ".")
	if len(labels) < 2 || osHandler(scheme) {
		return false
	}
	for _, l := range labels {
		if l == "" || l[0] < 'a' || l[0] > 'z' || strings.ContainsFunc(l, func(r rune) bool {
			return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-'
		}) {
			return false
		}
	}
	return true
}

// browserOrOSSchemes are schemes a browser runs or reads locally, or an
// operating system hands to a handler that opens files, runs searches or
// starts programs.
var browserOrOSSchemes = map[string]bool{
	"http": true, "https": true, "javascript": true, "data": true, "file": true, "vbscript": true, "about": true,
	"blob": true, "filesystem": true, "ftp": true, "ws": true, "wss": true, "smb": true, "search": true,
	"search-ms": true, "intent": true, "jar": true, "view-source": true, "mk": true, "its": true, "res": true,
	"shell": true, "mhtml": true,
}

// osHandler reports a scheme, or a dotted scheme whose first label, belongs
// to a browser or operating-system handler: browserOrOSSchemes, and the
// ms-*, microsoft*, x-apple* and x-safari* families.
func osHandler(scheme string) bool {
	first, _, _ := strings.Cut(scheme, ".")
	for _, p := range []string{"ms-", "microsoft", "x-apple", "x-safari"} {
		if strings.HasPrefix(first, p) {
			return true
		}
	}
	return browserOrOSSchemes[first]
}

// ParseExtraRedirectSchemes reads MCP_OAUTH_EXTRA_REDIRECT_SCHEMES: comma-
// separated URI schemes of native MCP clients the built-in list does not
// know. A browser or operating-system scheme is refused.
func ParseExtraRedirectSchemes(raw string) (map[string]bool, error) {
	out := map[string]bool{}
	for _, sc := range strings.Split(raw, ",") {
		sc = strings.ToLower(strings.TrimSpace(sc))
		if sc == "" {
			continue
		}
		u, err := url.Parse(sc + "://x")
		if err != nil || u.Scheme != sc {
			return nil, fmt.Errorf("MCP_OAUTH_EXTRA_REDIRECT_SCHEMES: %q is not a URI scheme", sc)
		}
		if osHandler(sc) {
			return nil, fmt.Errorf("MCP_OAUTH_EXTRA_REDIRECT_SCHEMES: %q is a browser or operating-system scheme", sc)
		}
		out[sc] = true
	}
	return out, nil
}

// registeredRedirect returns the stored URI, allowing only the port of an
// HTTP loopback callback to vary for a native client (RFC 8252 section 7.3).
func registeredRedirect(registered []string, presented string) string {
	for _, raw := range registered {
		if raw == presented {
			return raw
		}
	}
	p, err := url.Parse(presented)
	if err != nil || p.Scheme != "http" || !isLoopback(p.Hostname()) || len(presented) > MaxRedirectURIBytes {
		return ""
	}
	for _, raw := range registered {
		q, err := url.Parse(raw)
		if err != nil || q.Scheme != "http" || q.Hostname() != p.Hostname() {
			continue
		}
		host := q.Hostname()
		if port := p.Port(); port != "" {
			// Only a TCP port may come from the request. Rebuild the
			// authority from the registered host and its numeric value.
			n, err := strconv.ParseUint(port, 10, 16)
			if err != nil || n == 0 {
				return ""
			}
			q.Host = net.JoinHostPort(host, strconv.FormatUint(n, 10))
		} else if strings.Contains(host, ":") {
			q.Host = "[" + host + "]"
		} else {
			q.Host = host
		}
		candidate := q.String()
		if candidate == presented {
			return candidate
		}
	}
	return ""
}

// ── Authorization ───────────────────────────────────────────────────────────

// AuthorizeParams is an authorization request's query.
type AuthorizeParams struct {
	ResponseType, ClientID, RedirectURI, State string
	CodeChallenge, CodeChallengeMethod         string
	Scope, Resource                            string
}

// Authorize validates an authorization request and holds it for consent.
// A refusal comes back with the redirect URI to send it to when the client
// and its redirect URI checked out (RFC 6749 section 4.1.2.1); with none,
// the refusal must be shown to the person, never redirected.
func (s *Service) Authorize(ctx context.Context, p AuthorizeParams) (AuthRequest, string, error) {
	c, err := s.repo.GetClient(ctx, p.ClientID)
	if errors.Is(err, ErrNotFound) {
		return AuthRequest{}, "", oauthErr(ErrCodeInvalidClient, "unknown client_id")
	}
	if err != nil {
		return AuthRequest{}, "", fmt.Errorf("Authorize: %w", err)
	}
	redirect := registeredRedirect(c.RedirectURIs, p.RedirectURI)
	if redirect == "" {
		return AuthRequest{}, "", oauthErr(ErrCodeInvalidRequest, "redirect_uri is not registered for this client")
	}
	switch {
	case p.ResponseType != "code":
		return AuthRequest{}, redirect, oauthErr(ErrCodeUnsupportedResponse, "response_type must be code")
	case len(p.State) > MaxStateBytes:
		return AuthRequest{}, redirect, oauthErr(ErrCodeInvalidRequest, "state is too long")
	case p.CodeChallengeMethod != "S256" || !validChallenge(p.CodeChallenge):
		return AuthRequest{}, redirect, oauthErr(ErrCodeInvalidRequest, "PKCE is required: code_challenge with code_challenge_method S256")
	}
	if !s.isResource(p.Resource) {
		return AuthRequest{}, redirect, oauthErr(ErrCodeInvalidTarget, "resource must be "+s.resource)
	}
	role, err := roleFromScope(p.Scope)
	if err != nil {
		return AuthRequest{}, redirect, err
	}
	now := s.now()
	a, err := s.repo.InsertAuthRequest(ctx, AuthRequest{
		ClientID: c.ID, ClientName: c.Name, RedirectURI: redirect, State: p.State, CodeChallenge: p.CodeChallenge,
		Role: role, Resource: s.resource, ExpiresAt: now.Add(AuthRequestTTL),
	}, MaxPendingRequests, now)
	if errors.Is(err, ErrTooManyRequests) {
		return AuthRequest{}, redirect, oauthErr(ErrCodeTemporarilyUnavail, "too many pending authorization requests for this client; try again in a few minutes")
	}
	if err != nil {
		return AuthRequest{}, redirect, fmt.Errorf("Authorize: %w", err)
	}
	return a, redirect, nil
}

// isResource accepts the MCP endpoint's canonical URI, or the issuer itself
// (this server issues tokens for one resource only), compared without a
// trailing slash and with scheme and host case-folded. An absent resource
// means this one, as RFC 8707 leaves it optional.
func (s *Service) isResource(raw string) bool {
	if raw == "" {
		return true
	}
	canon, err := canonicalURL(raw)
	return err == nil && (canon == s.resource || canon == s.issuer)
}

// roleFromScope reads the requested scopes as the highest role they name;
// none is read.
func roleFromScope(scope string) (Role, error) {
	role := RoleRead
	for _, sc := range strings.Fields(scope) {
		switch sc {
		case ScopeRead:
		case ScopeWrite:
			if role == RoleRead {
				role = RoleWrite
			}
		case ScopeAdmin:
			role = RoleAdmin
		default:
			return "", oauthErr(ErrCodeInvalidScope, "unknown scope "+sc+"; supported: "+strings.Join(SupportedScopes, " "))
		}
	}
	return role, nil
}

// scopeOf is the scope string a grant's role is reported as.
func scopeOf(r Role) string { return "vulngraph:" + string(r) }

func validChallenge(c string) bool {
	if len(c) != 43 {
		return false
	}
	return !strings.ContainsFunc(c, func(r rune) bool { return !isBase64URL(r) })
}

// isBase64URL reports whether r is in the base64url alphabet.
func isBase64URL(r rune) bool {
	return r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_'
}

// person is the signed-in person deciding a consent: never an API key or
// agent token, never the synthetic bypass admin, who identifies nobody.
func person(ctx context.Context) (auth.User, error) {
	u, ok := auth.UserFromContext(ctx)
	if !ok || u.ID == "" || auth.BypassFromContext(ctx) {
		return auth.User{}, fmt.Errorf("%w: sign in to approve an MCP client", ErrForbidden)
	}
	if _, viaKey := auth.APIKeyFromContext(ctx); viaKey {
		return auth.User{}, fmt.Errorf("%w: a key or token cannot approve an MCP client", ErrForbidden)
	}
	return u, nil
}

// validID reports whether id is a uuid: the ids of consents and grants are,
// and anything else is answered as not found without a query.
func validID(id string) bool {
	_, err := uuid.Parse(id)
	return err == nil && len(id) == 36
}

// GetRequest returns a pending consent for the person to decide.
func (s *Service) GetRequest(ctx context.Context, id string) (AuthRequest, error) {
	if _, err := person(ctx); err != nil {
		return AuthRequest{}, err
	}
	if !validID(id) {
		return AuthRequest{}, ErrNotFound
	}
	a, err := s.repo.GetAuthRequest(ctx, id, s.now())
	if err != nil {
		return AuthRequest{}, fmt.Errorf("GetRequest: %w", err)
	}
	return a, nil
}

// MaxRole is the highest role a person can grant: their own.
func MaxRole(r auth.Role) Role {
	switch r {
	case auth.RoleAdmin:
		return RoleAdmin
	case auth.RoleAnalyst:
		return RoleWrite
	}
	return RoleRead
}

func rank(r Role) int {
	switch r {
	case RoleAdmin:
		return 3
	case RoleWrite:
		return 2
	case RoleRead:
		return 1
	}
	return 0
}

// Approve decides a consent: the person grants the client a role no higher
// than they hold or the client asked for, with optional limits, and the
// client gets a code at its redirect URI.
func (s *Service) Approve(ctx context.Context, id string, a Approval) (string, error) {
	u, err := person(ctx)
	if err != nil {
		return "", err
	}
	if !validID(id) {
		return "", ErrNotFound
	}
	a.Limits = a.Limits.Normalize()
	if err := a.Limits.Validate(s.knownTool); err != nil {
		return "", fmt.Errorf("Approve: %w", err)
	}
	now := s.now()
	req, err := s.repo.GetAuthRequest(ctx, id, now)
	if err != nil {
		return "", fmt.Errorf("Approve: %w", err)
	}
	if rank(a.Role) == 0 || rank(a.Role) > rank(req.Role) || rank(a.Role) > rank(MaxRole(u.Role)) {
		return "", fmt.Errorf("%w: the role must be one the client asked for and you hold", ErrForbidden)
	}
	if req, err = s.repo.TakeAuthRequest(ctx, id, now); err != nil {
		return "", fmt.Errorf("Approve: %w", err)
	}
	code, err := randomToken("", 32)
	if err != nil {
		return "", fmt.Errorf("Approve: %w", err)
	}
	g, err := s.repo.InsertGrantWithCode(ctx, Grant{
		ClientID: req.ClientID, UserID: u.ID, Role: a.Role, Limits: a.Limits, Resource: req.Resource,
	}, hashSecret(code), req.RedirectURI, req.CodeChallenge, now.Add(CodeTTL))
	if err != nil {
		return "", fmt.Errorf("Approve: %w", err)
	}
	details := map[string]any{"client_id": req.ClientID, "role": string(a.Role), auditDetailsUser: u.ID, "redirect_uri": req.RedirectURI}
	if a.Limits.Tools != nil {
		details["allowed_tools"] = a.Limits.Tools
	}
	if a.Limits.Accounts != nil {
		details["allowed_accounts"] = a.Limits.Accounts
	}
	s.record(ctx, AuditApprove, AuditTarget, g.ID, details)
	v := url.Values{"code": {code}, "iss": {s.issuer}}
	if req.State != "" {
		v.Set("state", req.State)
	}
	return withQuery(req.RedirectURI, v), nil
}

// Deny refuses a consent; the client is told access_denied.
func (s *Service) Deny(ctx context.Context, id string) (string, error) {
	u, err := person(ctx)
	if err != nil {
		return "", err
	}
	if !validID(id) {
		return "", ErrNotFound
	}
	req, err := s.repo.TakeAuthRequest(ctx, id, s.now())
	if err != nil {
		return "", fmt.Errorf("Deny: %w", err)
	}
	s.record(ctx, AuditDeny, AuditTargetClnt, req.ClientID, map[string]any{auditDetailsUser: u.ID})
	return ErrorRedirect(req.RedirectURI, req.State, s.issuer, ErrCodeAccessDenied, "the person denied access"), nil
}

// ErrorRedirect is redirectURI carrying an authorization error.
func ErrorRedirect(redirectURI, state, issuer, code, desc string) string {
	v := url.Values{"error": {code}, "error_description": {desc}, "iss": {issuer}}
	if state != "" {
		v.Set("state", state)
	}
	return withQuery(redirectURI, v)
}

// withQuery appends v to raw's query, keeping the registered query exactly
// as it was (RFC 6749 section 3.1.2).
func withQuery(raw string, v url.Values) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	if u.RawQuery == "" {
		u.RawQuery = v.Encode()
	} else {
		u.RawQuery += "&" + v.Encode()
	}
	return u.String()
}

func randomToken(prefix string, n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("random: %w", err)
	}
	return prefix + hex.EncodeToString(b), nil
}

// hashSecret is how codes and tokens are stored: hex SHA-256 (each carries at
// least 256 random bits, so an unsalted digest cannot be brute-forced).
func hashSecret(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
