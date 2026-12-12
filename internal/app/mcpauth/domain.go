// Package mcpauth is the OAuth 2.1 authorization server for Vulngraph's own
// MCP endpoint (ADR 106). An MCP client registers itself (RFC 7591, public
// clients only), sends a person through the consent page, and exchanges the
// code (PKCE S256, RFC 8707 resource) for an access token that works only on
// POST /api/mcp. The token acts as the person who approved it, at the role
// they chose (capped at their current role), with the tool and account limits
// they set (ADR 105).
package mcpauth

import (
	"errors"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/auth"
)

// Token prefixes. A code is never shown with a prefix to anyone but its client.
const (
	AccessTokenPrefix  = "gpo_"
	RefreshTokenPrefix = "gpr_"
	ClientIDPrefix     = "vgc_"
)

// Lifetimes.
const (
	AuthRequestTTL = 10 * time.Minute
	// UnusedClientTTL is how long a client is kept without a grant: one that
	// never got one, or whose grants were all swept.
	UnusedClientTTL = 24 * time.Hour
	CodeTTL         = time.Minute
	AccessTokenTTL  = time.Hour
	RefreshTokenTTL = 30 * 24 * time.Hour
	// MaxGrantAge ends a grant however often it is refreshed: the person
	// approves the client again.
	MaxGrantAge = 90 * 24 * time.Hour
)

// Bounds on what a client may register and request.
const (
	MaxClients          = 1000
	MaxPendingRequests  = 50 // per client, unexpired
	MaxRedirectURIs     = 10
	MaxClientNameRunes  = 100
	MaxRedirectURIBytes = 2048
	MaxStateBytes       = 1024
)

// Scopes are the OAuth scope strings a client asks for; each names the role
// the token carries, as an API key scope does.
const (
	ScopeRead  = "vulngraph:read"
	ScopeWrite = "vulngraph:write"
	ScopeAdmin = "vulngraph:admin"
)

// SupportedScopes is what the metadata advertises.
var SupportedScopes = []string{ScopeRead, ScopeWrite, ScopeAdmin}

// Role is the API key scope ("read", "write", "admin") a grant carries.
type Role string

const (
	RoleRead  Role = "read"
	RoleWrite Role = "write"
	RoleAdmin Role = "admin"
)

// Client is a registered MCP client.
type Client struct {
	ID           string
	Name         string
	RedirectURIs []string
	CreatedAt    time.Time
}

// AuthRequest is a consent waiting for a person.
type AuthRequest struct {
	ID            string
	ClientID      string
	ClientName    string
	RedirectURI   string
	State         string
	CodeChallenge string
	Role          Role
	Resource      string
	ExpiresAt     time.Time
}

// RegisteredClient is a client as an admin reviews the registry: with its
// unrevoked grants and unexpired consents.
type RegisteredClient struct {
	Client
	LiveGrants      int
	PendingRequests int
}

// Grant is what a person approved for a client.
type Grant struct {
	ID         string
	ClientID   string
	ClientName string
	// RedirectURIs are the client's, so a person can tell clients apart.
	RedirectURIs []string
	UserID       string
	Role         Role
	Limits       auth.CredentialLimits
	Resource     string
	CreatedAt    time.Time
	LastUsedAt   *time.Time
}

// Tokens is a token endpoint response.
type Tokens struct {
	AccessToken  string
	RefreshToken string
	ExpiresIn    int
	Scope        string
}

// VerifiedToken is a presented access token that is unexpired, whose grant
// is live and whose owner is not disabled.
type VerifiedToken struct {
	Grant                 Grant
	ExpiresAt             time.Time
	OwnerEmail            string
	OwnerRole             string
	OwnerCreatedAt        time.Time
	OwnerAdminSince       time.Time
	OwnerAuthorityVersion int64
}

// Approval is what a person chose on the consent page.
type Approval struct {
	Role   Role
	Limits auth.CredentialLimits
}

// Audit actions, target type AuditTarget and target id the grant (or the
// client, for register).
const (
	AuditRegister    = "mcp_oauth.register"
	AuditApprove     = "mcp_oauth.approve"
	AuditDeny        = "mcp_oauth.deny"
	AuditRevoke      = "mcp_oauth.revoke"
	AuditReplay      = "mcp_oauth.replay_revoked"
	AuditDeleteClnt  = "mcp_oauth.client_delete"
	AuditTarget      = "oauth_grant"
	AuditTargetClnt  = "oauth_client"
	auditDetailsUser = "user_id"
)

// OAuth error codes (RFC 6749 section 5.2, RFC 8707).
const (
	ErrCodeInvalidRequest       = "invalid_request"
	ErrCodeInvalidClient        = "invalid_client"
	ErrCodeInvalidGrant         = "invalid_grant"
	ErrCodeUnsupportedGrantType = "unsupported_grant_type"
	ErrCodeInvalidScope         = "invalid_scope"
	ErrCodeInvalidTarget        = "invalid_target"
	ErrCodeAccessDenied         = "access_denied"
	ErrCodeUnsupportedResponse  = "unsupported_response_type"
	ErrCodeInvalidRedirectURI   = "invalid_redirect_uri"
	ErrCodeInvalidClientMeta    = "invalid_client_metadata"
	ErrCodeTemporarilyUnavail   = "temporarily_unavailable"
)

// OAuthError is a refusal with its RFC 6749 error code; Description is safe
// to show the client.
type OAuthError struct {
	Code        string
	Description string
}

func (e *OAuthError) Error() string { return "mcpauth: " + e.Code + ": " + e.Description }

func oauthErr(code, desc string) error { return &OAuthError{Code: code, Description: desc} }

var (
	ErrNotFound  = errors.New("mcpauth: not found")
	ErrDisabled  = errors.New("mcpauth: MCP OAuth is not configured (MCP_OAUTH_ISSUER)")
	ErrForbidden = errors.New("mcpauth: not allowed")
	// ErrTooManyClients: MaxClients are registered.
	ErrTooManyClients = errors.New("mcpauth: too many registered clients")
	// ErrTooManyRequests: the client holds MaxPendingRequests open consents.
	ErrTooManyRequests = errors.New("mcpauth: too many pending authorization requests")
)
