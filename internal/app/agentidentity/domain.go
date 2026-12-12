// Package agentidentity lets an agent sign in with its platform's workload
// identity (an OIDC JWT) instead of a static API key: an admin registers the
// (issuer, audience, subject) a workload presents, and the workload exchanges
// a token carrying them for a short-lived gpa_ access token (ADR 100). The
// access token acts as an API key does: the same scopes, capped at the
// owner's current role, and refused wherever an API key is.
package agentidentity

import (
	"errors"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/auth"
)

// Scope is the access level an identity's tokens carry. The values are the
// API key scopes of the same names; the inventory and runtime_events scopes
// are not offered, since they exist for a customer's own forwarder, which
// holds a static key.
type Scope string

const (
	ScopeRead  Scope = "read"
	ScopeWrite Scope = "write"
	ScopeAdmin Scope = "admin"
)

// Valid reports whether s is one of the scopes an identity may carry.
func (s Scope) Valid() bool {
	return s == ScopeRead || s == ScopeWrite || s == ScopeAdmin
}

// TTL bounds, in seconds, of the access tokens an identity may be issued.
const (
	DefaultMaxTTLSeconds = 900
	MinMaxTTLSeconds     = 60
	MaxMaxTTLSeconds     = 3600
)

// Identity is a registered workload. Issuer, Audience and Subject are matched
// exactly against the workload token and never change after creation.
type Identity struct {
	ID            string
	Name          string
	Issuer        string
	Audience      string
	Subject       string
	Scope         Scope
	MaxTTLSeconds int
	Enabled       bool
	// RevocationGeneration counts disables; an exchange issues only against the
	// generation it selected the identity at.
	RevocationGeneration int64
	OwnerUserID          string
	CreatedAt            time.Time
	UpdatedAt            time.Time
	// Limits narrow the identity's tokens below its scope: the MCP tools they
	// may call and the accounts they may read. Zero is unlimited.
	Limits auth.CredentialLimits
}

// Claims is what a verified workload token asserts.
type Claims struct {
	Issuer  string
	Subject string
}

// VerifiedToken is a presented gpa_ token that is unexpired, whose identity is
// enabled and whose owner is not disabled. The Owner fields are the owning
// user's current values: the request principal is the owner.
type VerifiedToken struct {
	TokenID               string
	ExpiresAt             time.Time
	Identity              Identity
	OwnerEmail            string
	OwnerRole             string
	OwnerCreatedAt        time.Time
	OwnerAdminSince       time.Time
	OwnerAuthorityVersion int64
}

// Exchange is a freshly minted access token. AccessToken is shown once.
type Exchange struct {
	AccessToken string
	ExpiresAt   time.Time
	ExpiresIn   int
}

// Audit actions the service writes to audit_events, target_type
// AuditTargetIdentity and target_id the identity id. Details never carry a
// workload token or an access token.
const (
	AuditActionCreate         = "agent_identity.create"
	AuditActionDelete         = "agent_identity.delete"
	AuditActionEnable         = "agent_identity.enable"
	AuditActionDisable        = "agent_identity.disable"
	AuditActionExchange       = "agent_identity.exchange"
	AuditActionExchangeFailed = "agent_identity.exchange_failed"
	AuditTargetIdentity       = "agent_identity"
)

// Reason classes recorded for a refused exchange and logged server-side. The
// caller sees none of them.
const (
	ReasonMalformed       = "malformed_token"
	ReasonUnknownIdentity = "no_matching_identity"
	ReasonAmbiguous       = "ambiguous_identity"
	ReasonVerification    = "token_verification_failed"
	ReasonClaimMismatch   = "claim_mismatch"
	ReasonIdentityChanged = "identity_changed"
)

// MaxActiveTokens caps the unexpired access tokens one identity holds.
const MaxActiveTokens = 500

var (
	ErrNotFound  = errors.New("agentidentity: not found")
	ErrDuplicate = errors.New("agentidentity: an identity with this issuer, audience and subject already exists")
	// ErrFederationDisabled: AGENT_FEDERATION_ENABLED is not set.
	ErrFederationDisabled = errors.New("agentidentity: agent federation is disabled (AGENT_FEDERATION_ENABLED)")
	// ErrExchangeRefused is every failure of a token exchange, whichever step
	// failed.
	ErrExchangeRefused = errors.New("agentidentity: token exchange refused")
	// ErrIdentityChanged: the identity was disabled, deleted or lost its owner
	// between selection and issue.
	ErrIdentityChanged = errors.New("agentidentity: identity changed during the exchange")
	ErrTooManyTokens   = errors.New("agentidentity: too many active access tokens for this identity")

	ErrNameRequired    = errors.New("agentidentity: name is required (at most 100 characters)")
	ErrInvalidIssuer   = errors.New("agentidentity: issuer must be an https URL without credentials, query or fragment")
	ErrInvalidAudience = errors.New("agentidentity: audience is required (at most 512 characters, no surrounding whitespace)")
	ErrInvalidSubject  = errors.New("agentidentity: subject is required, exact (at most 512 characters, no wildcards, no surrounding whitespace)")
	ErrInvalidScope    = errors.New("agentidentity: scope must be one of read, write, admin")
	ErrInvalidTTL      = errors.New("agentidentity: max_ttl_seconds must be between 60 and 3600")
)
