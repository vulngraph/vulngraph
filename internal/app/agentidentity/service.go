package agentidentity

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/pkg/log"
)

const (
	// TokenPrefix starts every access token (auth.AgentTokenPrefix).
	TokenPrefix = auth.AgentTokenPrefix
	// tokenLen is the length of a whole access token: prefix plus 64 hex
	// characters (32 random bytes).
	tokenLen    = len(TokenPrefix) + 64
	maxFieldLen = 512
	maxNameLen  = 100
	// maxAuditIssuerLen bounds the unverified issuer an audit row carries.
	maxAuditIssuerLen = 512
)

// Repository is the persistence the Service needs. PGRepo implements it.
type Repository interface {
	Create(ctx context.Context, id Identity) (Identity, error)
	List(ctx context.Context) ([]Identity, error)
	SetEnabled(ctx context.Context, id string, enabled bool) (Identity, error)
	// Delete removes the identity and, by cascade, every token it holds.
	Delete(ctx context.Context, id string) (Identity, error)
	// Candidates returns the enabled identities of issuer whose owner is not
	// disabled.
	Candidates(ctx context.Context, issuer string) ([]Identity, error)
	// IssueToken locks the identity row and, if the identity is still enabled
	// with its owner and at the given revocation generation (ErrIdentityChanged
	// otherwise), drops its expired tokens and stores tokenHash, unless it
	// already holds maxActive unexpired ones (ErrTooManyTokens). The lock
	// serialises issuing with disabling and with other issues. It returns the
	// new token's id.
	IssueToken(ctx context.Context, identityID string, generation int64, tokenHash string, now, expiresAt time.Time, maxActive int) (string, error)
	// Verify finds an unexpired token by its hash whose identity is enabled and
	// whose owner is not disabled (ErrNotFound otherwise).
	Verify(ctx context.Context, tokenHash string, now time.Time) (VerifiedToken, error)
}

// TokenVerifier proves a workload token against its issuer's published keys
// (auth.WorkloadVerifier through an adapter).
type TokenVerifier interface {
	Verify(ctx context.Context, issuer, audience, raw string) (Claims, error)
}

// AuditRecorder writes the audit_events row of an action that has taken
// effect, and reports its own write failures (audit.Service).
type AuditRecorder interface {
	Record(ctx context.Context, action, targetType, targetID string, details map[string]any)
}

// Service contains all business logic for agent identities.
type Service struct {
	repo     Repository
	verifier TokenVerifier
	audit    AuditRecorder // nil: no audit rows (tests)
	enabled  bool
	now      func() time.Time
	failures failureThrottle
	// knownTool accepts the MCP tool names a tool limit may list; nil
	// refuses every tool limit.
	knownTool func(string) bool
}

// NewService returns a Service with agent federation off: Exchange refuses
// every token, Verify finds none and Create refuses, until WithFederation(true).
func NewService(repo Repository, verifier TokenVerifier) *Service {
	return &Service{repo: repo, verifier: verifier, now: time.Now, failures: newFailureThrottle()}
}

// WithFederation turns agent federation on or off (AGENT_FEDERATION_ENABLED).
func (s *Service) WithFederation(enabled bool) *Service {
	s.enabled = enabled
	return s
}

// WithAudit records identity changes and exchanges in audit_events.
func (s *Service) WithAudit(a AuditRecorder) *Service {
	s.audit = a
	return s
}

// WithKnownTools sets the MCP tool names an identity's tool limit may list.
func (s *Service) WithKnownTools(known func(string) bool) *Service {
	s.knownTool = known
	return s
}

// Enabled reports whether agent federation is on.
func (s *Service) Enabled() bool { return s.enabled }

func (s *Service) record(ctx context.Context, action, targetID string, details map[string]any) {
	if s.audit != nil {
		s.audit.Record(ctx, action, AuditTargetIdentity, targetID, details)
	}
}

// NewIdentity is a registration request.
type NewIdentity struct {
	Name          string
	Issuer        string
	Audience      string
	Subject       string
	Scope         Scope
	MaxTTLSeconds int // 0 = DefaultMaxTTLSeconds
	OwnerUserID   string
	Limits        auth.CredentialLimits
}

// Create validates and stores an identity. It refuses while agent federation
// is off, so an admin does not register identities that cannot be used.
func (s *Service) Create(ctx context.Context, in NewIdentity) (Identity, error) {
	if !s.enabled {
		return Identity{}, fmt.Errorf("Create: %w", ErrFederationDisabled)
	}
	if in.MaxTTLSeconds == 0 {
		in.MaxTTLSeconds = DefaultMaxTTLSeconds
	}
	if err := validate(in); err != nil {
		return Identity{}, fmt.Errorf("Create: %w", err)
	}
	in.Limits = in.Limits.Normalize()
	if err := in.Limits.Validate(s.knownTool); err != nil {
		return Identity{}, fmt.Errorf("Create: %w", err)
	}
	id, err := s.repo.Create(ctx, Identity{
		Name: in.Name, Issuer: in.Issuer, Audience: in.Audience, Subject: in.Subject,
		Scope: in.Scope, MaxTTLSeconds: in.MaxTTLSeconds, Enabled: true, OwnerUserID: in.OwnerUserID,
		Limits: in.Limits,
	})
	if err != nil {
		return Identity{}, fmt.Errorf("Create: %w", err)
	}
	details := map[string]any{
		"name": id.Name, "issuer": id.Issuer, "audience": id.Audience, "subject": id.Subject,
		"scope": string(id.Scope), "max_ttl_seconds": id.MaxTTLSeconds, "owner_user_id": id.OwnerUserID,
	}
	if id.Limits.Tools != nil {
		details["allowed_tools"] = id.Limits.Tools
	}
	if id.Limits.Accounts != nil {
		details["allowed_accounts"] = id.Limits.Accounts
	}
	s.record(ctx, AuditActionCreate, id.ID, details)
	return id, nil
}

func validate(in NewIdentity) error {
	switch {
	case in.Name == "" || len(in.Name) > maxNameLen || strings.TrimSpace(in.Name) != in.Name:
		return ErrNameRequired
	case auth.ValidateWorkloadIssuer(in.Issuer) != nil:
		return ErrInvalidIssuer
	case !exactClaim(in.Audience):
		return ErrInvalidAudience
	case !exactClaim(in.Subject) || strings.Contains(in.Subject, "*"):
		return ErrInvalidSubject
	case !in.Scope.Valid():
		return ErrInvalidScope
	case in.MaxTTLSeconds < MinMaxTTLSeconds || in.MaxTTLSeconds > MaxMaxTTLSeconds:
		return ErrInvalidTTL
	}
	return nil
}

func exactClaim(v string) bool {
	return v != "" && len(v) <= maxFieldLen && strings.TrimSpace(v) == v
}

// List returns every registered identity.
func (s *Service) List(ctx context.Context) ([]Identity, error) {
	ids, err := s.repo.List(ctx)
	if err != nil {
		return nil, fmt.Errorf("List: %w", err)
	}
	return ids, nil
}

// SetEnabled turns an identity on or off. Turning it off ends its outstanding
// tokens at once: Verify skips a disabled identity.
func (s *Service) SetEnabled(ctx context.Context, id string, enabled bool) (Identity, error) {
	ident, err := s.repo.SetEnabled(ctx, id, enabled)
	if err != nil {
		return Identity{}, fmt.Errorf("SetEnabled: %w", err)
	}
	action := AuditActionDisable
	if enabled {
		action = AuditActionEnable
	}
	s.record(ctx, action, ident.ID, map[string]any{"issuer": ident.Issuer, "subject": ident.Subject})
	return ident, nil
}

// Delete removes an identity and its tokens.
func (s *Service) Delete(ctx context.Context, id string) error {
	ident, err := s.repo.Delete(ctx, id)
	if err != nil {
		return fmt.Errorf("Delete: %w", err)
	}
	s.record(ctx, AuditActionDelete, ident.ID, map[string]any{"issuer": ident.Issuer, "subject": ident.Subject})
	return nil
}

// ExchangeRequest is a workload token and the lifetime the caller asks for.
type ExchangeRequest struct {
	SubjectToken string
	// RequestedTTLSeconds <= 0 asks for the identity's maximum.
	RequestedTTLSeconds int
}

// Exchange turns a workload token into a short-lived access token. Every
// failure is ErrExchangeRefused (or a wrapped infrastructure error): the
// reason is logged and, once a registered identity matched, audited, but
// never returned.
//
// The token's own exp is NOT a cap on the access token's lifetime: the access
// token lives min(requested, identity maximum) from now (ADR 100).
func (s *Service) Exchange(ctx context.Context, req ExchangeRequest) (Exchange, error) {
	if !s.enabled {
		return Exchange{}, ErrFederationDisabled
	}
	peek, err := auth.PeekWorkloadToken(req.SubjectToken)
	if err != nil {
		return Exchange{}, s.refuse(ctx, ReasonMalformed, "", "", err)
	}
	candidates, err := s.repo.Candidates(ctx, peek.Issuer)
	if err != nil {
		return Exchange{}, fmt.Errorf("Exchange: %w", err)
	}
	matches := slices.DeleteFunc(candidates, func(c Identity) bool {
		return c.Subject != peek.Subject || !slices.Contains(peek.Audience, c.Audience)
	})
	switch len(matches) {
	case 0:
		return Exchange{}, s.refuse(ctx, ReasonUnknownIdentity, peek.Issuer, "", nil)
	case 1:
	default:
		return Exchange{}, s.refuse(ctx, ReasonAmbiguous, peek.Issuer, "", nil)
	}
	ident := matches[0]

	claims, err := s.verifier.Verify(ctx, ident.Issuer, ident.Audience, req.SubjectToken)
	if err != nil {
		return Exchange{}, s.refuse(ctx, ReasonVerification, peek.Issuer, ident.ID, err)
	}
	if claims.Issuer != ident.Issuer || claims.Subject != ident.Subject {
		return Exchange{}, s.refuse(ctx, ReasonClaimMismatch, peek.Issuer, ident.ID, nil)
	}

	ttl := ident.MaxTTLSeconds
	if req.RequestedTTLSeconds > 0 && req.RequestedTTLSeconds < ttl {
		ttl = req.RequestedTTLSeconds
	}
	now := s.now()
	expiresAt := now.Add(time.Duration(ttl) * time.Second)
	plaintext, hash, err := newToken()
	if err != nil {
		return Exchange{}, fmt.Errorf("Exchange: %w", err)
	}
	tokenID, err := s.repo.IssueToken(ctx, ident.ID, ident.RevocationGeneration, hash, now, expiresAt, MaxActiveTokens)
	if errors.Is(err, ErrIdentityChanged) {
		return Exchange{}, s.refuse(ctx, ReasonIdentityChanged, peek.Issuer, ident.ID, err)
	}
	if err != nil {
		return Exchange{}, fmt.Errorf("Exchange: %w", err)
	}
	s.record(ctx, AuditActionExchange, ident.ID, map[string]any{
		"issuer": ident.Issuer, "subject": ident.Subject, "token_id": tokenID,
		"expires_at": expiresAt.UTC().Format(time.RFC3339), "ttl_seconds": ttl,
	})
	return Exchange{AccessToken: plaintext, ExpiresAt: expiresAt, ExpiresIn: ttl}, nil
}

// refuse logs and, when a registered identity matched (identityID set),
// audits a refused exchange, and returns ErrExchangeRefused. Refusals before a
// match are logged only: the caller is unauthenticated and chooses the issuer,
// so they must not be able to write audit rows at will.
func (s *Service) refuse(ctx context.Context, reason, issuer, identityID string, cause error) error {
	if len(issuer) > maxAuditIssuerLen {
		issuer = issuer[:maxAuditIssuerLen]
	}
	ev := log.FromContext(ctx).Warn().Str("reason", reason).Str("issuer", issuer).Str("client_ip", auth.ClientIPFromContext(ctx))
	if cause != nil {
		ev = ev.Err(cause)
	}
	ev.Msg("agent token exchange refused")
	if identityID != "" {
		s.auditFailure(ctx, identityID, issuer, reason)
	}
	return ErrExchangeRefused
}

// Verify authenticates a presented gpa_ access token. Anything wrong with it,
// and agent federation being off, is ErrNotFound.
func (s *Service) Verify(ctx context.Context, plaintext string) (VerifiedToken, error) {
	if !s.enabled || len(plaintext) != tokenLen || !strings.HasPrefix(plaintext, TokenPrefix) {
		return VerifiedToken{}, ErrNotFound
	}
	tok, err := s.repo.Verify(ctx, hashToken(plaintext), s.now())
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return VerifiedToken{}, ErrNotFound
		}
		return VerifiedToken{}, fmt.Errorf("Verify: %w", err)
	}
	return tok, nil
}

// newToken returns a fresh access token and the digest that is stored. 256
// random bits cannot be brute-forced from an unsalted SHA-256, the same as API
// keys and session tokens.
func newToken() (plaintext, hash string, err error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", "", fmt.Errorf("newToken: %w", err)
	}
	plaintext = TokenPrefix + hex.EncodeToString(raw)
	return plaintext, hashToken(plaintext), nil
}

func hashToken(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}
