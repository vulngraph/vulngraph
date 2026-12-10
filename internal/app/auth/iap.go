package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"fmt"
	"net/http"

	"github.com/golang-jwt/jwt/v5"

	"github.com/vulngraph/vulngraph/pkg/safenet"
)

// iapKeySetURL is Google's published EC public-key set for IAP JWT verification.
const iapKeySetURL = "https://www.gstatic.com/iap/verify/public_key-jwk"

// iapClaims is the relevant payload of a GCP IAP JWT.
type iapClaims struct {
	Email string `json:"email"`
	jwt.RegisteredClaims
}

// iapValidator validates X-Goog-IAP-JWT-Assertion JWTs issued by Cloud IAP.
// Keys are cached like an OIDC issuer's (keyCache): refreshed hourly, refetched
// once on an unknown kid, and kept through a failed fetch.
type iapValidator struct {
	audience string
	keySet   string // iapKeySetURL; a test server in tests
	client   *http.Client
	keyCache
}

func newIAPValidator(audience string) *iapValidator {
	return &iapValidator{audience: audience, keySet: iapKeySetURL, client: safenet.New(idTokenFetchTimeout)}
}

// iapIssuer is the iss every Cloud IAP assertion carries. Google documents the
// check as mandatory: the key set alone does not pin the token to IAP.
const iapIssuer = "https://cloud.google.com/iap"

// Validate validates the IAP JWT and returns the identity it asserts. The
// subject ("accounts.google.com:<id>") is what the account is bound to, exactly
// as an OIDC sign-in binds (issuer, sub): the email alone is a mutable
// attribute, and matching on it hands an account to whoever is later issued
// that address.
func (v *iapValidator) Validate(ctx context.Context, raw string) (OIDCIdentity, error) {
	if err := v.refresh(ctx, false, v.fetchKeys); err != nil {
		return OIDCIdentity{}, fmt.Errorf("iap: key refresh: %w", err)
	}
	var claims iapClaims
	_, err := jwt.ParseWithClaims(raw, &claims, func(t *jwt.Token) (any, error) { return v.verificationKey(ctx, t, v.fetchKeys) },
		jwt.WithAudience(v.audience),
		jwt.WithIssuer(iapIssuer),
		jwt.WithExpirationRequired(),
		jwt.WithIssuedAt(),
		jwt.WithValidMethods([]string{"ES256"}),
	)
	if err != nil {
		return OIDCIdentity{}, fmt.Errorf("iap: %w", err)
	}
	if claims.Email == "" || claims.Subject == "" {
		return OIDCIdentity{}, fmt.Errorf("iap: assertion lacks email or sub")
	}
	return OIDCIdentity{Issuer: iapIssuer, Subject: claims.Subject, Email: NormalizeEmail(claims.Email)}, nil
}

// fetchKeys reads Google's IAP key set.
func (v *iapValidator) fetchKeys(ctx context.Context) (map[string]jwkKey, error) {
	var set struct {
		Keys []struct {
			Kid string `json:"kid"`
			Alg string `json:"alg"`
			Crv string `json:"crv"`
			X   string `json:"x"`
			Y   string `json:"y"`
		} `json:"keys"`
	}
	if err := getKeyJSON(ctx, v.client, v.keySet, &set); err != nil {
		return nil, fmt.Errorf("iap jwks: %w", err)
	}
	keys := make(map[string]jwkKey, len(set.Keys))
	for _, k := range set.Keys {
		if pub, err := jwkToECDSA(k.Crv, k.X, k.Y); err == nil {
			keys[k.Kid] = jwkKey{pub: pub, alg: k.Alg}
		}
	}
	return keys, nil
}

// jwkToECDSA converts JWK base64url x/y coordinates to an ecdsa.PublicKey.
func jwkToECDSA(crv, xB64, yB64 string) (*ecdsa.PublicKey, error) {
	var curve elliptic.Curve
	switch crv {
	case "P-256":
		curve = elliptic.P256()
	case "P-384":
		curve = elliptic.P384()
	default:
		return nil, fmt.Errorf("unsupported curve %q", crv)
	}
	xBytes, err := base64.RawURLEncoding.DecodeString(xB64)
	if err != nil {
		return nil, fmt.Errorf("decode x: %w", err)
	}
	yBytes, err := base64.RawURLEncoding.DecodeString(yB64)
	if err != nil {
		return nil, fmt.Errorf("decode y: %w", err)
	}
	size := (curve.Params().BitSize + 7) / 8
	if len(xBytes) > size || len(yBytes) > size {
		return nil, fmt.Errorf("coordinate longer than %d bytes for %s", size, crv)
	}
	point := make([]byte, 1+2*size)
	point[0] = 4 // uncompressed SEC 1 encoding
	copy(point[1+size-len(xBytes):1+size], xBytes)
	copy(point[1+2*size-len(yBytes):], yBytes)
	key, err := ecdsa.ParseUncompressedPublicKey(curve, point)
	if err != nil {
		return nil, fmt.Errorf("parse %s key: %w", crv, err)
	}
	return key, nil
}
