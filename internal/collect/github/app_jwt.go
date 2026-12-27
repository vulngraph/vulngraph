package github

import (
	"fmt"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// normalizePEM repairs a PEM key whose line breaks were flattened — e.g. set
// via `helm --set github.privateKey=...`, which strips newlines, leaving the
// whole key on one line that Go's PEM parser rejects. It rebuilds the header/
// footer and re-wraps the base64 body at 64 columns. A key that already has
// newlines is returned unchanged.
func normalizePEM(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || strings.Contains(s, "\n") {
		return s
	}
	const beginTag, endTag = "-----BEGIN ", "-----END "
	if !strings.HasPrefix(s, beginTag) {
		return s
	}
	ei := strings.Index(s, endTag)
	if ei < 0 {
		return s
	}
	hdrClose := strings.Index(s[len(beginTag):], "-----")
	if hdrClose < 0 {
		return s
	}
	header := s[:len(beginTag)+hdrClose+len("-----")]
	footer := s[ei:]
	body := strings.Join(strings.Fields(s[len(header):ei]), "")

	var b strings.Builder
	b.WriteString(header)
	b.WriteByte('\n')
	for i := 0; i < len(body); i += 64 {
		b.WriteString(body[i:min(i+64, len(body))])
		b.WriteByte('\n')
	}
	b.WriteString(footer)
	b.WriteByte('\n')
	return b.String()
}

// appJWT builds the short-lived RS256 JWT that authenticates as the App itself.
func appJWT(appID, privateKeyPEM string) (string, error) {
	if appID == "" || privateKeyPEM == "" {
		return "", fmt.Errorf("appJWT: app_id and private_key_pem are required")
	}
	key, err := jwt.ParseRSAPrivateKeyFromPEM([]byte(normalizePEM(privateKeyPEM)))
	if err != nil {
		return "", fmt.Errorf("appJWT: parse key: %w", err)
	}
	now := time.Now()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.RegisteredClaims{
		Issuer:    appID,
		IssuedAt:  jwt.NewNumericDate(now.Add(-30 * time.Second)), // clock-skew slack
		ExpiresAt: jwt.NewNumericDate(now.Add(9 * time.Minute)),   // GitHub max is 10m
	})
	signed, err := tok.SignedString(key)
	if err != nil {
		return "", fmt.Errorf("appJWT: sign: %w", err)
	}
	return signed, nil
}
