package auth

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func totpHintFixture(t *testing.T) (*Service, *fakeRepo) {
	t.Helper()
	repo := newFakeRepo()
	svc := NewService(repo)
	for _, email := range []string{"a@example.com", "b@example.com"} {
		_, err := svc.CreateUser(context.Background(), email, testPassword, RoleViewer)
		require.NoError(t, err)
	}
	return svc, repo
}

func TestTOTPPossible(t *testing.T) {
	ctx := context.Background()
	enroll := func(t *testing.T, svc *Service, email string) {
		t.Helper()
		_, err := svc.EnrollTOTP(ctx, email)
		require.NoError(t, err)
	}

	tests := []struct {
		name  string
		setup func(t *testing.T, svc *Service, repo *fakeRepo)
		want  bool
	}{
		{"nobody enrolled", func(*testing.T, *Service, *fakeRepo) {}, false},
		{"enabled password user enrolled", func(t *testing.T, svc *Service, _ *fakeRepo) {
			enroll(t, svc, "a@example.com")
		}, true},
		{"REQUIRE_ADMIN_TOTP with nobody enrolled", func(_ *testing.T, svc *Service, _ *fakeRepo) {
			svc.WithRequireAdminTOTP(true)
		}, true},
		{"store error shows the field", func(_ *testing.T, _ *Service, repo *fakeRepo) {
			repo.totpHintErr = errors.New("db down")
		}, true},
		{"enrolled but disabled does not count", func(t *testing.T, svc *Service, repo *fakeRepo) {
			enroll(t, svc, "a@example.com")
			repo.disable("a@example.com")
		}, false},
		{"enrolled but bound to an IdP does not count", func(t *testing.T, svc *Service, repo *fakeRepo) {
			enroll(t, svc, "a@example.com")
			c := repo.users["a@example.com"]
			c.OIDCIssuer, c.OIDCSubject = "https://idp.example", "sub-1"
			repo.users["a@example.com"] = c
		}, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc, repo := totpHintFixture(t)
			tc.setup(t, svc, repo)
			require.Equal(t, tc.want, svc.TOTPPossible(ctx))
		})
	}
}

// The providers endpoint is unauthenticated, so the answer is cached: a burst
// of calls reaches the store once, and the cache expires.
func TestTOTPPossible_CachesWithinTTL(t *testing.T) {
	ctx := context.Background()
	svc, repo := totpHintFixture(t)
	clock := time.Now()
	svc.now = func() time.Time { return clock }

	for range 50 {
		require.False(t, svc.TOTPPossible(ctx))
	}
	require.Equal(t, 1, repo.totpHintCalls)

	_, err := svc.EnrollTOTP(ctx, "a@example.com")
	require.NoError(t, err)
	require.False(t, svc.TOTPPossible(ctx), "still within the TTL")

	clock = clock.Add(totpHintTTL + time.Second)
	require.True(t, svc.TOTPPossible(ctx))
	require.Equal(t, 2, repo.totpHintCalls)
}
