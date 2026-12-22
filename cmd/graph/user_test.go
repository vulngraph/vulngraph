package main

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/app/auth"
)

type stubUsers struct {
	users      []auth.User
	err        error
	gotEmail   string
	gotPass    string
	removed    bool
	enrolled   bool
	revokedFor int64
	disabled   bool
}

func (s *stubUsers) CreateUser(_ context.Context, email, password string, role auth.Role) (auth.User, error) {
	s.gotEmail, s.gotPass = email, password
	return auth.User{Email: email, Role: role}, s.err
}

func (s *stubUsers) ListUsers(context.Context) ([]auth.User, error) { return s.users, s.err }

func (s *stubUsers) ResetPassword(_ context.Context, email, password string) (auth.PasswordReset, error) {
	s.gotEmail, s.gotPass = email, password
	return auth.PasswordReset{SessionsRevoked: s.revokedFor, Disabled: s.disabled}, s.err
}

func (s *stubUsers) EnrollTOTP(_ context.Context, email string) (string, error) {
	s.gotEmail, s.enrolled = email, true
	return "otpauth://totp/Vulngraph:" + email, s.err
}

func (s *stubUsers) RemoveTOTP(_ context.Context, email string) error {
	s.gotEmail, s.removed = email, true
	return s.err
}

func (s *stubUsers) IssueToken(context.Context, string) (string, error) { return "tok", s.err }

func TestUserList_PrintsOneLinePerUserWithoutSecrets(t *testing.T) {
	disabled := time.Now()
	svc := &stubUsers{users: []auth.User{
		{Email: "a@example.com", Role: auth.RoleAdmin, TOTPEnabled: true},
		{Email: "b@example.com", Role: auth.RoleViewer, DisabledAt: &disabled},
	}}
	var out bytes.Buffer

	require.NoError(t, userList(context.Background(), svc, &out, nil))

	require.Equal(t, "EMAIL          ROLE    2FA  DISABLED\n"+
		"a@example.com  admin   on   no\n"+
		"b@example.com  viewer  off  yes\n", out.String())
}

func TestUserList_StoreErrorIsReturned(t *testing.T) {
	err := userList(context.Background(), &stubUsers{err: errors.New("db down")}, &bytes.Buffer{}, nil)
	require.ErrorContains(t, err, "user list: db down")
}

func TestUserPassword(t *testing.T) {
	t.Run("generates and prints a password once", func(t *testing.T) {
		svc := &stubUsers{revokedFor: 2}
		var out bytes.Buffer

		require.NoError(t, userPassword(context.Background(), svc, &out, []string{"--email", "A@Example.com"}))

		require.Len(t, svc.gotPass, 24)
		require.Equal(t, "password reset for a@example.com; 2 session(s) ended\npassword: "+svc.gotPass+"\n", out.String())
	})

	t.Run("a disabled account is flagged", func(t *testing.T) {
		var out bytes.Buffer
		require.NoError(t, userPassword(context.Background(), &stubUsers{disabled: true}, &out, []string{"--email", "a@example.com"}))
		require.Contains(t, out.String(), "(account is disabled)\n")
	})

	t.Run("a given password is used and not echoed", func(t *testing.T) {
		svc := &stubUsers{}
		var out bytes.Buffer

		require.NoError(t, userPassword(context.Background(), svc, &out, []string{"--email", "a@example.com", "--password", "a-chosen-password"}))

		require.Equal(t, "a-chosen-password", svc.gotPass)
		require.NotContains(t, out.String(), "a-chosen-password")
	})

	t.Run("email is required", func(t *testing.T) {
		err := userPassword(context.Background(), &stubUsers{}, &bytes.Buffer{}, nil)
		require.ErrorContains(t, err, "--email is required")
	})

	t.Run("service errors are wrapped and nothing is printed", func(t *testing.T) {
		var out bytes.Buffer
		err := userPassword(context.Background(), &stubUsers{err: auth.ErrNotFound}, &out, []string{"--email", "x@example.com"})
		require.ErrorIs(t, err, auth.ErrNotFound)
		require.Empty(t, out.String(), "no password is printed when the reset failed")
	})
}

func TestUserTOTP(t *testing.T) {
	t.Run("plain enrolls and prints the URL", func(t *testing.T) {
		svc := &stubUsers{}
		var out bytes.Buffer

		require.NoError(t, userTOTP(context.Background(), svc, &out, []string{"--email", "a@example.com"}))

		require.True(t, svc.enrolled)
		require.False(t, svc.removed)
		require.Equal(t, "otpauth://totp/Vulngraph:a@example.com\n", out.String())
	})

	t.Run("--remove clears it", func(t *testing.T) {
		svc := &stubUsers{}
		var out bytes.Buffer

		require.NoError(t, userTOTP(context.Background(), svc, &out, []string{"--email", "A@example.com", "--remove"}))

		require.True(t, svc.removed)
		require.False(t, svc.enrolled)
		require.Equal(t, "TOTP removed for a@example.com\n", out.String())
	})

	t.Run("--remove reports a user with none, or no such user", func(t *testing.T) {
		for _, want := range []error{auth.ErrTOTPNotEnrolled, auth.ErrNotFound} {
			err := userTOTP(context.Background(), &stubUsers{err: want}, &bytes.Buffer{}, []string{"--email", "a@example.com", "--remove"})
			require.ErrorIs(t, err, want)
		}
	})

	t.Run("email is required", func(t *testing.T) {
		err := userTOTP(context.Background(), &stubUsers{}, &bytes.Buffer{}, []string{"--remove"})
		require.ErrorContains(t, err, "--email is required")
	})
}

func TestUserCreate_GeneratesPasswordWhenOmitted(t *testing.T) {
	svc := &stubUsers{}
	var out bytes.Buffer

	require.NoError(t, userCreate(context.Background(), svc, &out, []string{"--email", "a@example.com", "--role", "admin"}))

	require.Equal(t, "created a@example.com (admin)\npassword: "+svc.gotPass+"\n", out.String())
}

func TestUserCmd_UsageNamesEverySubcommand(t *testing.T) {
	err := userCmd(context.Background(), nil, noEnv)
	for _, sub := range []string{"create", "list", "password", "totp", "token"} {
		require.ErrorContains(t, err, sub)
	}
}
