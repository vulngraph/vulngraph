package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"os"
	"text/tabwriter"

	"github.com/vulngraph/vulngraph/internal/app/audit"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/db"
)

const userUsage = "graph user <create|list|password|totp|token>"

// userService is the part of auth.Service the user commands call.
type userService interface {
	CreateUser(ctx context.Context, email, password string, role auth.Role) (auth.User, error)
	ListUsers(ctx context.Context) ([]auth.User, error)
	ResetPassword(ctx context.Context, email, password string) (auth.PasswordReset, error)
	EnrollTOTP(ctx context.Context, email string) (string, error)
	RemoveTOTP(ctx context.Context, email string) error
	IssueToken(ctx context.Context, email string) (string, error)
}

// userCmd handles `graph user create|list|password|totp|token`.
func userCmd(ctx context.Context, args []string, getenv func(string) string) error {
	if len(args) < 1 {
		return fmt.Errorf("usage: %s", userUsage)
	}

	// A short-lived CLI command never overlaps with the long-running pods'
	// steady-state pool usage, but it still needs to fit inside whatever
	// headroom is free at the moment it runs — small and safe either way.
	pool, err := db.NewPool(ctx, pgDSN(getenv), 5)
	if err != nil {
		return fmt.Errorf("user: %w", err)
	}
	defer pool.Close()
	cipher, err := newCipher(getenv)
	if err != nil {
		return fmt.Errorf("user: %w", err)
	}
	// Every user command is an audited admin action, so it needs ClickHouse
	// as well. It is checked up front; a write that fails after the change
	// logs AUDIT WRITE FAILED and the change stands.
	ch, err := db.NewCH(ctx, chDSN(getenv), 1)
	if err != nil {
		return fmt.Errorf("user: audit trail: %w", err)
	}
	defer func() { _ = ch.Close() }()
	svc := auth.NewService(auth.NewPGRepo(pool, cipher)).
		WithAudit(audit.NewService(audit.NewCHRepo(ch)).WithFallbackActor(audit.ActorCLI))

	switch args[0] {
	case "create":
		return userCreate(ctx, svc, os.Stdout, args[1:])
	case "list":
		return userList(ctx, svc, os.Stdout, args[1:])
	case "password":
		return userPassword(ctx, svc, os.Stdout, args[1:])
	case "totp":
		return userTOTP(ctx, svc, os.Stdout, args[1:])
	case "token":
		return userToken(ctx, svc, os.Stdout, args[1:])
	default:
		return fmt.Errorf("unknown user command %q (usage: %s)", args[0], userUsage)
	}
}

func userCreate(ctx context.Context, svc userService, out io.Writer, args []string) error {
	fs := flag.NewFlagSet("user create", flag.ContinueOnError)
	email := fs.String("email", "", "user email (required)")
	role := fs.String("role", "viewer", "role: admin, analyst, or viewer")
	password := fs.String("password", "", "password (generated when omitted; prefer that, since a password passed here is exposed to shell history and process listings)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *email == "" {
		return fmt.Errorf("user create: --email is required")
	}

	pw, generated, err := passwordOrGenerate(*password)
	if err != nil {
		return fmt.Errorf("user create: %w", err)
	}

	user, err := svc.CreateUser(ctx, *email, pw, auth.Role(*role))
	if err != nil {
		return fmt.Errorf("user create: %w", err)
	}

	_, _ = fmt.Fprintf(out, "created %s (%s)\n", user.Email, user.Role)
	if generated {
		_, _ = fmt.Fprintf(out, "password: %s\n", pw)
	}
	return nil
}

// userList prints every user, one per line. It never prints a credential:
// only whether a TOTP is enrolled.
func userList(ctx context.Context, svc userService, out io.Writer, args []string) error {
	fs := flag.NewFlagSet("user list", flag.ContinueOnError)
	if err := fs.Parse(args); err != nil {
		return err
	}
	users, err := svc.ListUsers(ctx)
	if err != nil {
		return fmt.Errorf("user list: %w", err)
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "EMAIL\tROLE\t2FA\tDISABLED")
	for _, u := range users {
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", u.Email, u.Role, onOff(u.TOTPEnabled), yesNo(u.DisabledAt != nil))
	}
	if err := tw.Flush(); err != nil {
		return fmt.Errorf("user list: %w", err)
	}
	return nil
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

// userPassword sets a new password for an existing user and ends that user's
// sessions. Like user create, the password is generated and printed once.
func userPassword(ctx context.Context, svc userService, out io.Writer, args []string) error {
	fs := flag.NewFlagSet("user password", flag.ContinueOnError)
	email := fs.String("email", "", "user email (required)")
	password := fs.String("password", "", "new password (generated when omitted; prefer that, since a password passed here is exposed to shell history and process listings)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *email == "" {
		return fmt.Errorf("user password: --email is required")
	}

	pw, generated, err := passwordOrGenerate(*password)
	if err != nil {
		return fmt.Errorf("user password: %w", err)
	}
	res, err := svc.ResetPassword(ctx, *email, pw)
	if err != nil {
		return fmt.Errorf("user password: %w", err)
	}

	_, _ = fmt.Fprintf(out, "password reset for %s; %d session(s) ended\n", auth.NormalizeEmail(*email), res.SessionsRevoked)
	if res.Disabled {
		_, _ = fmt.Fprintln(out, "(account is disabled)")
	}
	if generated {
		_, _ = fmt.Fprintf(out, "password: %s\n", pw)
	}
	return nil
}

func passwordOrGenerate(given string) (pw string, generated bool, err error) {
	if given != "" {
		return given, false, nil
	}
	pw, err = generatePassword()
	return pw, true, err
}

// userToken mints a session token for an existing user and prints it, with no
// password or TOTP step. The token is a full session for that user (7 days,
// the user's role), not an API key: Vulngraph cannot tell it from the person
// signing in, so for ADR 087 it counts as a person. It runs non-destructive
// executor actions with no grant, mints two-person grants and manages users
// and keys, all of which an API key is refused. Use it for bootstrap (connector
// registration needs an admin) and hand it only to tooling you would let act
// as that person; give agents and standing CI jobs an API key. End it with
// POST /api/users/{id}/revoke-sessions.
func userToken(ctx context.Context, svc userService, out io.Writer, args []string) error {
	fs := flag.NewFlagSet("user token", flag.ContinueOnError)
	email := fs.String("email", "", "user email (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *email == "" {
		return fmt.Errorf("user token: --email is required")
	}

	token, err := svc.IssueToken(ctx, *email)
	if err != nil {
		return fmt.Errorf("user token: %w", err)
	}
	_, _ = fmt.Fprintln(out, token)
	return nil
}

// userTOTP enrolls a TOTP secret and prints its otpauth:// URL, or with
// --remove clears the secret so the user signs in with the password alone.
func userTOTP(ctx context.Context, svc userService, out io.Writer, args []string) error {
	fs := flag.NewFlagSet("user totp", flag.ContinueOnError)
	email := fs.String("email", "", "user email (required)")
	remove := fs.Bool("remove", false, "remove the enrolled TOTP instead of enrolling one")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *email == "" {
		return fmt.Errorf("user totp: --email is required")
	}

	if *remove {
		if err := svc.RemoveTOTP(ctx, *email); err != nil {
			return fmt.Errorf("user totp: %w", err)
		}
		_, _ = fmt.Fprintf(out, "TOTP removed for %s\n", auth.NormalizeEmail(*email))
		return nil
	}

	url, err := svc.EnrollTOTP(ctx, *email)
	if err != nil {
		return fmt.Errorf("user totp: %w", err)
	}
	_, _ = fmt.Fprintln(out, url)
	return nil
}

func generatePassword() (string, error) {
	raw := make([]byte, 18)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}
