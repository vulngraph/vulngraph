package connector

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
)

// SetEnvironment stores the declaration and returns the one it replaced. An id
// that matches no row, or is not a UUID, is ErrNotFound.
func (r *PGRepo) SetEnvironment(ctx context.Context, id string, d EnvironmentDeclaration) (EnvironmentDeclaration, error) {
	if err := d.Validate(); err != nil {
		return EnvironmentDeclaration{}, fmt.Errorf("SetEnvironment: %w", err)
	}
	accounts := d.Accounts
	if accounts == nil {
		accounts = map[string]asset.Environment{}
	}
	raw, err := json.Marshal(accounts)
	if err != nil {
		return EnvironmentDeclaration{}, fmt.Errorf("SetEnvironment: encode accounts: %w", err)
	}
	prev, err := r.q.SetConnectorEnvironment(ctx, sqlcgen.SetConnectorEnvironmentParams{
		ID: id, Environment: string(d.Default), AccountEnvironments: raw,
	})
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.Is(err, pgx.ErrNoRows) || (errors.As(err, &pgErr) && pgErr.Code == invalidTextRepresentation) {
			return EnvironmentDeclaration{}, ErrNotFound
		}
		return EnvironmentDeclaration{}, fmt.Errorf("SetEnvironment: %w", err)
	}
	return environmentFromColumns(prev.PreviousEnvironment, prev.PreviousAccountEnvironments), nil
}

// environmentFromColumns maps the stored declaration to the domain value.
// Anything that is not a valid declaration (an unparseable map, a value other
// than prod/staging/dev) is dropped: an unreadable declaration declares
// nothing, so the asset reads as unknown, which every guard treats as prod.
func environmentFromColumns(def string, accounts []byte) EnvironmentDeclaration {
	var d EnvironmentDeclaration
	if env, ok := asset.ParseDeclaredEnvironment(def); ok {
		d.Default = env
	}
	var raw map[string]string
	if len(accounts) == 0 || json.Unmarshal(accounts, &raw) != nil {
		return d
	}
	for acct, v := range raw {
		env, ok := asset.ParseDeclaredEnvironment(v)
		if !ok || !declaredAccountRE.MatchString(acct) {
			continue
		}
		if d.Accounts == nil {
			d.Accounts = map[string]asset.Environment{}
		}
		d.Accounts[acct] = env
	}
	return d
}
