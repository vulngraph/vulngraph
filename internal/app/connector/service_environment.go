package connector

import (
	"context"
	"fmt"
	"maps"
)

// SetEnvironment replaces a connector's environment declaration (the zero
// value clears it) and writes a connector.environment_change audit row. The
// next sync stamps it on the connector's assets; until then they keep what the
// previous sync stamped.
func (s *Service) SetEnvironment(ctx context.Context, id string, d EnvironmentDeclaration) error {
	if err := d.Validate(); err != nil {
		return fmt.Errorf("SetEnvironment: %w", err)
	}
	before, err := s.repo.SetEnvironment(ctx, id, d)
	if err != nil {
		return fmt.Errorf("SetEnvironment: %w", err)
	}
	s.record(ctx, AuditActionEnvironmentChange, id, map[string]any{
		"before": environmentAuditValue(before),
		"after":  environmentAuditValue(d),
	})
	parent, err := s.getStored(ctx, id)
	if err != nil {
		return fmt.Errorf("SetEnvironment: load parent: %w", err)
	}
	if parent.Type == TypeAWS {
		rows, err := s.repo.List(ctx, false)
		if err != nil {
			return fmt.Errorf("SetEnvironment: list children: %w", err)
		}
		for _, row := range rows {
			if row.Type != TypeKubernetes {
				continue
			}
			if err := s.decryptInto(&row); err != nil {
				return fmt.Errorf("SetEnvironment: inspect child: %w", err)
			}
			if row.Config[ChildKeyAWSConnectorID] == id {
				if _, err := s.repo.SetEnvironment(ctx, row.ID, d); err != nil {
					return fmt.Errorf("SetEnvironment: child %s: %w", row.ID, err)
				}
			}
		}
	}
	return nil
}

func environmentAuditValue(d EnvironmentDeclaration) map[string]any {
	accounts := map[string]string{}
	for k, v := range maps.All(d.Accounts) {
		accounts[k] = string(v)
	}
	return map[string]any{"environment": string(d.Default), "accounts": accounts}
}
