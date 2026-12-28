package main

import (
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/vulngraph/vulngraph/internal/app/codefix"
	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/govern"
	"github.com/vulngraph/vulngraph/internal/app/note"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
	"github.com/vulngraph/vulngraph/internal/app/supersede"
	"github.com/vulngraph/vulngraph/internal/app/suppress"
)

// supersedeService builds the re-key carry-over over each owning domain's
// idempotent CarryFrom: the supersede service orchestrates them and records
// each pair last (ADR 057).
func supersedeService(pool *pgxpool.Pool) *supersede.Service {
	return supersede.NewService(supersede.NewPGRepo(pool),
		supersede.NamedCarrier{Name: "suppression", Carrier: suppress.NewPGRepo(pool)},
		supersede.NamedCarrier{Name: "verdict", Carrier: govern.NewPGRepo(pool)},
		supersede.NamedCarrier{Name: "notes", Carrier: note.NewPGRepo(pool)},
		supersede.NamedCarrier{Name: "alert_state", Carrier: enrichcache.NewPGRepo(pool)},
		supersede.NamedCarrier{Name: "reasoning", Carrier: reasoncache.NewPGRepo(pool)},
		supersede.NamedCarrier{Name: "code_fix_links", Carrier: codefix.NewPGRepo(pool)},
	)
}
