// Package ownerconfig stores the operator's owner configuration: the owner
// tag keys consulted beyond OWNER_TAG_KEYS and the defaults, and the alias
// groups that name one team by several labels. asset.Service resolves owners
// with it; the finding list and facets fold owners through it.
package ownerconfig

import (
	"errors"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// ErrNeedsPerson refuses a change made on an API key: owner configuration
// renames every owner in the estate, so a signed-in person makes it.
var ErrNeedsPerson = errors.New("ownerconfig: changing the owner configuration needs a signed-in person")

// ErrUnavailable is a read whose source is not wired in this process.
var ErrUnavailable = errors.New("ownerconfig: not available")

// AuditTarget is the audit_events target type of a change.
const AuditTarget = "owner_settings"

// AuditActionUpdate is the audit action of a saved configuration.
const AuditActionUpdate = "owner_settings.update"

// Settings is the stored configuration. The zero value is "nothing saved".
type Settings struct {
	TagKeys   []string
	Aliases   []asset.OwnerAliasGroup
	UpdatedBy string
	UpdatedAt time.Time
}

// Config is the form owner resolution consumes.
func (s Settings) Config() asset.OwnerConfig {
	return asset.OwnerConfig{TagKeys: s.TagKeys, Aliases: asset.NewOwnerAliases(s.Aliases)}
}

// Suggestion is an owner-like tag key resolution does not consult, and how
// many live assets carry it.
type Suggestion struct {
	Key    string
	Assets int
}
