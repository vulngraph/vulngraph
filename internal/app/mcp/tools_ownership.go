package mcp

// Read-only view of Settings → Ownership: the tag keys owner resolution reads
// and the alias groups that fold several labels into one team. Changing them
// is a person's, through the admin-only, session-only PUT. The settings span
// the whole estate, so a credential limited to some accounts is refused.

import (
	"context"
	"fmt"

	"github.com/vulngraph/vulngraph/internal/app/ownerconfig"
)

const toolGetOwnershipSettings = "get_ownership_settings"

// OwnerSettingsReader reads the owner configuration. *ownerconfig.Service implements it.
type OwnerSettingsReader interface {
	Get(ctx context.Context) (ownerconfig.Settings, error)
	EnvTagKeys() []string
}

// WithOwnershipSettings registers the read-only get_ownership_settings tool.
func (h *Handler) WithOwnershipSettings(r OwnerSettingsReader) *Handler {
	h.register(tool{
		Name:        toolGetOwnershipSettings,
		Annotations: annRead,
		Description: "Settings → Ownership, as GET /api/settings/ownership: how an asset's owner team is resolved. " +
			"env_tag_keys (OWNER_TAG_KEYS and the built-in defaults) are read first, then the saved tag_keys, then CODEOWNERS and the declaring repository. " +
			"aliases are the alias groups: each canonical team and the labels (a tag value, a CODEOWNERS team, an email) folded into it, " +
			"so list_assets and list_findings owner=<canonical> match every alias. " +
			"updated_at is when a person last saved them. Read only: only a signed-in admin changes them.",
		InputSchema: objSchema(nil),
		handler: func(ctx context.Context, _ map[string]any) (any, error) {
			st, err := r.Get(ctx)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", toolGetOwnershipSettings, err)
			}
			out := ownerconfig.NewSettingsResponse(st, r.EnvTagKeys())
			// Who saved them is an email: shown to signed-in sessions only.
			out.UpdatedBy = ""
			return out, nil
		},
	})
	return h
}
