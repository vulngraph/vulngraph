package jobs

import (
	"context"

	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// accountNamer names an AWS connector's own account (connector.Service).
type accountNamer interface {
	AccountName(ctx context.Context, c connector.Connector) (string, error)
}

// withAccountName sets collect.AccountNameConfigKey on cfg, a copy the sync
// owns (withConnectorID), to the name the connector's account goes by, so the
// account anchor carries a name and not only its id. A failed read leaves it
// unset: the account is then named by its id, never by a guess.
func withAccountName(ctx context.Context, namer accountNamer, c connector.Connector, cfg map[string]string) map[string]string {
	name, err := namer.AccountName(ctx, c)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Str("connector_id", c.ID).
			Msg("sync: account name read failed; the account is named by its id")
		return cfg
	}
	if name != "" {
		cfg[collect.AccountNameConfigKey] = name
	}
	return cfg
}
