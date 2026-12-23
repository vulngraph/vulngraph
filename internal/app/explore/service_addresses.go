package explore

import (
	"context"

	"github.com/vulngraph/vulngraph/pkg/log"
)

// Address is the internet-facing address of an asset.
type Address struct {
	PublicIP string
	Domain   string
}

// AddressReader looks up asset addresses by id. CHRepo implements it.
type AddressReader interface {
	Addresses(ctx context.Context, ids []string) (map[string]Address, error)
}

// WithAddressReader enables WithAddresses.
func WithAddressReader(r AddressReader) Option {
	return func(s *Service) { s.addresses = r }
}

// WithAddresses fills PublicIP and Domain on the result's asset nodes. The
// graph engine carries no addresses, so they come from the inventory. known is
// false when the lookup failed or is not configured: the nodes come back
// untouched and a missing address must read as unknown, never as "no address".
func (s *Service) WithAddresses(ctx context.Context, res Result) (out Result, known bool) {
	if len(res.Nodes) == 0 {
		return res, true
	}
	if s.addresses == nil {
		return res, false
	}
	ids := make([]string, len(res.Nodes))
	for i, n := range res.Nodes {
		ids[i] = n.ID
	}
	found, err := s.addresses.Addresses(ctx, ids)
	if err != nil {
		log.FromContext(ctx).Warn().Err(err).Msg("graph result address hydration failed")
		return res, false
	}
	nodes := make([]Node, len(res.Nodes))
	copy(nodes, res.Nodes)
	for i := range nodes {
		if a, ok := found[nodes[i].ID]; ok {
			nodes[i].PublicIP = a.PublicIP
			nodes[i].Domain = a.Domain
		}
	}
	res.Nodes = nodes
	return res, true
}
