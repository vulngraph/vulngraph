//go:build integration

package asset

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/vulngraph/vulngraph/internal/db"
)

// TestDNSTargetHolders_ReadsCurrentAndReleasedHolders: the holder read finds
// an Elastic IP by address, a load balancer by its host name whatever its case
// or trailing dot, and a bucket by name. An instance that has since let an
// address go is still returned, with the address among its past ones and not
// its current one. A DNS record that carries the address is not a holder.
func TestDNSTargetHolders_ReadsCurrentAndReleasedHolders(t *testing.T) {
	ctx := context.Background()
	ch, err := db.NewCH(ctx, "clickhouse://graph:graph@localhost:9000/graph", 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ch.Close() })
	repo := NewCHRepo(ch)

	p := "it-dnstargets-" + uuid.NewString() + "-"
	t.Cleanup(func() {
		_ = ch.Exec(context.Background(), "ALTER TABLE assets DELETE WHERE id LIKE ?", p+"%")
	})
	const eipIP, releasedIP = "203.0.113.77", "198.51.100.77"
	lbHost := p + "lb-1.us-east-1.elb.amazonaws.com"
	now := time.Now().UTC().Truncate(time.Second)
	prov := map[string]string{"prov_connector_id": "c1"}
	require.NoError(t, repo.UpsertAssets(ctx, []Asset{
		{ID: p + "eip", Type: "elastic_ip", Provider: ProviderAWS, Region: "eu-west-1", PublicIP: eipIP, Metadata: prov, LastSeen: now, DiscoveredAt: now},
		{ID: p + "i", Type: "ec2_instance", Provider: ProviderAWS, Region: "eu-west-1", PublicIP: releasedIP, Metadata: prov, LastSeen: now, DiscoveredAt: now},
		{ID: p + "lb", Type: "load_balancer", Provider: ProviderAWS, Region: "us-east-1", Domain: "IT-" + lbHost + ".", Metadata: prov, LastSeen: now, DiscoveredAt: now},
		{ID: p + "bucket", Type: "s3_bucket", Provider: ProviderAWS, Region: "us-east-1", Metadata: prov, LastSeen: now, DiscoveredAt: now},
		{ID: p + "rec", Type: "dns_record", Provider: ProviderAWS, Region: "global", PublicIP: eipIP, Metadata: prov, LastSeen: now, DiscoveredAt: now},
	}))
	// The instance's newer version no longer holds its address.
	require.NoError(t, repo.UpsertAssets(ctx, []Asset{
		{ID: p + "i", Type: "ec2_instance", Provider: ProviderAWS, Region: "eu-west-1", Metadata: prov, LastSeen: now, DiscoveredAt: now},
	}))

	got, err := repo.DNSTargetHolders(ctx, DNSTargetQuery{
		IPs:     []string{eipIP, releasedIP},
		Domains: []string{"it-" + lbHost},
		Buckets: []string{p + "bucket"},
	})
	require.NoError(t, err)
	mine := map[string]DNSTargetHolder{}
	for _, h := range got {
		if strings.HasPrefix(h.ID, p) {
			mine[h.ID] = h
		}
	}
	require.Len(t, mine, 4, "the DNS record is not a holder")
	require.Equal(t, eipIP, mine[p+"eip"].PublicIP)
	require.Equal(t, "c1", mine[p+"eip"].ConnectorID)
	require.Empty(t, mine[p+"i"].PublicIP, "the latest version is read")
	require.Contains(t, mine[p+"i"].PastPublicIPs, releasedIP)
	require.Equal(t, "load_balancer", mine[p+"lb"].Type)
	require.Equal(t, "s3_bucket", mine[p+"bucket"].Type)

	empty, err := repo.DNSTargetHolders(ctx, DNSTargetQuery{IPs: []string{eipIP}})
	require.NoError(t, err, "empty value lists bind as empty arrays")
	require.NotEmpty(t, empty)
}
