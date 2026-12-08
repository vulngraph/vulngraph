package oci

import (
	"context"
	"fmt"
	"net/http"
	"time"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/oracle/oci-go-sdk/v65/core"
	"github.com/oracle/oci-go-sdk/v65/events"
	"github.com/oracle/oci-go-sdk/v65/filestorage"
	"github.com/oracle/oci-go-sdk/v65/identity"
	"github.com/oracle/oci-go-sdk/v65/keymanagement"
	"github.com/oracle/oci-go-sdk/v65/logging"
	"github.com/oracle/oci-go-sdk/v65/ons"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// postureClients are the SDK clients of the posture reads, built once per
// scope so tests can point each at a fake endpoint.
type postureClients struct {
	identity identity.IdentityClient
	block    core.BlockstorageClient
	files    filestorage.FileStorageClient
	net      core.VirtualNetworkClient
	vaults   keymanagement.KmsVaultClient
	mgmt     managementClient
	events   events.EventsClient
	subs     ons.NotificationDataPlaneClient
	logs     logging.LoggingManagementClient
}

func newPostureClients(p common.ConfigurationProvider, h *http.Client) (postureClients, error) {
	var c postureClients
	var err error
	if c.identity, err = identity.NewIdentityClientWithConfigurationProvider(p); err != nil {
		return c, fmt.Errorf("oci: cannot initialize identity client")
	}
	if c.block, err = core.NewBlockstorageClientWithConfigurationProvider(p); err != nil {
		return c, fmt.Errorf("oci: cannot initialize block storage client")
	}
	if c.files, err = filestorage.NewFileStorageClientWithConfigurationProvider(p); err != nil {
		return c, fmt.Errorf("oci: cannot initialize file storage client")
	}
	if c.net, err = core.NewVirtualNetworkClientWithConfigurationProvider(p); err != nil {
		return c, fmt.Errorf("oci: cannot initialize VCN client")
	}
	if c.vaults, err = keymanagement.NewKmsVaultClientWithConfigurationProvider(p); err != nil {
		return c, fmt.Errorf("oci: cannot initialize vault client")
	}
	if c.events, err = events.NewEventsClientWithConfigurationProvider(p); err != nil {
		return c, fmt.Errorf("oci: cannot initialize events client")
	}
	if c.subs, err = ons.NewNotificationDataPlaneClientWithConfigurationProvider(p); err != nil {
		return c, fmt.Errorf("oci: cannot initialize notifications client")
	}
	if c.logs, err = logging.NewLoggingManagementClientWithConfigurationProvider(p); err != nil {
		return c, fmt.Errorf("oci: cannot initialize logging client")
	}
	c.mgmt = func(endpoint string) (keymanagement.KmsManagementClient, error) {
		m, err := keymanagement.NewKmsManagementClientWithConfigurationProvider(p, endpoint)
		if err != nil {
			return m, fmt.Errorf("oci: cannot initialize key management client")
		}
		m.HTTPClient = h
		return m, nil
	}
	c.identity.HTTPClient, c.block.HTTPClient, c.files.HTTPClient, c.net.HTTPClient = h, h, h, h
	c.vaults.HTTPClient, c.events.HTTPClient, c.subs.HTTPClient, c.logs.HTTPClient = h, h, h, h
	return c, nil
}

// readPosture adds the storage, network, key and monitoring posture of one
// scope. A family that fails is dropped whole, logged and reported partial: its
// assets are absent and its evidence is never written as a default.
func readPosture(ctx context.Context, cfg map[string]string, c postureClients, res *collect.Result, ev *scopeEvidence) error {
	fail := func(family string, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		log.FromContext(ctx).Warn().Err(err).Str("family", family).Msg("OCI posture incomplete")
		res.Partial = true
		return nil
	}
	family := func(name string, load func() ([]asset.Asset, error)) error {
		rows, err := load()
		if err != nil {
			return fail(name, err)
		}
		res.Assets = append(res.Assets, rows...)
		return nil
	}
	tenancy, now := cfg["tenancy_id"], time.Now()
	ads, adErr := availabilityDomains(ctx, c.identity, tenancy)
	perAD := func(read func(ad string, page *string) ([]asset.Asset, *string, error)) ([]asset.Asset, error) {
		if adErr != nil {
			return nil, adErr
		}
		var all []asset.Asset
		for _, ad := range ads {
			rows, err := readRegionalPages(func(page *string) ([]asset.Asset, *string, error) { return read(ad, page) })
			if err != nil {
				return nil, err
			}
			all = append(all, rows...)
		}
		return all, nil
	}
	var defaults map[string]bool
	if inv, err := readVCNs(ctx, cfg, c.net); err != nil {
		if err := fail("VCNs", err); err != nil {
			return err
		}
	} else {
		defaults = inv.defaultLists
		ev.vcns, ev.vcnsRead = inv.count, true
	}
	reads := []struct {
		name string
		load func() ([]asset.Asset, error)
	}{
		{"block volumes", func() ([]asset.Asset, error) {
			return readRegionalPages(func(p *string) ([]asset.Asset, *string, error) { return volumePage(ctx, cfg, c.block, p) })
		}},
		{"boot volumes", func() ([]asset.Asset, error) {
			return perAD(func(ad string, p *string) ([]asset.Asset, *string, error) {
				return bootVolumePage(ctx, cfg, c.block, ad, p)
			})
		}},
		{"file systems", func() ([]asset.Asset, error) {
			return perAD(func(ad string, p *string) ([]asset.Asset, *string, error) {
				return fileSystemPage(ctx, cfg, c.files, ad, p)
			})
		}},
		{"subnets", func() ([]asset.Asset, error) {
			return readRegionalPages(func(p *string) ([]asset.Asset, *string, error) { return subnetPage(ctx, cfg, c.net, p) })
		}},
		{"security lists", func() ([]asset.Asset, error) {
			return readRegionalPages(func(p *string) ([]asset.Asset, *string, error) { return securityListPage(ctx, cfg, c.net, defaults, p) })
		}},
		{"network security groups", func() ([]asset.Asset, error) {
			return readRegionalPages(func(p *string) ([]asset.Asset, *string, error) { return groupPage(ctx, cfg, c.net, p) })
		}},
		{"vault keys", func() ([]asset.Asset, error) { return readKeys(ctx, cfg, c.vaults, c.mgmt, now) }},
	}
	for _, r := range reads {
		if err := family(r.name, r.load); err != nil {
			return err
		}
	}
	return readMonitoring(ctx, cfg, c, fail, ev)
}

// readMonitoring reads the service logs of the scope and, for a tenancy-wide
// connector, its notification subscriptions and, in the root compartment, its
// event rules.
func readMonitoring(ctx context.Context, cfg map[string]string, c postureClients, fail func(string, error) error, ev *scopeEvidence) error {
	region, compartment := cfg["region"], cfg["compartment_id"]
	if keys, err := readLogs(ctx, c.logs, region, compartment); err != nil {
		if err := fail("service logs", err); err != nil {
			return err
		}
	} else {
		ev.logs, ev.logsRead = keys, true
	}
	if cfg["discovery_mode"] != "tenancy" {
		return nil
	}
	if n, err := countSubscriptions(ctx, c.subs, compartment); err != nil {
		if err := fail("notification subscriptions", err); err != nil {
			return err
		}
	} else {
		ev.subscriptions, ev.subsRead = n, true
	}
	if compartment != cfg["tenancy_id"] {
		return nil
	}
	types, err := readEventRules(ctx, c.events, compartment)
	if err != nil {
		return fail("event rules", err)
	}
	ev.eventTypes, ev.eventsRead = types, true
	return nil
}
