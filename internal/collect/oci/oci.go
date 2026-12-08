// Package oci reads compartment-scoped cloud inventory.
package oci

import (
	"context"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/oracle/oci-go-sdk/v65/containerengine"
	"github.com/oracle/oci-go-sdk/v65/core"
	"github.com/oracle/oci-go-sdk/v65/objectstorage"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/log"
)

type Collector struct{}

func New() *Collector { return &Collector{} }

var regionName = regexp.MustCompile(`^[a-z][a-z0-9]*(?:-[a-z0-9]+)+-[0-9]+$`)

func providerFor(cfg map[string]string) (common.ConfigurationProvider, error) {
	region := cfg["region"]
	if !regionName.MatchString(region) {
		return nil, fmt.Errorf("oci: invalid region identifier")
	}
	return common.NewRawConfigurationProvider(cfg["tenancy_id"], cfg["user_id"], region, cfg["fingerprint"], cfg["private_key_pem"], nil), nil
}

func clientFor(cfg map[string]string, h *http.Client) (objectstorage.ObjectStorageClient, error) {
	p, err := providerFor(cfg)
	if err != nil {
		return objectstorage.ObjectStorageClient{}, err
	}
	c, err := objectstorage.NewObjectStorageClientWithConfigurationProvider(p)
	if err != nil {
		return c, fmt.Errorf("oci: cannot initialize API signing credentials")
	}
	c.HTTPClient = h
	return c, nil
}

func readScope(ctx context.Context, cfg map[string]string, h *http.Client) (collect.Result, scopeEvidence, error) {
	var ev scopeEvidence
	c, err := clientFor(cfg, h)
	if err != nil {
		return collect.Result{}, ev, err
	}
	res, err := readBuckets(ctx, c, cfg)
	if err != nil {
		return collect.Result{}, ev, err
	}
	p, err := providerFor(cfg)
	if err != nil {
		return collect.Result{}, ev, err
	}
	vm, err := core.NewComputeClientWithConfigurationProvider(p)
	if err != nil {
		return collect.Result{}, ev, fmt.Errorf("oci: cannot initialize compute client")
	}
	oke, err := containerengine.NewContainerEngineClientWithConfigurationProvider(p)
	if err != nil {
		return collect.Result{}, ev, fmt.Errorf("oci: cannot initialize OKE client")
	}
	vm.HTTPClient = c.HTTPClient
	oke.HTTPClient = c.HTTPClient
	res, err = collectRegional(ctx, cfg, vm, oke, res)
	if err != nil {
		return collect.Result{}, ev, err
	}
	net, err := core.NewVirtualNetworkClientWithConfigurationProvider(p)
	if err != nil {
		return collect.Result{}, ev, fmt.Errorf("oci: cannot initialize VCN client")
	}
	net.HTTPClient = c.HTTPClient
	if err := observeNetwork(ctx, cfg, vm, net, &res); err != nil {
		if ctx.Err() != nil {
			return collect.Result{}, ev, ctx.Err()
		}
		res.Partial = true
		log.FromContext(ctx).Warn().Err(err).Str("family", "VCN reachability").Msg("OCI inventory incomplete")
	}
	pc, err := newPostureClients(p, h)
	if err != nil {
		return collect.Result{}, ev, err
	}
	if err := readPosture(ctx, cfg, pc, &res, &ev); err != nil {
		return collect.Result{}, ev, err
	}
	return res, ev, nil
}

func same(s *string, v string) bool { return s != nil && *s == v }

func readBuckets(ctx context.Context, c objectstorage.ObjectStorageClient, cfg map[string]string) (collect.Result, error) {
	ns, compartment := cfg["namespace"], cfg["compartment_id"]
	if ns == "" || compartment == "" {
		return collect.Result{}, fmt.Errorf("oci: missing namespace or compartment")
	}
	identity, err := c.GetNamespace(ctx, objectstorage.GetNamespaceRequest{})
	if err != nil {
		return collect.Result{}, fmt.Errorf("oci: get namespace: %w", err)
	}
	if !same(identity.Value, ns) {
		return collect.Result{}, fmt.Errorf("oci: namespace differs from signing tenancy")
	}
	req := objectstorage.ListBucketsRequest{NamespaceName: &ns, CompartmentId: &compartment, Limit: common.Int(100)}
	res := collect.Result{}
	pages := map[string]bool{}
	names := map[string]bool{}
	ids := map[string]bool{}
	now := time.Now()
	for {
		list, err := c.ListBuckets(ctx, req)
		if err != nil {
			return collect.Result{}, fmt.Errorf("oci: list buckets: %w", err)
		}
		if list.Items == nil {
			return collect.Result{}, fmt.Errorf("oci: missing bucket list")
		}
		for _, row := range list.Items {
			if !same(row.Namespace, ns) || !same(row.CompartmentId, compartment) || row.Name == nil || *row.Name == "" || names[*row.Name] {
				return collect.Result{}, fmt.Errorf("oci: inconsistent bucket list identity")
			}
			names[*row.Name] = true
			detail, err := c.GetBucket(ctx, objectstorage.GetBucketRequest{NamespaceName: &ns, BucketName: row.Name})
			if err != nil {
				return collect.Result{}, fmt.Errorf("oci: get bucket: %w", err)
			}
			b := detail.Bucket
			if !same(b.CompartmentId, compartment) || !same(b.Namespace, ns) || !same(b.Name, *row.Name) || b.Id == nil || *b.Id == "" || ids[*b.Id] {
				return collect.Result{}, fmt.Errorf("oci: bucket identity changed during enumeration")
			}
			ids[*b.Id] = true
			meta := map[string]string{"compartment_id": compartment, "namespace": ns}
			switch b.PublicAccessType {
			case objectstorage.BucketPublicAccessTypeNopublicaccess, objectstorage.BucketPublicAccessTypeObjectread, objectstorage.BucketPublicAccessTypeObjectreadwithoutlist:
				meta["public_access_type"] = string(b.PublicAccessType)
			default:
				return collect.Result{}, fmt.Errorf("oci: missing or unknown bucket public access type")
			}
			meta["kms_key_configured"] = cmkEncrypted(b.KmsKeyId)
			switch b.Versioning {
			case objectstorage.BucketVersioningEnabled, objectstorage.BucketVersioningSuspended, objectstorage.BucketVersioningDisabled:
				meta["versioning"] = string(b.Versioning)
			}
			res.Assets = append(res.Assets, asset.Asset{ID: *b.Id, Name: *b.Name, Type: "oci_bucket", Provider: asset.ProviderOCI, AccountID: cfg["tenancy_id"], Region: cfg["region"], Metadata: meta, LastSeen: now, DiscoveredAt: now})
		}
		if list.OpcNextPage == nil {
			return res, nil
		}
		token := *list.OpcNextPage
		if token == "" || pages[token] {
			return collect.Result{}, fmt.Errorf("oci: invalid or repeated pagination token")
		}
		pages[token] = true
		req.Page = list.OpcNextPage
	}
}

func collectRegional(ctx context.Context, cfg map[string]string, vm core.ComputeClient, oke containerengine.ContainerEngineClient, res collect.Result) (collect.Result, error) {
	families := []struct {
		name string
		read func(*string) ([]asset.Asset, *string, error)
	}{
		{"instances", func(page *string) ([]asset.Asset, *string, error) { return instancePage(ctx, cfg, vm, page) }},
		{"OKE clusters", func(page *string) ([]asset.Asset, *string, error) { return clusterPage(ctx, cfg, oke, page) }},
	}
	for _, family := range families {
		rows, err := readRegionalPages(family.read)
		if ctx.Err() != nil {
			return collect.Result{}, ctx.Err()
		}
		if err != nil {
			log.FromContext(ctx).Warn().Str("family", family.name).Err(err).Msg("OCI inventory incomplete")
			res.Partial = true
			continue
		}
		for _, row := range rows {
			splitTerminal(&res, row)
		}
	}
	return res, nil
}

// splitTerminal files a listed resource as inventory, or as terminal proof when
// Oracle lists it in the final state collect.OCITerminalStates names for its
// type.
func splitTerminal(res *collect.Result, row asset.Asset) {
	if row.Metadata["lifecycle_state"] == collect.OCITerminalStates[row.Type] {
		res.OCITerminal = append(res.OCITerminal, collect.TerminalAsset{ID: row.ID, AssetType: row.Type, Region: row.Region})
		return
	}
	res.Assets = append(res.Assets, row)
}

func instancePage(ctx context.Context, cfg map[string]string, vm core.ComputeClient, page *string) ([]asset.Asset, *string, error) {
	compartment := cfg["compartment_id"]
	r, err := vm.ListInstances(ctx, core.ListInstancesRequest{CompartmentId: &compartment, Page: page})
	if err != nil {
		return nil, nil, err
	}
	if r.Items == nil {
		return nil, nil, fmt.Errorf("missing instances")
	}
	rows := make([]asset.Asset, 0, len(r.Items))
	for _, v := range r.Items {
		state, ok := core.GetMappingInstanceLifecycleStateEnum(string(v.LifecycleState))
		if !ok || !same(v.CompartmentId, compartment) || v.Id == nil || *v.Id == "" {
			return nil, nil, fmt.Errorf("invalid instance identity or state")
		}
		a := regionalAsset(cfg, "oci_instance", *v.Id, v.DisplayName, string(state))
		if v.Shape != nil {
			a.Metadata["shape"] = *v.Shape
		}
		if v.AvailabilityDomain != nil {
			a.Metadata["availability_domain"] = *v.AvailabilityDomain
		}
		instancePosture(v, a.Metadata)
		rows = append(rows, a)
	}
	return rows, r.OpcNextPage, nil
}

func clusterPage(ctx context.Context, cfg map[string]string, oke containerengine.ContainerEngineClient, page *string) ([]asset.Asset, *string, error) {
	compartment := cfg["compartment_id"]
	r, err := oke.ListClusters(ctx, containerengine.ListClustersRequest{CompartmentId: &compartment, Page: page})
	if err != nil {
		return nil, nil, err
	}
	if r.Items == nil {
		return nil, nil, fmt.Errorf("missing clusters")
	}
	rows := make([]asset.Asset, 0, len(r.Items))
	for _, v := range r.Items {
		state, ok := containerengine.GetMappingClusterLifecycleStateEnum(string(v.LifecycleState))
		if !ok || !same(v.CompartmentId, compartment) || v.Id == nil || *v.Id == "" {
			return nil, nil, fmt.Errorf("invalid cluster identity or state")
		}
		a := regionalAsset(cfg, "oci_oke_cluster", *v.Id, v.Name, string(state))
		if v.KubernetesVersion != nil {
			a.Metadata["kubernetes_version"] = *v.KubernetesVersion
		}
		if v.EndpointConfig != nil && v.EndpointConfig.IsPublicIpEnabled != nil {
			a.Metadata["endpoint_public_ip_enabled"] = strconv.FormatBool(*v.EndpointConfig.IsPublicIpEnabled)
		}
		rows = append(rows, a)
	}
	return rows, r.OpcNextPage, nil
}

func regionalAsset(cfg map[string]string, typ, id string, name *string, state string) asset.Asset {
	display := id
	if name != nil && *name != "" {
		display = *name
	}
	now := time.Now()
	return asset.Asset{ID: id, Name: display, Type: typ, Provider: asset.ProviderOCI, AccountID: cfg["tenancy_id"], Region: cfg["region"], Metadata: map[string]string{"compartment_id": cfg["compartment_id"], "lifecycle_state": state}, LastSeen: now, DiscoveredAt: now}
}

func readRegionalPages(load func(*string) ([]asset.Asset, *string, error)) ([]asset.Asset, error) {
	var all []asset.Asset
	seenIDs := map[string]bool{}
	tokens := map[string]bool{}
	var page *string
	for {
		rows, next, err := load(page)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			if seenIDs[row.ID] {
				return nil, fmt.Errorf("duplicate resource identity")
			}
			seenIDs[row.ID] = true
			all = append(all, row)
		}
		if next == nil {
			return all, nil
		}
		if *next == "" || tokens[*next] {
			return nil, fmt.Errorf("invalid or repeated page token")
		}
		tokens[*next] = true
		page = next
	}
}

// instancePosture records the CIS compute settings the instance reports. A
// setting the API leaves out stays absent: a shape without a platform
// configuration has no secure boot to read.
func instancePosture(v core.Instance, meta map[string]string) {
	if v.InstanceOptions != nil && v.InstanceOptions.AreLegacyImdsEndpointsDisabled != nil {
		meta["legacy_imds_disabled"] = strconv.FormatBool(*v.InstanceOptions.AreLegacyImdsEndpointsDisabled)
	}
	if v.PlatformConfig != nil && v.PlatformConfig.GetIsSecureBootEnabled() != nil {
		meta["secure_boot_enabled"] = strconv.FormatBool(*v.PlatformConfig.GetIsSecureBootEnabled())
	}
	if lo := v.LaunchOptions; lo != nil {
		switch {
		case lo.IsEncryptionInTransitEnabled != nil:
			meta["in_transit_encryption_enabled"] = strconv.FormatBool(*lo.IsEncryptionInTransitEnabled)
		case lo.IsPvEncryptionInTransitEnabled != nil:
			meta["in_transit_encryption_enabled"] = strconv.FormatBool(*lo.IsPvEncryptionInTransitEnabled)
		}
	}
}
