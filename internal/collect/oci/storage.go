package oci

import (
	"context"
	"fmt"
	"strconv"

	"github.com/oracle/oci-go-sdk/v65/core"
	"github.com/oracle/oci-go-sdk/v65/filestorage"
	"github.com/oracle/oci-go-sdk/v65/identity"
	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// cmkEncrypted records whether a volume or file system names a customer-managed
// key. A resource listed without one is encrypted with an Oracle-managed key,
// which is an observation, not a missing read.
func cmkEncrypted(keyID *string) string { return strconv.FormatBool(keyID != nil && *keyID != "") }

func volumePage(ctx context.Context, cfg map[string]string, vm core.BlockstorageClient, page *string) ([]asset.Asset, *string, error) {
	compartment := cfg["compartment_id"]
	r, err := vm.ListVolumes(ctx, core.ListVolumesRequest{CompartmentId: &compartment, Page: page})
	if err != nil {
		return nil, nil, err
	}
	if r.Items == nil {
		return nil, nil, fmt.Errorf("missing volumes")
	}
	rows := make([]asset.Asset, 0, len(r.Items))
	for _, v := range r.Items {
		if !same(v.CompartmentId, compartment) || v.Id == nil || *v.Id == "" {
			return nil, nil, fmt.Errorf("invalid volume identity")
		}
		if v.LifecycleState == core.VolumeLifecycleStateTerminating || v.LifecycleState == core.VolumeLifecycleStateTerminated {
			continue
		}
		a := regionalAsset(cfg, "oci_block_volume", *v.Id, v.DisplayName, string(v.LifecycleState))
		a.Metadata["cmk_encrypted"] = cmkEncrypted(v.KmsKeyId)
		rows = append(rows, a)
	}
	return rows, r.OpcNextPage, nil
}

func bootVolumePage(ctx context.Context, cfg map[string]string, vm core.BlockstorageClient, ad string, page *string) ([]asset.Asset, *string, error) {
	compartment := cfg["compartment_id"]
	r, err := vm.ListBootVolumes(ctx, core.ListBootVolumesRequest{CompartmentId: &compartment, AvailabilityDomain: &ad, Page: page})
	if err != nil {
		return nil, nil, err
	}
	if r.Items == nil {
		return nil, nil, fmt.Errorf("missing boot volumes")
	}
	rows := make([]asset.Asset, 0, len(r.Items))
	for _, v := range r.Items {
		if !same(v.CompartmentId, compartment) || v.Id == nil || *v.Id == "" {
			return nil, nil, fmt.Errorf("invalid boot volume identity")
		}
		if v.LifecycleState == core.BootVolumeLifecycleStateTerminating || v.LifecycleState == core.BootVolumeLifecycleStateTerminated {
			continue
		}
		a := regionalAsset(cfg, "oci_boot_volume", *v.Id, v.DisplayName, string(v.LifecycleState))
		a.Metadata["cmk_encrypted"] = cmkEncrypted(v.KmsKeyId)
		rows = append(rows, a)
	}
	return rows, r.OpcNextPage, nil
}

func fileSystemPage(ctx context.Context, cfg map[string]string, fs filestorage.FileStorageClient, ad string, page *string) ([]asset.Asset, *string, error) {
	compartment := cfg["compartment_id"]
	r, err := fs.ListFileSystems(ctx, filestorage.ListFileSystemsRequest{CompartmentId: &compartment, AvailabilityDomain: &ad, Page: page})
	if err != nil {
		return nil, nil, err
	}
	if r.Items == nil {
		return nil, nil, fmt.Errorf("missing file systems")
	}
	rows := make([]asset.Asset, 0, len(r.Items))
	for _, v := range r.Items {
		if !same(v.CompartmentId, compartment) || v.Id == nil || *v.Id == "" {
			return nil, nil, fmt.Errorf("invalid file system identity")
		}
		if v.LifecycleState == filestorage.FileSystemSummaryLifecycleStateDeleting || v.LifecycleState == filestorage.FileSystemSummaryLifecycleStateDeleted {
			continue
		}
		a := regionalAsset(cfg, "oci_file_system", *v.Id, v.DisplayName, string(v.LifecycleState))
		a.Metadata["cmk_encrypted"] = cmkEncrypted(v.KmsKeyId)
		rows = append(rows, a)
	}
	return rows, r.OpcNextPage, nil
}

// availabilityDomains lists the names boot volume and file system listings
// must be queried by.
func availabilityDomains(ctx context.Context, c identity.IdentityClient, tenancy string) ([]string, error) {
	r, err := c.ListAvailabilityDomains(ctx, identity.ListAvailabilityDomainsRequest{CompartmentId: &tenancy})
	if err != nil {
		return nil, fmt.Errorf("list availability domains: %w", err)
	}
	var names []string
	for _, ad := range r.Items {
		if ad.Name == nil || *ad.Name == "" {
			return nil, fmt.Errorf("unnamed availability domain")
		}
		names = append(names, *ad.Name)
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("no availability domains")
	}
	return names, nil
}
