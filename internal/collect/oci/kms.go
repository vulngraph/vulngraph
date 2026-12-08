package oci

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/oracle/oci-go-sdk/v65/keymanagement"
	"github.com/vulngraph/vulngraph/internal/app/asset"
)

// managementClient builds the per-vault client the Vault service requires.
type managementClient func(endpoint string) (keymanagement.KmsManagementClient, error)

// readKeys reads the keys of every active vault in the scope. A key whose
// rotation state cannot be read is left out and fails the family, so it never
// shows as rotated or as overdue.
func readKeys(ctx context.Context, cfg map[string]string, vaults keymanagement.KmsVaultClient, mgmt managementClient, now time.Time) ([]asset.Asset, error) {
	compartment := cfg["compartment_id"]
	var out []asset.Asset
	req := keymanagement.ListVaultsRequest{CompartmentId: &compartment}
	err := networkPages(func(page *string) (*string, error) {
		req.Page = page
		r, err := vaults.ListVaults(ctx, req)
		if err != nil {
			return nil, err
		}
		if r.Items == nil {
			return nil, fmt.Errorf("missing vault list")
		}
		for _, v := range r.Items {
			if v.LifecycleState != keymanagement.VaultSummaryLifecycleStateActive {
				continue
			}
			if v.ManagementEndpoint == nil || *v.ManagementEndpoint == "" {
				return nil, fmt.Errorf("vault without management endpoint")
			}
			c, err := mgmt(*v.ManagementEndpoint)
			if err != nil {
				return nil, err
			}
			rows, err := vaultKeys(ctx, cfg, c, now)
			if err != nil {
				return nil, err
			}
			out = append(out, rows...)
		}
		return r.OpcNextPage, nil
	})
	if err != nil {
		return nil, fmt.Errorf("read vault keys: %w", err)
	}
	return out, nil
}

func vaultKeys(ctx context.Context, cfg map[string]string, c keymanagement.KmsManagementClient, now time.Time) ([]asset.Asset, error) {
	compartment := cfg["compartment_id"]
	var out []asset.Asset
	req := keymanagement.ListKeysRequest{CompartmentId: &compartment}
	err := networkPages(func(page *string) (*string, error) {
		req.Page = page
		r, err := c.ListKeys(ctx, req)
		if err != nil {
			return nil, err
		}
		if r.Items == nil {
			return nil, fmt.Errorf("missing key list")
		}
		for _, k := range r.Items {
			if k.Id == nil || *k.Id == "" || k.LifecycleState != keymanagement.KeySummaryLifecycleStateEnabled || k.ProtectionMode == keymanagement.KeySummaryProtectionModeExternal {
				continue
			}
			a, err := keyAsset(ctx, cfg, c, k, now)
			if err != nil {
				return nil, err
			}
			out = append(out, a)
		}
		return r.OpcNextPage, nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func keyAsset(ctx context.Context, cfg map[string]string, c keymanagement.KmsManagementClient, k keymanagement.KeySummary, now time.Time) (asset.Asset, error) {
	got, err := c.GetKey(ctx, keymanagement.GetKeyRequest{KeyId: k.Id})
	if err != nil {
		return asset.Asset{}, err
	}
	interval := 0
	if got.IsAutoRotationEnabled != nil && *got.IsAutoRotationEnabled && got.AutoKeyRotationDetails != nil && got.AutoKeyRotationDetails.RotationIntervalInDays != nil {
		interval = *got.AutoKeyRotationDetails.RotationIntervalInDays
	}
	versions, err := c.ListKeyVersions(ctx, keymanagement.ListKeyVersionsRequest{KeyId: k.Id, Limit: common.Int(1), SortBy: keymanagement.ListKeyVersionsSortByTimecreated, SortOrder: keymanagement.ListKeyVersionsSortOrderDesc})
	if err != nil {
		return asset.Asset{}, err
	}
	if len(versions.Items) == 0 {
		return asset.Asset{}, fmt.Errorf("key without versions")
	}
	age, ok := ageDays(versions.Items[0].TimeCreated, now)
	if !ok {
		return asset.Asset{}, fmt.Errorf("undated key version")
	}
	a := regionalAsset(cfg, "oci_kms_key", *k.Id, k.DisplayName, string(got.LifecycleState))
	a.Metadata["auto_rotation_interval_days"] = strconv.Itoa(interval)
	a.Metadata["current_version_age_days"] = strconv.Itoa(age)
	return a, nil
}
