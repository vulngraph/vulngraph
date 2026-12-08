package oci

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/oracle/oci-go-sdk/v65/keymanagement"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// keyMaxAge is the rotation window CIS asks of customer-managed keys.
const keyMaxAge = 365 * 24 * time.Hour

// managementClient builds the per-vault client the Vault service requires.
type managementClient func(endpoint string) (keymanagement.KmsManagementClient, error)

func newManagementClient(p common.ConfigurationProvider, h *http.Client) managementClient {
	return func(endpoint string) (keymanagement.KmsManagementClient, error) {
		m, err := keymanagement.NewKmsManagementClientWithConfigurationProvider(p, endpoint)
		if err != nil {
			return m, fmt.Errorf("oci: cannot initialize key management client")
		}
		m.HTTPClient = h
		return m, nil
	}
}

// readVaultEndpoints lists the management endpoints of the active vaults of
// one scope. A key can live in a different compartment than its vault, so the
// keys themselves are listed later, per endpoint, across every scope.
func readVaultEndpoints(ctx context.Context, cfg map[string]string, vaults keymanagement.KmsVaultClient) ([]string, error) {
	compartment := cfg["compartment_id"]
	var out []string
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
			out = append(out, *v.ManagementEndpoint)
		}
		return r.OpcNextPage, nil
	})
	if err != nil {
		return nil, fmt.Errorf("list vaults: %w", err)
	}
	return out, nil
}

// keyUnit is one vault endpoint read in one compartment of its region.
type keyUnit struct{ region, endpoint, compartment string }

// readKeysAcrossScopes lists, for every vault endpoint found in a region, the
// keys of every compartment the connector reads in that region. It makes one
// ListKeys sequence per vault and compartment, at most scopeConcurrency at a
// time. A unit that fails is logged and reported as partial; the keys of the
// others are kept, and a key never shows as rotated or overdue unless its own
// rotation state was read.
func readKeysAcrossScopes(ctx context.Context, cfg map[string]string, mgmt managementClient, endpoints map[string][]string, compartments []string, now time.Time) (collect.Result, bool) {
	var units []keyUnit
	for region, eps := range endpoints {
		for _, ep := range eps {
			for _, comp := range compartments {
				units = append(units, keyUnit{region, ep, comp})
			}
		}
	}
	slices.SortFunc(units, func(a, b keyUnit) int {
		return strings.Compare(a.region+a.endpoint+a.compartment, b.region+b.endpoint+b.compartment)
	})
	rows := make([][]asset.Asset, len(units))
	failed := make([]bool, len(units))
	var wg sync.WaitGroup
	sem := make(chan struct{}, scopeConcurrency)
	for i, u := range units {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				if rec := recover(); rec != nil {
					failed[i] = true
				}
			}()
			scoped := maps.Clone(cfg)
			scoped["region"], scoped["compartment_id"] = u.region, u.compartment
			c, err := mgmt(u.endpoint)
			if err == nil {
				rows[i], err = vaultKeys(ctx, scoped, c, now)
			}
			if err != nil {
				log.FromContext(ctx).Warn().Err(err).Str("region", u.region).Str("compartment", u.compartment).Msg("OCI keys incomplete")
				failed[i] = true
			}
		}()
	}
	wg.Wait()
	var res collect.Result
	seen := map[string]bool{}
	for i := range units {
		res.Partial = res.Partial || failed[i]
		for _, a := range rows[i] {
			if !seen[a.ID] {
				seen[a.ID] = true
				splitTerminal(&res, a)
			}
		}
	}
	if ctx.Err() != nil {
		res.Partial = true
	}
	return res, res.Partial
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
			if k.Id == nil || *k.Id == "" {
				continue
			}
			if k.LifecycleState == keymanagement.KeySummaryLifecycleStateDeleted {
				out = append(out, regionalAsset(cfg, "oci_kms_key", *k.Id, k.DisplayName, string(k.LifecycleState)))
				continue
			}
			if k.LifecycleState != keymanagement.KeySummaryLifecycleStateEnabled || k.ProtectionMode == keymanagement.KeySummaryProtectionModeExternal {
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
	if got.CurrentKeyVersion == nil || *got.CurrentKeyVersion == "" {
		return asset.Asset{}, fmt.Errorf("key without a current version")
	}
	version, err := c.GetKeyVersion(ctx, keymanagement.GetKeyVersionRequest{KeyId: k.Id, KeyVersionId: got.CurrentKeyVersion})
	if err != nil {
		return asset.Asset{}, err
	}
	age, ok := ageDays(version.TimeCreated, now)
	if !ok {
		return asset.Asset{}, fmt.Errorf("undated key version")
	}
	a := regionalAsset(cfg, "oci_kms_key", *k.Id, k.DisplayName, string(got.LifecycleState))
	a.Metadata["auto_rotation_interval_days"] = strconv.Itoa(interval)
	a.Metadata["current_version_age_days"] = strconv.Itoa(age)
	a.Metadata["current_version_overdue"] = strconv.FormatBool(now.Sub(version.TimeCreated.Time) > keyMaxAge)
	return a, nil
}
