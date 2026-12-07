package oci

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"time"

	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/oracle/oci-go-sdk/v65/identity"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/log"
	"github.com/vulngraph/vulngraph/pkg/safenet"
)

func (*Collector) Collect(ctx context.Context, cfg map[string]string) (collect.Result, error) {
	h := safenet.New(30 * time.Second)
	h.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	defer h.CloseIdleConnections()
	read := func(ctx context.Context, cfg map[string]string) (collect.Result, error) {
		return readScope(ctx, cfg, h)
	}
	switch cfg["discovery_mode"] {
	case "", "scope":
		return read(ctx, cfg)
	case "tenancy":
	default:
		return collect.Result{}, fmt.Errorf("oci: discovery_mode must be scope or tenancy")
	}
	tenancy := cfg["tenancy_id"]
	if tenancy == "" || cfg["compartment_id"] != tenancy {
		return collect.Result{}, fmt.Errorf("oci: tenancy discovery requires the tenancy OCID as compartment_id")
	}
	p, err := providerFor(cfg)
	if err != nil {
		return collect.Result{}, err
	}
	c, err := identity.NewIdentityClientWithConfigurationProvider(p)
	if err != nil {
		return collect.Result{}, fmt.Errorf("oci: cannot initialize identity client")
	}
	c.HTTPClient = h
	regions, compartments, err := discover(ctx, c, tenancy)
	if err != nil {
		return collect.Result{}, err
	}
	return readScopes(ctx, cfg, regions, compartments, read)
}

func discover(ctx context.Context, c identity.IdentityClient, tenancy string) ([]string, []string, error) {
	r, err := c.ListRegionSubscriptions(ctx, identity.ListRegionSubscriptionsRequest{TenancyId: &tenancy})
	if err != nil {
		return nil, nil, fmt.Errorf("oci: list subscribed regions: %w", err)
	}
	var regions []string
	seen := map[string]bool{}
	for _, sub := range r.Items {
		if sub.RegionName == nil || !regionName.MatchString(*sub.RegionName) || seen[*sub.RegionName] {
			return nil, nil, fmt.Errorf("oci: invalid region subscription")
		}
		seen[*sub.RegionName] = true
		switch sub.Status {
		case identity.RegionSubscriptionStatusReady:
			regions = append(regions, *sub.RegionName)
		case identity.RegionSubscriptionStatusInProgress:
		default:
			return nil, nil, fmt.Errorf("oci: unknown region subscription status")
		}
	}
	if len(regions) == 0 {
		return nil, nil, fmt.Errorf("oci: no ready subscribed regions")
	}
	compartments := []string{tenancy}
	ids := map[string]bool{tenancy: true}
	tokens := map[string]bool{}
	req := identity.ListCompartmentsRequest{CompartmentId: &tenancy, CompartmentIdInSubtree: common.Bool(true), AccessLevel: identity.ListCompartmentsAccessLevelAny, LifecycleState: identity.CompartmentLifecycleStateActive}
	for {
		r, err := c.ListCompartments(ctx, req)
		if err != nil {
			return nil, nil, fmt.Errorf("oci: list compartments: %w", err)
		}
		if r.Items == nil {
			return nil, nil, fmt.Errorf("oci: missing compartment list")
		}
		for _, item := range r.Items {
			if item.Id == nil || *item.Id == "" || ids[*item.Id] || item.LifecycleState != identity.CompartmentLifecycleStateActive {
				return nil, nil, fmt.Errorf("oci: invalid compartment listing")
			}
			ids[*item.Id] = true
			compartments = append(compartments, *item.Id)
		}
		if r.OpcNextPage == nil {
			return regions, compartments, nil
		}
		if *r.OpcNextPage == "" || tokens[*r.OpcNextPage] {
			return nil, nil, fmt.Errorf("oci: invalid compartment page token")
		}
		tokens[*r.OpcNextPage] = true
		req.Page = r.OpcNextPage
	}
}

func readScopes(ctx context.Context, cfg map[string]string, regions, compartments []string, read func(context.Context, map[string]string) (collect.Result, error)) (collect.Result, error) {
	var result collect.Result
	successful := 0
	seen := map[string]bool{}
	for _, region := range regions {
		for _, compartment := range compartments {
			if err := ctx.Err(); err != nil {
				return collect.Result{}, err
			}
			scoped := maps.Clone(cfg)
			scoped["region"], scoped["compartment_id"] = region, compartment
			r, err := read(ctx, scoped)
			if ctx.Err() != nil {
				return collect.Result{}, ctx.Err()
			}
			if err != nil {
				log.FromContext(ctx).Warn().Err(err).Str("region", region).Str("compartment", compartment).Msg("OCI scope incomplete")
				result.Partial = true
				continue
			}
			successful++
			result.Partial = result.Partial || r.Partial
			for _, a := range r.Assets {
				if seen[a.ID] {
					return collect.Result{}, fmt.Errorf("oci: resource appeared in multiple discovery scopes")
				}
				seen[a.ID] = true
			}
			for _, terminal := range r.OCITerminal {
				if seen[terminal.ID] {
					return collect.Result{}, fmt.Errorf("oci: conflicting resource observations")
				}
				seen[terminal.ID] = true
			}
			result.OCITerminal = append(result.OCITerminal, r.OCITerminal...)
			result.Assets = append(result.Assets, r.Assets...)
			result.Findings = append(result.Findings, r.Findings...)
			result.Edges = append(result.Edges, r.Edges...)
		}
	}
	if successful == 0 {
		return collect.Result{}, fmt.Errorf("oci: no inventory scopes readable")
	}
	return result, nil
}
