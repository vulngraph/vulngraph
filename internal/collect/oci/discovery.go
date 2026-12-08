package oci

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"sync"
	"time"

	"github.com/oracle/oci-go-sdk/v65/cloudguard"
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
	tenancyMode := false
	switch cfg["discovery_mode"] {
	case "", "scope":
	case "tenancy":
		tenancyMode = true
	default:
		return collect.Result{}, fmt.Errorf("oci: discovery_mode must be scope or tenancy")
	}
	if !tenancyMode {
		sink := newEvidenceSink(cfg["tenancy_id"], 1, 1, false)
		res, err := readSink(ctx, cfg, h, sink)
		if err != nil {
			return collect.Result{}, err
		}
		sink.annotate(res.Assets)
		addKeys(ctx, cfg, h, sink, &res, []string{cfg["compartment_id"]})
		return res, nil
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
	cg, err := cloudguard.NewCloudGuardClientWithConfigurationProvider(p)
	if err != nil {
		return collect.Result{}, fmt.Errorf("oci: cannot initialize Cloud Guard client")
	}
	cg.HTTPClient = h
	regions, compartments, err := discover(ctx, c, tenancy)
	if err != nil {
		return collect.Result{}, err
	}
	sink := newEvidenceSink(tenancy, len(regions), len(compartments), true)
	res, err := readScopes(ctx, cfg, regions, compartments, func(ctx context.Context, cfg map[string]string) (collect.Result, error) {
		return readSink(ctx, cfg, h, sink)
	})
	if err != nil {
		return collect.Result{}, err
	}
	sink.annotate(res.Assets)
	addKeys(ctx, cfg, h, sink, &res, compartments)
	readTenancy(ctx, cfg, c, cg, sink, &res, len(compartments), time.Now())
	return res, nil
}

// addKeys lists the keys of every vault found, in every compartment read, and
// adds them to the result. A failed listing makes the result partial and keeps
// the root-compartment resource count from being written.
func addKeys(ctx context.Context, cfg map[string]string, h *http.Client, sink *evidenceSink, res *collect.Result, compartments []string) {
	endpoints := sink.vaultEndpoints()
	if len(endpoints) == 0 {
		return
	}
	p, err := providerFor(cfg)
	if err != nil {
		res.Partial = true
		sink.markRootIncomplete()
		return
	}
	keys, partial := readKeysAcrossScopes(ctx, cfg, newManagementClient(p, h), endpoints, compartments, time.Now())
	res.Assets = append(res.Assets, keys.Assets...)
	res.OCITerminal = append(res.OCITerminal, keys.OCITerminal...)
	if partial {
		res.Partial = true
		sink.markRootIncomplete()
	}
}

// readSink reads one scope and files its tenancy-wide evidence with the sink.
func readSink(ctx context.Context, cfg map[string]string, h *http.Client, sink *evidenceSink) (collect.Result, error) {
	res, ev, err := readScope(ctx, cfg, h)
	sink.add(cfg["region"], cfg["compartment_id"], res, ev, err)
	return res, err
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

// scopeConcurrency bounds how many region and compartment pairs are read at
// once. A tenancy has regions times compartments scopes, and each is several
// calls, so reading them one at a time scales poorly with tenancy size.
const scopeConcurrency = 4

type scopeRead struct {
	region, compartment string
	result              collect.Result
	err                 error
}

// readScopes reads every region and compartment pair, at most scopeConcurrency
// at a time, and merges the results in scope order. A scope that fails marks
// the result partial; the others are still collected.
func readScopes(ctx context.Context, cfg map[string]string, regions, compartments []string, read func(context.Context, map[string]string) (collect.Result, error)) (collect.Result, error) {
	scopes := make([]scopeRead, 0, len(regions)*len(compartments))
	for _, region := range regions {
		for _, compartment := range compartments {
			scopes = append(scopes, scopeRead{region: region, compartment: compartment})
		}
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, scopeConcurrency)
	for i := range scopes {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(s *scopeRead) {
			defer wg.Done()
			defer func() { <-sem }()
			defer func() {
				if rec := recover(); rec != nil {
					s.err = fmt.Errorf("panic: %v", rec)
				}
			}()
			scoped := maps.Clone(cfg)
			scoped["region"], scoped["compartment_id"] = s.region, s.compartment
			s.result, s.err = read(ctx, scoped)
		}(&scopes[i])
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return collect.Result{}, err
	}

	var result collect.Result
	successful := 0
	seen := map[string]bool{}
	for _, s := range scopes {
		if s.err != nil {
			log.FromContext(ctx).Warn().Err(s.err).Str("region", s.region).Str("compartment", s.compartment).Msg("OCI scope incomplete")
			result.Partial = true
			continue
		}
		r := s.result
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
	if successful == 0 {
		return collect.Result{}, fmt.Errorf("oci: no inventory scopes readable")
	}
	return result, nil
}
