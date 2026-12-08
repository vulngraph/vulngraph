package oci

import (
	"context"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oracle/oci-go-sdk/v65/cloudguard"
	"github.com/oracle/oci-go-sdk/v65/common"
	"github.com/oracle/oci-go-sdk/v65/identity"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/pkg/log"
)

const tenancyType = "oci_tenancy"

// scopeEvidence is what one region and compartment read contributes to the
// tenancy-wide findings: facts that no single asset owns. A flag is true only
// when its read finished, so a denied read never counts as "none found".
type scopeEvidence struct {
	eventTypes    []string
	eventsRead    bool
	subscriptions int
	subsRead      bool
	logs          []string
	logsRead      bool
}

// evidenceSink merges the evidence of every scope. complete is false for a
// single-scope connector: it cannot prove that something exists nowhere.
type evidenceSink struct {
	mu           sync.Mutex
	tenancy      string
	regions      int
	compartments int
	complete     bool

	eventTypes     map[string]bool
	eventsRead     int
	subscriptions  int
	subsRead       int
	logs           map[string]bool
	logsRead       map[string]int
	scopeFailed    map[string]bool
	rootScopesOK   int
	rootScopeCount int
}

func newEvidenceSink(tenancy string, regions, compartments int, complete bool) *evidenceSink {
	return &evidenceSink{tenancy: tenancy, regions: regions, compartments: compartments, complete: complete,
		eventTypes: map[string]bool{}, logs: map[string]bool{}, logsRead: map[string]int{}, scopeFailed: map[string]bool{}}
}

func logKey(region, service, category, resource string) string {
	return strings.Join([]string{region, service, category, resource}, "|")
}

func (s *evidenceSink) add(region, compartment string, res collect.Result, ev scopeEvidence, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil || res.Partial {
		s.scopeFailed[compartment] = true
	}
	if err != nil {
		return
	}
	if compartment == s.tenancy {
		s.rootScopeCount++
		if !res.Partial {
			s.rootScopesOK++
		}
	}
	if ev.eventsRead {
		s.eventsRead++
		for _, t := range ev.eventTypes {
			s.eventTypes[t] = true
		}
	}
	if ev.subsRead {
		s.subsRead++
		s.subscriptions += ev.subscriptions
	}
	if ev.logsRead {
		s.logsRead[region]++
	}
	for _, k := range ev.logs {
		s.logs[k] = true
	}
}

func (s *evidenceSink) logsComplete(region string) bool {
	return s.complete && s.logsRead[region] == s.compartments
}

// annotate stamps the log-derived keys on buckets and subnets. A log that
// exists proves the setting; its absence proves nothing unless every log group
// of the region was read.
func (s *evidenceSink) annotate(assets []asset.Asset) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range assets {
		a := &assets[i]
		var key, field string
		switch a.Type {
		case "oci_bucket":
			key, field = logKey(a.Region, "objectstorage", "write", a.Name), "write_logging_enabled"
		case "oci_subnet":
			key, field = logKey(a.Region, "flowlogs", "all", a.ID), "flow_logs_enabled"
		default:
			continue
		}
		switch {
		case s.logs[key]:
			a.Metadata[field] = "true"
		case s.logsComplete(a.Region):
			a.Metadata[field] = "false"
		}
	}
}

// tenancyMeta is the tenancy-wide evidence collected by monitoring reads in
// every scope. Event and subscription facts are written only when every
// region's root compartment was read.
func (s *evidenceSink) tenancyMeta() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	meta := map[string]string{}
	if s.eventsRead == s.regions {
		types := make([]string, 0, len(s.eventTypes))
		for t := range s.eventTypes {
			types = append(types, t)
		}
		slices.Sort(types)
		meta["event_notification_types"] = strings.Join(types, ",")
	}
	if s.subscriptions > 0 || s.subsRead == s.regions {
		meta["active_subscription_count"] = strconv.Itoa(s.subscriptions)
	}
	return meta
}

func (s *evidenceSink) rootClean() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rootScopeCount == s.regions && s.rootScopesOK == s.regions && !s.scopeFailed[s.tenancy]
}

// rootResourceTypes are the asset types a scope read enumerates, used to count
// resources in the root compartment.
var rootResourceTypes = []string{"oci_bucket", "oci_instance", "oci_oke_cluster", "oci_block_volume", "oci_boot_volume", "oci_file_system", "oci_subnet", "oci_security_list", "oci_network_security_group", "oci_kms_key"}

func rootResourceCount(assets []asset.Asset, tenancy string) int {
	n := 0
	for _, a := range assets {
		if a.Metadata["compartment_id"] == tenancy && slices.Contains(rootResourceTypes, a.Type) {
			n++
		}
	}
	return n
}

// readTenancy reads the identity and Cloud Guard settings of the whole tenancy
// and returns the user assets plus the one tenancy settings asset. Every key is
// written only from a successful read; a failed read marks the result partial.
func readTenancy(ctx context.Context, cfg map[string]string, c identity.IdentityClient, cg cloudguard.CloudGuardClient, sink *evidenceSink, res *collect.Result, compartments int, now time.Time) {
	tenancy := cfg["tenancy_id"]
	meta := map[string]string{"non_root_compartment_count": strconv.Itoa(compartments - 1)}
	warn := func(read string, err error) {
		log.FromContext(ctx).Warn().Err(err).Str("read", read).Msg("OCI tenancy posture incomplete")
		res.Partial = true
	}
	merge := func(read string, kv map[string]string, err error) {
		if err != nil {
			warn(read, err)
			return
		}
		for k, v := range kv {
			meta[k] = v
		}
	}
	adminID, err := adminGroupID(ctx, c, tenancy)
	if err != nil {
		warn("administrators group", err)
	} else {
		kv, err := policyEvidence(ctx, c, tenancy, adminID)
		merge("policies", kv, err)
	}
	kv, err := passwordPolicy(ctx, c, tenancy)
	merge("password policy", kv, err)
	kv, err = tagDefaultCount(ctx, c, tenancy)
	merge("tag defaults", kv, err)
	if r, err := cg.GetConfiguration(ctx, cloudguard.GetConfigurationRequest{CompartmentId: common.String(tenancy)}); err != nil {
		warn("Cloud Guard", err)
	} else if r.Status != "" {
		meta["cloud_guard_status"] = string(r.Status)
	}
	for k, v := range sink.tenancyMeta() {
		meta[k] = v
	}
	var admins map[string]bool
	if adminID != "" {
		if admins, err = adminMembers(ctx, c, tenancy, adminID); err != nil {
			warn("administrators membership", err)
		}
	}
	users, partial, err := readUsers(ctx, c, cfg, admins, now)
	if err != nil {
		warn("users", err)
	}
	if partial {
		res.Partial = true
	}
	res.Assets = append(res.Assets, users...)
	if sink.rootClean() {
		meta["root_compartment_resource_count"] = strconv.Itoa(rootResourceCount(res.Assets, tenancy))
	}
	res.Assets = append(res.Assets, asset.Asset{ID: tenancy, Name: "OCI tenancy settings", Type: tenancyType, Provider: asset.ProviderOCI, AccountID: tenancy, Region: "global", Metadata: meta, LastSeen: now, DiscoveredAt: now})
}
