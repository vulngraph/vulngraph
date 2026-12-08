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
	eventRules    []eventRule
	eventsRead    bool
	subscriptions int
	subTopics     []string
	subsRead      bool
	vcns          int
	vcnsRead      bool
	logs          []string
	logsRead      bool
	vaults        []string
}

// evidenceSink merges the evidence of every scope. complete is false for a
// single-scope connector: it cannot prove that something exists nowhere.
type evidenceSink struct {
	mu           sync.Mutex
	tenancy      string
	regions      int
	compartments int
	complete     bool

	vaults         map[string]map[string]bool
	eventRules     map[string][]eventRule
	activeTopics   map[string]bool
	eventsRead     int
	rootVCNs       int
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
		vaults: map[string]map[string]bool{}, eventRules: map[string][]eventRule{}, activeTopics: map[string]bool{}, logs: map[string]bool{}, logsRead: map[string]int{}, scopeFailed: map[string]bool{}}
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
		s.eventRules[region] = ev.eventRules
	}
	for _, endpoint := range ev.vaults {
		if s.vaults[region] == nil {
			s.vaults[region] = map[string]bool{}
		}
		s.vaults[region][endpoint] = true
	}
	if ev.vcnsRead && compartment == s.tenancy {
		s.rootVCNs += ev.vcns
	}
	if ev.subsRead {
		s.subsRead++
		s.subscriptions += ev.subscriptions
		for _, t := range ev.subTopics {
			s.activeTopics[t] = true
		}
	}
	if ev.logsRead {
		s.logsRead[region]++
	}
	for _, k := range ev.logs {
		s.logs[k] = true
	}
}

// subnetFlowLogKeys lists the flow logs that capture a subnet's traffic: a log
// on the subnet itself (category all or subnet) or on its VCN (category all or
// vcn). A VNIC-level log covers one interface and never counts.
func subnetFlowLogKeys(a asset.Asset) []string {
	keys := []string{logKey(a.Region, "flowlogs", "all", a.ID), logKey(a.Region, "flowlogs", "subnet", a.ID)}
	if vcn := a.Metadata["vcn_id"]; vcn != "" {
		keys = append(keys, logKey(a.Region, "flowlogs", "all", vcn), logKey(a.Region, "flowlogs", "vcn", vcn))
	}
	return keys
}

func anyLog(logs map[string]bool, keys []string) bool {
	for _, k := range keys {
		if logs[k] {
			return true
		}
	}
	return false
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
		var keys []string
		var field string
		switch a.Type {
		case "oci_bucket":
			keys, field = []string{logKey(a.Region, "objectstorage", "write", a.Name)}, "write_logging_enabled"
		case "oci_subnet":
			keys, field = subnetFlowLogKeys(*a), "flow_logs_enabled"
		default:
			continue
		}
		switch {
		case anyLog(s.logs, keys):
			a.Metadata[field] = "true"
		case s.logsComplete(a.Region):
			a.Metadata[field] = "false"
		}
	}
}

// tenancyMeta is the tenancy-wide evidence collected by monitoring reads in
// every scope. Event facts are written only when every region's root
// compartment was read, and the subscription count of zero only when every
// region and compartment was read.
func (s *evidenceSink) tenancyMeta() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	meta := map[string]string{}
	if s.eventsRead == s.regions {
		var all []eventRule
		for _, rules := range s.eventRules {
			all = append(all, rules...)
		}
		confirmed, unconfirmed := s.classify(all)
		meta["event_notification_types"], meta["event_notification_unconfirmed_types"] = confirmed, unconfirmed
	}
	if s.subscriptions > 0 || s.subsRead == s.regions*s.compartments {
		meta["active_subscription_count"] = strconv.Itoa(s.subscriptions)
	}
	return meta
}

// vaultEndpoints returns the management endpoints of the vaults found in each
// region.
func (s *evidenceSink) vaultEndpoints() map[string][]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string][]string{}
	for region, set := range s.vaults {
		for endpoint := range set {
			out[region] = append(out[region], endpoint)
		}
		slices.Sort(out[region])
	}
	return out
}

// markRootIncomplete records that something the root-compartment count relies
// on was not fully read.
func (s *evidenceSink) markRootIncomplete() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.scopeFailed[s.tenancy] = true
}

func (s *evidenceSink) rootClean() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rootScopeCount == s.regions && s.rootScopesOK == s.regions && !s.scopeFailed[s.tenancy]
}

// rootResourceTypes are the asset types of the resource families CIS 6.2
// counts that the collector inventories. VCNs are counted from the VCN read of
// each root scope; databases, DB systems and autonomous databases are not read.
var rootResourceTypes = []string{"oci_instance", "oci_boot_volume", "oci_block_volume", "oci_file_system", "oci_bucket"}

func (s *evidenceSink) rootResourceCount(assets []asset.Asset) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.rootVCNs
	for _, a := range assets {
		if a.Metadata["compartment_id"] == s.tenancy && slices.Contains(rootResourceTypes, a.Type) {
			n++
		}
	}
	return n
}

// classify splits the event types of rules into those delivered to a topic
// with an active subscription and those whose delivery is unknown. A rule whose
// topics have no active subscription delivers to nobody and is dropped, but
// only once every scope's subscriptions were read: before that the topic may
// have a subscription in a scope that failed. Callers hold the lock.
func (s *evidenceSink) classify(rules []eventRule) (confirmed, unconfirmed string) {
	subsComplete := s.subsRead == s.regions*s.compartments
	seenC, seenU := map[string]bool{}, map[string]bool{}
	for _, r := range rules {
		switch {
		case slices.ContainsFunc(r.topics, func(t string) bool { return s.activeTopics[t] }):
			for _, t := range r.types {
				seenC[t] = true
			}
		case !subsComplete:
			for _, t := range r.types {
				seenU[t] = true
			}
		}
	}
	return joinSorted(seenC), joinSorted(seenU)
}

func joinSorted(set map[string]bool) string {
	out := make([]string, 0, len(set))
	for t := range set {
		out = append(out, t)
	}
	slices.Sort(out)
	return strings.Join(out, ",")
}

// cloudGuardEvents returns the event types watched by rules in the root
// compartment of one region, split like event_notification_types. It is false
// when that region's rules were not read.
func (s *evidenceSink) cloudGuardEvents(region string) (confirmed, unconfirmed string, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rules, ok := s.eventRules[region]
	if !ok {
		return "", "", false
	}
	confirmed, unconfirmed = s.classify(rules)
	return confirmed, unconfirmed, true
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
	kv, err = tagDefaultEvidence(ctx, c, tenancy)
	merge("tag defaults", kv, err)
	if r, err := cg.GetConfiguration(ctx, cloudguard.GetConfigurationRequest{CompartmentId: common.String(tenancy)}); err != nil {
		warn("Cloud Guard", err)
	} else {
		if r.Status != "" {
			meta["cloud_guard_status"] = string(r.Status)
		}
		if r.ReportingRegion != nil && *r.ReportingRegion != "" {
			if confirmed, unconfirmed, ok := sink.cloudGuardEvents(*r.ReportingRegion); ok {
				meta["cloud_guard_event_types"], meta["cloud_guard_event_unconfirmed_types"] = confirmed, unconfirmed
			}
		}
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
		meta["root_compartment_resource_count"] = strconv.Itoa(sink.rootResourceCount(res.Assets))
	}
	res.Assets = append(res.Assets, asset.Asset{ID: tenancy, Name: "OCI tenancy settings", Type: tenancyType, Provider: asset.ProviderOCI, AccountID: tenancy, Region: "global", Metadata: meta, LastSeen: now, DiscoveredAt: now})
}
