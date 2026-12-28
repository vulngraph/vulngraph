// Package aws collects EC2, Route53, ALBv2, Elastic IP, and Subnet inventory
// from an AWS account. Authentication is OIDC-only: a federated
// base identity assumes the connector's role_arn; no static keys.
package aws

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/ec2"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/distro"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// slowCollectorThreshold gates the per-collector timing warns below. 10s is
// well above any single paginated AWS Describe* call's normal cost;
// anything past it is either throttling or an account large enough to need
// a structural fix, both worth a log line, neither worth failing the sync
// over. A var, not a const, so tests can lower it instead of sleeping.
var slowCollectorThreshold = 10 * time.Second

type ec2API interface {
	DescribeInstances(context.Context, *ec2.DescribeInstancesInput, ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error)
	DescribeSecurityGroups(context.Context, *ec2.DescribeSecurityGroupsInput, ...func(*ec2.Options)) (*ec2.DescribeSecurityGroupsOutput, error)
	DescribeSubnets(context.Context, *ec2.DescribeSubnetsInput, ...func(*ec2.Options)) (*ec2.DescribeSubnetsOutput, error)
	DescribeAddresses(context.Context, *ec2.DescribeAddressesInput, ...func(*ec2.Options)) (*ec2.DescribeAddressesOutput, error)
	DescribeRegions(context.Context, *ec2.DescribeRegionsInput, ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error)
	DescribeVolumes(context.Context, *ec2.DescribeVolumesInput, ...func(*ec2.Options)) (*ec2.DescribeVolumesOutput, error)
	// Snapshots + AMIs: public-sharing is a direct data-exfiltration path.
	DescribeSnapshots(context.Context, *ec2.DescribeSnapshotsInput, ...func(*ec2.Options)) (*ec2.DescribeSnapshotsOutput, error)
	DescribeImages(context.Context, *ec2.DescribeImagesInput, ...func(*ec2.Options)) (*ec2.DescribeImagesOutput, error)
	DescribeVpcs(context.Context, *ec2.DescribeVpcsInput, ...func(*ec2.Options)) (*ec2.DescribeVpcsOutput, error)
	DescribeVpcPeeringConnections(context.Context, *ec2.DescribeVpcPeeringConnectionsInput, ...func(*ec2.Options)) (*ec2.DescribeVpcPeeringConnectionsOutput, error)
	// Route tables decide whether a subnet is public (routes.go).
	DescribeRouteTables(context.Context, *ec2.DescribeRouteTablesInput, ...func(*ec2.Options)) (*ec2.DescribeRouteTablesOutput, error)
	// VPC endpoints become the vpc `endpoint_services` key (network.go).
	DescribeVpcEndpoints(context.Context, *ec2.DescribeVpcEndpointsInput, ...func(*ec2.Options)) (*ec2.DescribeVpcEndpointsOutput, error)
	// Flow logs and, for default VPCs, whether anything runs in them (vpc_flowlogs.go).
	DescribeFlowLogs(context.Context, *ec2.DescribeFlowLogsInput, ...func(*ec2.Options)) (*ec2.DescribeFlowLogsOutput, error)
	DescribeNetworkInterfaces(context.Context, *ec2.DescribeNetworkInterfacesInput, ...func(*ec2.Options)) (*ec2.DescribeNetworkInterfacesOutput, error)
}

// Collector implements collect.Collector for AWS.
type Collector struct {
	newClient func(ctx context.Context, cfg map[string]string) (ec2API, string, error)
	// newSTS builds the client for the up-front identity check (resolveAccount).
	// Nil skips the check — only unit tests that never touch real AWS leave it
	// unset.
	newSTS func(ctx context.Context, cfg map[string]string) (stsAPI, error)
	// newSSM + inventory read EC2 software inventory (vminventory.go). Nil skips
	// it: instances then carry no package_inventory key, which reads as unknown.
	newSSM    func(ctx context.Context, cfg map[string]string) (ssmInventoryAPI, error)
	inventory *inventoryCache
	// priorGaps reads the stored package_inventory_gap of instances this
	// process has not read (SetPriorInventoryGaps). Nil keeps them pending.
	priorGaps PriorInventoryGaps
	// advisory is the advisory sources this deployment queries: a VM whose
	// distribution's source is switched off is stamped unmatchable.
	advisory distro.Sources
	// newOtherProbe builds a region's second probe (probeRegion). Nil is
	// lambdaProbe; tests set it to fail one region's.
	newOtherProbe func(rcfg map[string]string) func(context.Context) error
	// globalServices reads the global services scope. Nil is
	// collectGlobalServices; tests set it to run one for a set time.
	globalServices globalServicesFunc
}

// globalServicesScope names the non-regional services (IAM, Route53, S3, SSO,
// SCPs, CloudTrail) in Result.UnreadScopes and Result.ScopeDurations.
const globalServicesScope = "global services"

// New builds the collector. advisory names the switched-on advisory feeds
// (jobs.Feeds.AdvisorySources).
func New(advisory distro.Sources) *Collector {
	return &Collector{newClient: defaultClient, newSTS: defaultSTS, newSSM: defaultSSM, inventory: newInventoryCache(), advisory: advisory}
}

// Collect runs the full inventory pull and classifies the outcome: an AWS auth
// failure (the hub can't assume this account's role, or the credential is
// expired) is wrapped as collect.ErrPermanent so the sync worker records an
// error and cancels rather than retries it.
func (c *Collector) Collect(ctx context.Context, cfg map[string]string) (collect.Result, error) {
	res, err := c.collectAll(withConfigCache(ctx), cfg)
	if err != nil && !errors.Is(err, collect.ErrPermanent) && isPermanentAWSErr(err) {
		return res, fmt.Errorf("%w: %v", collect.ErrPermanent, err)
	}
	return res, err
}

// collectAll is one sweep of every scope: the split sweep (scoped.go) with a
// single part.
func (c *Collector) collectAll(ctx context.Context, cfg map[string]string) (collect.Result, error) {
	part, err := c.collectPart(ctx, cfg, nil)
	if err != nil {
		return collect.Result{}, err
	}
	return c.join(ctx, cfg, []collect.Part{part}, nil)
}

// collectPart reads the scopes in only (a region, or globalServicesScope),
// or, when only is nil, every scope of the account in sweep order. It does
// what each scope proves on its own; what needs every scope's output is
// join's, and the state join needs is in the Part's carry (partCarry).
func (c *Collector) collectPart(ctx context.Context, cfg map[string]string, only []string) (collect.Part, error) {
	now := time.Now()
	ctx, notes := withSweepNotes(ctx, cfg)
	hasCreds := cfg["role_arn"] != "" || cfg["aws_access_key_id"] != ""

	// Credentials first, so nothing waits on an STS that does not answer
	// (settleSweepCredentials).
	if fault := settleSweepCredentials(ctx, cfg); fault != "" {
		return collect.Part{}, fmt.Errorf("Collect: %s: credentials could not be obtained; %s", fault, egressAdvice)
	}
	accountID, err := c.resolveAccount(ctx, cfg)
	if err != nil {
		return collect.Part{}, fmt.Errorf("Collect: %w", withCredentialsFault(err))
	}

	var result collect.Result
	var scopes []string
	var enumErr error
	if only == nil {
		var regions []string
		regions, enumErr, err = c.regionsFor(ctx, cfg)
		if err != nil {
			return collect.Part{}, fmt.Errorf("Collect: %w", err)
		}
		// A fallback region list is not a real enumeration of the account's
		// enabled regions — DescribeRegions failed or returned nothing, and we
		// scanned only the configured base region instead. Flag the sweep
		// partial so the sync worker does not run deletion reconciliation as if
		// every region had been looked at (see regionsFor's doc comment).
		if enumErr != nil {
			log.FromContext(ctx).Warn().Err(enumErr).Msg("region enumeration failed; falling back to configured base region only — sweep flagged partial")
			result.Partial = true
			result.PartialReasons = append(result.PartialReasons, fmt.Sprintf(
				"the account's regions could not be listed (ec2:DescribeRegions %s), so only the base region %s was swept", errorClass(enumErr), regions[0]))
		}
		regions = withoutExcluded(cfg, regions)
		if len(regions) == 0 {
			markNoEnabledRegion(&result)
		}
		scopes = sweepScopes(cfg, regions, hasCreds)
	} else {
		// A split sweep's plan (PlanScopes) listed the regions, and is made
		// only from a complete enumeration.
		scopes = only
	}

	// Regions whose EKS ListClusters succeeded this sweep — see
	// uninventoriedEKSClusterFindings for why a failed listing must not be read
	// as "no such cluster".
	eksListedRegions := map[string]bool{}
	// Each VPC peering's edges, by peering ID — guarded by resultMu like
	// eksListedRegions. A cross-region peering is listed in both regions;
	// join emits it once.
	peerings := map[string][]asset.Edge{}
	// Regions whose route tables were fully read, for annotateRouting after the
	// region loop — guarded by resultMu. A region absent here leaves its
	// subnets' public-ness unknown rather than private.
	routesByRegion := map[string]*regionRoutes{}
	// Volume IDs with at least one snapshot, per region whose snapshot listing
	// succeeded — guarded by resultMu. A region absent here leaves its volumes'
	// has_snapshot unknown rather than false.
	snapshotVolumesByRegion := map[string]map[string]bool{}
	// Snapshot IDs an AMI registers, per region whose AMI listing succeeded —
	// guarded by resultMu. A region absent here leaves its snapshots'
	// backs_ami unknown rather than false.
	amiSnapshotsByRegion := map[string]map[string]bool{}
	tags := newResourceTagSweep() // each region's Tagging API listing

	// resultMu guards every write to result/eksListedRegions from here on: the
	// region loop below fans its per-region collector calls out across
	// goroutines (see regionConcurrency), so skip() and every task that
	// mutates result must take the lock. The global-services scope in the same
	// loop stays sequential and pays the same lock for consistency —
	// negligible cost, one code path to reason about instead of two.
	var resultMu sync.Mutex

	// tally counts task outcomes so a sweep AWS refused end to end is an error,
	// not a partial success (see sweepTally).
	tally := &sweepTally{}

	// markSkipped logs a best-effort collector skip AND flags the result
	// partial: an incomplete sweep means an absent asset may just be
	// un-fetched, so the sync worker must not treat it as deleted (deletion
	// reconciliation).
	markSkipped := func(ctx context.Context, err error, region, what string) {
		ev := log.FromContext(ctx).Warn().Err(err)
		if accountID != "" {
			ev = ev.Str("account_id", accountID)
		}
		if region != "" {
			ev = ev.Str("region", region)
		}
		ev.Msg(what + " collection skipped")
		notePartial(ctx, region, what, errorClass(err))
		resultMu.Lock()
		result.Partial = true
		resultMu.Unlock()
	}
	// skip is the failure path for every non-regional task.
	skip := func(err error, region, what string) {
		tally.failed(err)
		markSkipped(ctx, err, region, what)
	}

	// complete is skip's counterpart and lives beside it because the claim
	// "this listing was complete" is only true because of that error handling.
	// A call may declare its scope complete ONLY when it returned a nil error
	// AND its pagination loop returns (nil, err) on any page error, so a nil
	// error is a completeness guarantee. Calling complete from anywhere that
	// cannot see the error path is how a false completeness claim gets made.
	// family is the API surface, stable across sweeps. completeMu, not
	// resultMu (often held by the caller; sync.Mutex is not reentrant).
	var completeMu sync.Mutex
	complete := func(region, family string, types []string, n int) {
		// An inventory claim is one account's, so none without an account.
		if accountID == "" && family != collect.GuardDutyFindingsFamily {
			return
		}
		completeMu.Lock()
		defer completeMu.Unlock()
		result.MarkCompleteFor(accountID, region+"/"+family, types, n)
	}

	// Instance-profile → role map, built once for the account before the region
	// loop (IAM is global, EC2 is not). On failure the map stays nil and
	// instances carry no iam_role_arn — an unknown role must not be guessed.
	var profileRoles map[string]string
	if hasCreds {
		tally.started()
		if m, err := collectInstanceProfileRoles(ctx, cfg); err == nil {
			profileRoles = m
		} else {
			skip(err, "", "iam instance profile")
		}
	}

	// Regional services: EC2 (SGs/instances/subnets/EIPs) and ELBv2 exist
	// per-region, so we scan every enabled region (a single-region scan
	// misses the bulk of an account's resources).
	//
	// Each region's ~20 collector calls fan out across goroutines bounded by
	// regionConcurrency rather than running strictly sequentially: the cost is
	// dominated by I/O-wait (sequential AWS API round-trips per region), not
	// compute, so fanning them out removes the serial RTT accumulation without
	// meaningfully raising CPU load or tripping AWS's per-account rate limits.
	//
	// regionConcurrency bounds how many collector tasks run at once WITHIN a
	// region; the region loop is sequential, so this does not grow with the
	// region count. Some tasks fan out internally under their own bounds
	// (eachBounded, lbDetailConcurrency and others), so in-flight AWS calls can
	// exceed 8.
	const regionConcurrency = 8

	invBudget := &inventoryBudget{remaining: inventorySweepBudget}
	seenPackages := map[string]bool{}
	var packages []asset.Asset

	// gdUnread is the regions whose GuardDuty listing was not proven complete;
	// a region denied to the connector as a whole stays in it, saying so.
	gdUnread := &guardDutyUnread{regions: map[string]string{}, regionsUnknown: enumErr != nil}
	regionalStarted := time.Now()
	// Which scopes the deadline cut off and which to stamp as read (sweepLedger).
	var swept sweepLedger
	scopeDurations := map[string]time.Duration{}
	// Global services are one scope among the regions, run in turn, held to
	// their share of the budget (runGlobalScope), and only with credentials
	// (collectGlobalServices needs them).
	unreachable := unreachableRegions{}
	// leads is true until a scope has run: the first one that does leads the
	// sweep (sweepLedger.finish), however many unreachable regions came first.
	leads := true
	for i, scope := range scopes {
		if ctx.Err() != nil {
			swept.notStarted(scopes[i:])
			break
		}
		if scope == globalServicesScope {
			took, cut := runGlobalScope(ctx, now, leads, &result, func(ctx context.Context) []string {
				globalSkip := func(err error, region, what string) {
					tally.failed(err)
					markSkipped(ctx, err, region, what)
				}
				return c.readGlobalServices()(ctx, cfg, accountID, now, globalSkip, tally, &resultMu, &result)
			})
			scopeDurations[globalServicesScope] = took
			swept.finish(globalServicesScope, cut, leads)
			leads = false
			continue
		}
		region := scope
		regionStarted := time.Now()
		rcfg := withRegion(cfg, region)
		client, _, err := c.newClient(ctx, rcfg)
		if err != nil {
			return collect.Part{}, fmt.Errorf("Collect: region %s: %w", region, err)
		}
		// The second probe needs credentials, and so do the tasks it speaks for.
		var otherProbe func(context.Context) error
		if hasCreds {
			otherProbe = lambdaProbe(rcfg)
			if c.newOtherProbe != nil {
				otherProbe = c.newOtherProbe(rcfg)
			}
		}
		probe := probeWithCredentials(ctx, client, otherProbe, rcfg, region)
		if probe.cut {
			swept.notStarted(scopes[i:])
			break
		}
		if probe.credentials != "" {
			// No region can be read without credentials; the scopes left are
			// unread, and the note says so once.
			scopeDurations[region] = time.Since(regionStarted)
			swept.notStarted(scopes[i:])
			credentialsUnreachable(&result, probe.credentials, len(scopes)-i)
			log.FromContext(ctx).Warn().Str("account_id", accountID).Str("reason", probe.credentials).
				Msg("STS endpoint unreachable from the collector's network: credentials could not be obtained; sweep stopped")
			break
		}
		if probe.ec2 != "" && probe.other != "" {
			scopeDurations[region] = time.Since(regionStarted)
			unreachable[region] = regionReach{ec2: probe.ec2, other: probe.other}
			swept.skipped(region, nil)
			gdUnread.unreachableRegion(region, probe.other)
			log.FromContext(ctx).Warn().Str("region", region).Str("account_id", accountID).Str("reason", unreachableReason(probe.ec2)).
				Msg("region unreachable from the collector's network (EC2 and Lambda endpoints): not read, nothing in it marked complete")
			continue
		}
		// ec2Down: the tasks on the region's EC2 endpoint do not run; the rest do.
		ec2Down := probe.ec2
		if ec2Down != "" {
			log.FromContext(ctx).Warn().Str("region", region).Str("account_id", accountID).Str("reason", unreachableReason(ec2Down)).
				Msg("region's EC2 endpoint is unreachable from the collector's network: its EC2 reads are skipped, the region is not stamped read")
		}

		// regionSkip holds each failure until the whole region has run, so a
		// region closed to the connector (regionDenied) can be told apart from
		// ordinary gaps before anything flags the sweep partial.
		var (
			failuresMu     sync.Mutex
			regionFailures []regionFailure
			// regionInstances is this region's EC2 listing, kept for the SSM
			// inventory stamp after the fan-out (nil when the listing failed).
			regionInstances []asset.Asset
			// ledger settles the regional services whose endpoint did not
			// resolve once the region has run (regional_offered.go).
			ledger regionLedger
		)
		var inventory *regionInventory
		if hasCreds {
			inventory = c.startRegionInventory(ctx, rcfg, accountID, region, invBudget, now)
		}
		regionSkip := func(err error, _, what string) {
			tally.failed(err)
			failuresMu.Lock()
			regionFailures = append(regionFailures, regionFailure{err: err, what: what})
			failuresMu.Unlock()
		}

		// Every regional task below is best-effort: a transient throttle or a
		// per-region permission gap (a region the role can't fully see) must not
		// discard the whole multi-region account inventory and permanently cancel
		// the connector (same reasoning as the best-effort services below). Losing
		// one region's SGs is far better than losing every region's everything.
		// Each closure is self-contained (captures only region-loop-scoped
		// constants — client/rcfg/region/accountID/now/ctx — that are read-only
		// for the lifetime of this one region's fan-out, never reassigned by any
		// task), so running them concurrently changes nothing about what each one
		// does, only when its result lands.
		tasks := []func(){
			// VPC peering is regional: each region lists the peerings its VPCs
			// take part in, so a cross-region peering shows up in both regions
			// and is deduplicated by peering ID.
			func() {
				listed, err := collectVPCPeerings(ctx, client)
				if err != nil {
					regionSkip(err, region, "vpc peering")
					return
				}
				resultMu.Lock()
				defer resultMu.Unlock()
				for _, p := range listed {
					if _, seen := peerings[p.id]; !seen {
						peerings[p.id] = p.edges
					}
				}
			},
			func() {
				vpcs, err := collectVPCs(ctx, client, region, accountID, now)
				if err != nil {
					regionSkip(err, region, "vpc")
					return
				}
				if err := annotateFlowLogs(ctx, client, vpcs); err != nil {
					log.FromContext(ctx).Warn().Err(err).Str("region", region).
						Msg("vpc flow logs unreadable (check ec2:DescribeFlowLogs); flow-log coverage unknown this sweep")
				}
				complete(region, "ec2:vpcs", []string{"vpc"}, len(vpcs))
				resultMu.Lock()
				defer resultMu.Unlock()
				result.Assets = append(result.Assets, vpcs...)
			},
			func() {
				sgs, sgEdges, err := collectSecurityGroups(ctx, client, region, accountID, now)
				if err != nil {
					regionSkip(err, region, "security group")
					return
				}
				complete(region, "ec2:security-groups", []string{"security_group"}, len(sgs))
				resultMu.Lock()
				defer resultMu.Unlock()
				result.Assets = append(result.Assets, sgs...)
				result.Edges = append(result.Edges, sgEdges...)
			},
			func() {
				instancesStarted := time.Now()
				instances, instEdges, err := collectInstances(ctx, client, region, accountID, now, profileRoles)
				if instancesElapsed := time.Since(instancesStarted); instancesElapsed > slowCollectorThreshold {
					log.FromContext(ctx).Warn().Str("region", region).Str("account_id", accountID).
						Dur("elapsed", instancesElapsed).Int("count", len(instances)).
						Msg("collectInstances took longer than expected")
				}
				if err != nil {
					regionSkip(err, region, "ec2 instance")
					return
				}
				stampUserDataSecrets(ctx, client, instances)
				complete(region, "ec2:instances", []string{"ec2_instance"}, len(instances))
				ledger.coreSucceeded()
				resultMu.Lock()
				defer resultMu.Unlock()
				regionInstances = instances
				result.Assets = append(result.Assets, instances...)
				result.Edges = append(result.Edges, instEdges...)
			},
			func() {
				subnets, subnetEdges, err := collectSubnets(ctx, client, region, accountID, now)
				if err != nil {
					regionSkip(err, region, "subnet")
					return
				}
				complete(region, "ec2:subnets", []string{"subnet"}, len(subnets))
				resultMu.Lock()
				defer resultMu.Unlock()
				result.Assets = append(result.Assets, subnets...)
				result.Edges = append(result.Edges, subnetEdges...)
			},
			// Route tables produce no assets — they become routing facts on the
			// subnets (annotateRouting) — so there is no enumeration to declare
			// complete; a failure still goes through regionSkip, because the
			// routing keys it would have written vanish and the sweep must not
			// read that as remediation.
			func() {
				rr, err := collectRouteTables(ctx, client)
				if err != nil {
					regionSkip(err, region, "route table")
					return
				}
				resultMu.Lock()
				defer resultMu.Unlock()
				routesByRegion[region] = rr
			},
			func() {
				eips, err := collectElasticIPs(ctx, client, region, accountID, now)
				if err != nil {
					regionSkip(err, region, "elastic ip")
					return
				}
				// DescribeAddresses is not paginated (no NextToken in the API at
				// all), so a nil error is the whole account-region's EIP set.
				complete(region, "ec2:addresses", []string{"elastic_ip"}, len(eips))
				resultMu.Lock()
				defer resultMu.Unlock()
				result.Assets = append(result.Assets, eips...)
			},
			func() {
				volumesStarted := time.Now()
				vols, err := collectVolumes(ctx, client, region, accountID, now)
				if volumesElapsed := time.Since(volumesStarted); volumesElapsed > slowCollectorThreshold {
					log.FromContext(ctx).Warn().Str("region", region).Str("account_id", accountID).
						Dur("elapsed", volumesElapsed).Int("count", len(vols)).
						Msg("collectVolumes took longer than expected")
				}
				if err != nil {
					regionSkip(err, region, "volume")
					return
				}
				complete(region, "ec2:volumes", []string{"ebs_volume"}, len(vols))
				resultMu.Lock()
				defer resultMu.Unlock()
				result.Assets = append(result.Assets, vols...)
			},
			// Snapshots/images are best-effort: a role missing ec2:DescribeSnapshots /
			// ec2:DescribeImages must not sink the whole account's inventory (same
			// reasoning as Lambda/RDS/EKS below). A permission gap loses only the
			// exfil-check assets for that region, not everything collected so far.
			func() {
				snaps, err := collectSnapshots(ctx, client, region, accountID, now)
				if err != nil {
					regionSkip(err, region, "ebs snapshot")
					return
				}
				complete(region, "ec2:snapshots", []string{"ebs_snapshot"}, len(snaps))
				resultMu.Lock()
				defer resultMu.Unlock()
				result.Assets = append(result.Assets, snaps...)
				snapshotVolumesByRegion[region] = snapshotVolumeIDs(snaps)
			},
			func() {
				images, err := collectImages(ctx, client, region, accountID, now)
				if err != nil {
					regionSkip(err, region, "ami")
					return
				}
				resultMu.Lock()
				defer resultMu.Unlock()
				result.Assets = append(result.Assets, images...)
				amiSnapshotsByRegion[region] = amiSnapshotIDs(images)
			},
		}
		if ec2Down != "" {
			tasks = nil
		}

		// ELBv2/Lambda/RDS/EKS need real creds; skipped when neither is present (unit tests).
		if hasCreds {
			tasks = append(tasks,
				// ELBv2 is best-effort too: a missing elasticloadbalancing:Describe*
				// permission must not sink the whole account (it sat fail-closed above
				// its already-best-effort peers).
				func() {
					lbs, lbEdges, err := collectELBv2(ctx, rcfg, region, accountID, now)
					if err != nil {
						regionSkip(err, region, "elbv2")
						return
					}
					resultMu.Lock()
					defer resultMu.Unlock()
					result.Assets = append(result.Assets, lbs...)
					result.Edges = append(result.Edges, lbEdges...)
				},
				// Lambda, RDS, EKS and the simple-service loop are best-effort:
				// a timeout or permission error in one must not abort the others
				// or fail the whole account sync (same reasoning as GuardDuty).
				func() {
					more, err := collectLambda(ctx, rcfg, region, accountID, now)
					if err != nil {
						regionSkip(err, region, "lambda")
						return
					}
					complete(region, "lambda:functions", []string{"lambda_function"}, countTypes(more, []string{"lambda_function"}))
					resultMu.Lock()
					defer resultMu.Unlock()
					result.Assets = append(result.Assets, more...)
				},
				tags.task(ctx, rcfg, region, accountID, tally), // resource_tags.go
				func() {
					more, err := collectECRImages(ctx, rcfg, region, accountID, now)
					if len(more) > 0 {
						resultMu.Lock()
						result.Assets = append(result.Assets, more...)
						resultMu.Unlock()
					}
					if err != nil {
						regionSkip(err, region, "ecr images")
					}
				},
				func() {
					more, partial, nodegroupsPartial, err := collectEKS(ctx, rcfg, region, accountID, now)
					if err != nil {
						regionSkip(err, region, "eks")
						return
					}
					resultMu.Lock()
					defer resultMu.Unlock()
					result.Assets = append(result.Assets, more...)
					// Unlisted node groups are missing, not deleted; the clusters
					// are still a complete listing.
					result.Partial = result.Partial || nodegroupsPartial || partial
					if partial {
						return
					}
					complete(region, "eks:clusters", []string{"eks_cluster"}, countTypes(more, []string{"eks_cluster"}))
					// Record that we actually LOOKED here: absence of a cluster is only
					// evidence in a region whose listing succeeded and emitted every
					// cluster it listed (uninventoriedEKSClusterFindings).
					eksListedRegions[region] = true
				},
				// ecs also emits container assets + ecs_service->container edges,
				// running-task image digests (runs_image) and load_balancer->service
				// links — needs the edge return the asset-only services loop below
				// doesn't carry. partial: a sub-listing (running tasks, a task
				// definition, target groups) failed but the services are real.
				func() {
					more, edges, partial, err := collectECS(ctx, rcfg, region, accountID, now)
					if err != nil {
						regionSkip(err, region, "ecs")
						return
					}
					resultMu.Lock()
					defer resultMu.Unlock()
					result.Assets = append(result.Assets, more...)
					result.Edges = append(result.Edges, edges...)
					result.Partial = result.Partial || partial
					ecsImageSetsComplete(&result, more)
				},
				// GuardDuty threat findings (provider-native). Best-effort: a region
				// with GuardDuty disabled or a transient error must not fail the whole
				// account sync — log and move on.
				//
				// A complete listing is declared AFTER its findings are in the
				// result, unlike the asset scopes above: the sync worker closes
				// every stored finding a complete scope did not return, so a claim
				// that outlived its payload (a panic between the two) would close
				// live threats rather than merely skew a gauge.
				func() {
					gd, listed, err := collectGuardDuty(ctx, rcfg, region, now)
					if err != nil {
						regionSkip(err, region, "guardduty")
						gdUnread.failed(region, err)
						return
					}
					resultMu.Lock()
					result.Findings = append(result.Findings, gd...)
					resultMu.Unlock()
					if listed {
						complete(region, collect.GuardDutyFindingsFamily, []string{collect.GuardDutyFindingType}, len(gd))
						gdUnread.listed()
					} else {
						gdUnread.note(region, "the finding listing reached its page cap")
					}
				},
			)

			// List-and-emit regional services (regional_catalogue.go), each a
			// best-effort task: a timeout or access-denied on one service must
			// not prevent the others from running.
			tasks = append(tasks, regionalServiceTasks(ctx, rcfg, region, accountID, now, regionalHooks{
				skip: regionSkip, complete: complete,
				notOffered: ledger.notOffered, unproven: ledger.unproven, skipEC2: ec2Down != "",
				add: func(more []asset.Asset, partial bool, proven string) {
					resultMu.Lock()
					defer resultMu.Unlock()
					result.Assets = append(result.Assets, more...)
					result.Partial = result.Partial || partial
					if proven != "" {
						result.MarkCapabilityProven(proven)
					}
				},
			})...)
		}

		var wg sync.WaitGroup
		sem := make(chan struct{}, regionConcurrency)
		for _, task := range tasks {
			wg.Add(1)
			sem <- struct{}{}
			go func(task func()) {
				defer wg.Done()
				defer func() { <-sem }()
				defer func() {
					if rec := recover(); rec != nil {
						// Route through regionSkip(), not a bare log line: every other
						// failure path flags result.Partial through it so deletion
						// reconciliation knows this region's inventory is incomplete,
						// not legitimately empty.
						regionSkip(fmt.Errorf("panic: %v", rec), region, "regional collector")
					}
				}()
				tally.started()
				task()
			}(task)
		}
		wg.Wait()

		// A package set two regions' instances share is emitted by each part
		// that reads one of them; join keeps one.
		pkgAssets, pkgEdges := inventory.apply(ctx, regionInstances, seenPackages, now)
		packages = append(packages, pkgAssets...)
		result.Edges = append(result.Edges, pkgEdges...)

		scopeDurations[region] = time.Since(regionStarted)
		// Cut when the deadline has passed by now, not only when a call said so:
		// many tasks swallow errors or return partial results without one. A
		// region whose EC2 endpoint was down is unread, never stamped read, and
		// does not count as leading (sweepLedger.skipped).
		if ec2Down == "" {
			swept.finish(region, ctx.Err(), leads)
			leads = false
		} else {
			swept.skipped(region, ctx.Err())
			unreachable[region] = regionReach{ec2: ec2Down, others: len(tasks), failed: connectFailures(regionFailures)}
		}

		denied, failures := ledger.settle(len(tasks), regionFailures, tally)
		ledger.warnWithdrawn(ctx, region)
		if reportDenied(denied, ec2Down) {
			gdUnread.denied(region)
			log.FromContext(ctx).Warn().Str("region", region).Str("account_id", accountID).
				Int("calls", len(tasks)).Err(failures[0].err).
				Msg("region denied to the connector (every call refused, typically a region-deny SCP); excluded from coverage — nothing in it is marked complete, so its stored inventory is left alone")
		} else {
			for _, f := range failures {
				markSkipped(ctx, f.err, region, f.what)
			}
		}

		if regionElapsed := time.Since(regionStarted); regionElapsed > slowCollectorThreshold {
			log.FromContext(ctx).Warn().Str("region", region).Str("account_id", accountID).
				Dur("elapsed", regionElapsed).
				Msg("region collection took longer than expected")
		}
	}
	if regionalElapsed := time.Since(regionalStarted); regionalElapsed > slowCollectorThreshold {
		log.FromContext(ctx).Warn().Str("account_id", accountID).Int("scopes", len(scopes)).
			Dur("elapsed", regionalElapsed).
			Msg("all-regions collection took longer than expected (global services included) — the least recently read scopes ran first")
	}
	// Each region's own facts, from its own listings: they need no other scope.
	annotateRouting(result.Assets, routesByRegion)
	annotateVolumeSnapshots(result.Assets, snapshotVolumesByRegion)
	annotateSnapshotImages(result.Assets, amiSnapshotsByRegion)
	result.ScopeDurations = scopeDurations
	carry, err := json.Marshal(partCarry{
		Now: now, AccountID: accountID, Ledger: swept.carry(), Reach: unreachable.carry(), Tally: tally.carry(),
		Tags: tags.carry(), EKSListed: slices.Sorted(maps.Keys(eksListedRegions)), GuardDuty: gdUnread.carry(),
		Notes: notes.carry(), Peerings: peerings, Packages: packages,
	})
	if err != nil {
		return collect.Part{}, fmt.Errorf("Collect: carry: %w", err)
	}
	return collect.Part{Scopes: scopes, Result: result, Carry: carry}, nil
}

func defaultClient(ctx context.Context, cfg map[string]string) (ec2API, string, error) {
	region := cfg["region"]
	awsCfg, err := baseConfig(ctx, cfg)
	if err != nil {
		return nil, "", fmt.Errorf("defaultClient: %w", err)
	}
	return ec2.NewFromConfig(awsCfg), region, nil
}

// accountAsset returns a cloud_account Asset for the given AWS account ID and name.
// It is emitted once per sync so the graph has an AWSAccount anchor node.
// DiscoveredAt/LastSeen MUST be set to now: the assets table is TTL'd on
// last_seen + 180 DAY, so a zero LastSeen makes the row instantly TTL-eligible
// and it gets purged before it ever renders (the anchor never persisted).
func accountAsset(accountID, accountName string, now time.Time) asset.Asset {
	name := accountName
	if name == "" {
		name = accountID
	}
	return asset.Asset{
		ID:           "aws:" + accountID,
		Type:         "cloud_account",
		Name:         name,
		Provider:     "aws",
		AccountID:    accountID,
		DiscoveredAt: now,
		LastSeen:     now,
		Metadata: map[string]string{
			"account_id": accountID,
			"provider":   "aws",
			// account_anchor marks the synthetic per-account root node and
			// changes this asset's ContentHash (which excludes LastSeen), so a
			// LastSeen-only fix still busts any stale stored hash and forces
			// the anchor to be re-materialised.
			"account_anchor": "true",
		},
	}
}

// ownsEdge returns an Owns edge from the cloud_account to the given EC2 instance asset.
func ownsEdge(accountID, assetID string) asset.Edge {
	return asset.Edge{
		SrcID:    "aws:" + accountID,
		SrcType:  "cloud_account",
		DstID:    assetID,
		DstType:  "ec2_instance",
		EdgeType: "owns",
	}
}
