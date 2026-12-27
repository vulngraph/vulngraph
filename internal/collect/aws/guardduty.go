package aws

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	awssdk "github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/service/guardduty"
	gdtypes "github.com/aws/aws-sdk-go-v2/service/guardduty/types"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// gdBatch is GetFindings' max ids per call.
const gdBatch = 50

// gdMaxAge and gdMaxPages bound what one sweep pulls per detector. GuardDuty
// keeps findings for 90 days, and a noisy detector can hold tens of thousands;
// listing is sorted most-severe first, so the page cap (gdMaxPages × gdBatch
// ids) keeps the findings that matter and bounds the sync's cost.
const (
	gdMaxAge   = 90 * 24 * time.Hour
	gdMaxPages = 20
)

// guardDutyAPI is the slice of GuardDuty the collector uses (mockable in tests).
type guardDutyAPI interface {
	ListDetectors(context.Context, *guardduty.ListDetectorsInput, ...func(*guardduty.Options)) (*guardduty.ListDetectorsOutput, error)
	ListFindings(context.Context, *guardduty.ListFindingsInput, ...func(*guardduty.Options)) (*guardduty.ListFindingsOutput, error)
	GetFindings(context.Context, *guardduty.GetFindingsInput, ...func(*guardduty.Options)) (*guardduty.GetFindingsOutput, error)
}

// collectGuardDuty pulls active GuardDuty findings for one region and maps them
// to platform findings (source "aws_guardduty"). GuardDuty is regional and its
// findings are provider-computed threat detections we cannot self-generate, so
// they enter as findings, not assets — and link to the resource they name (an
// EC2 instance id matches an ec2_instance asset, so blast radius/provenance
// apply). Read access comes from the SecurityAudit policy the assumed
// read-only collection role already carries.
//
// The bool reports that the returned findings are EVERY active finding in the
// region — see collectGuardDutyFindings.
func collectGuardDuty(ctx context.Context, cfg map[string]string, region string, now time.Time) ([]finding.Finding, bool, error) {
	awsCfg, err := baseConfig(ctx, cfg)
	if err != nil {
		return nil, false, fmt.Errorf("collectGuardDuty: %w", err)
	}
	return collectGuardDutyFindings(ctx, guardduty.NewFromConfig(awsCfg), region, now)
}

// collectGuardDutyFindings lists and maps the region's active findings.
//
// The bool is true only when the listing is provably exhaustive: every
// detector's ListFindings ran out of pages before gdMaxPages, and every
// GetFindings batch succeeded (any error returns early, so a nil error already
// covers that). Only then does a finding's absence mean GuardDuty no longer
// considers it active. A region with no detector is complete with nothing in
// it: GuardDuty deletes a detector's findings when the detector is removed, so
// none can still be active there.
func collectGuardDutyFindings(ctx context.Context, client guardDutyAPI, region string, now time.Time) ([]finding.Finding, bool, error) {
	detectors, err := client.ListDetectors(ctx, &guardduty.ListDetectorsInput{})
	if err != nil {
		return nil, false, fmt.Errorf("collectGuardDutyFindings: list detectors: %w", err)
	}
	// AWS allows one detector per account per region, so a second page never
	// arrives in practice; it is still not read, so the listing cannot claim it.
	complete := lastPage(detectors.NextToken)

	// GuardDuty emits a separate finding per (resource, threat-type,
	// time-window/domain), so one infected host can yield many findings of
	// the same type. Collapse to ONE finding per (resource, type) carrying an
	// occurrence count — the actionable unit is "this host has this threat",
	// not each event. Keeps one representative, chosen by gdRepresentative so
	// the same detections give the same one whatever order GuardDuty lists them.
	grouped := map[string]*finding.Finding{}
	reps := map[string]gdRepresentative{}
	counts := map[string]int{}
	var order []string
	for _, det := range detectors.DetectorIds {
		ids, exhaustive, err := listFindingIDs(ctx, client, det, now)
		if err != nil {
			return nil, false, err
		}
		complete = complete && exhaustive
		for start := 0; start < len(ids); start += gdBatch {
			end := min(start+gdBatch, len(ids))
			got, err := client.GetFindings(ctx, &guardduty.GetFindingsInput{
				DetectorId: awssdk.String(det),
				FindingIds: ids[start:end],
			})
			if err != nil {
				return nil, false, fmt.Errorf("collectGuardDutyFindings: get findings: %w", err)
			}
			pending := make(map[string]bool, end-start)
			for _, id := range ids[start:end] {
				pending[id] = true
			}
			for _, f := range got.Findings {
				id := awssdk.ToString(f.Id)
				if id == "" || !pending[id] {
					return nil, false, fmt.Errorf("collectGuardDutyFindings: unexpected or duplicate finding %q", id)
				}
				delete(pending, id)
			}
			if len(pending) > 0 {
				return nil, false, fmt.Errorf("collectGuardDutyFindings: %d listed findings were not returned", len(pending))
			}
			for i := range got.Findings {
				f := mapGuardDutyFinding(got.Findings[i], det, region, now)
				key := f.ID
				counts[key]++
				rep := gdRepresentative{severity: gdSeverityRank(f.Severity),
					updated: f.Metadata[finding.GuardDutyUpdatedAtKey], id: awssdk.ToString(got.Findings[i].Id)}
				if g, ok := grouped[key]; !ok {
					fc := f
					grouped[key] = &fc
					reps[key] = rep
					order = append(order, key)
				} else {
					created, updated := spanOf(*g, f)
					if rep.before(reps[key]) {
						*g, reps[key] = f, rep
					}
					setSpan(g, created, updated)
				}
			}
		}
	}

	out := make([]finding.Finding, 0, len(order))
	for _, key := range order {
		g := grouped[key]
		if n := counts[key]; n > 1 {
			if g.Metadata == nil {
				g.Metadata = map[string]string{}
			}
			g.Metadata["occurrences"] = strconv.Itoa(n)
			g.Title = fmt.Sprintf("%s (×%d)", g.Title, n)
		}
		out = append(out, *g)
	}
	return out, complete, nil
}

// gdRepresentative ranks the detections collapsed into one finding. The
// representative's description is what the finding shows and what respond's
// evidence fingerprint hashes, so it is chosen on what the detections say,
// never on listing order: the most severe, then the latest updated (RFC 3339
// in UTC orders as text), then the smallest GuardDuty id.
type gdRepresentative struct {
	severity    int
	updated, id string
}

func (r gdRepresentative) before(o gdRepresentative) bool {
	if r.severity != o.severity {
		return r.severity > o.severity
	}
	if r.updated != o.updated {
		return r.updated > o.updated
	}
	return r.id < o.id
}

// spanOf is the earliest GuardDuty creation and the latest update of two
// findings collapsed into one: the collapsed finding covers both. RFC 3339 in
// UTC, as GuardDuty reports them, orders as text; "" is unknown and loses.
func spanOf(a, b finding.Finding) (created, updated string) {
	created, updated = a.Metadata[finding.GuardDutyCreatedAtKey], a.Metadata[finding.GuardDutyUpdatedAtKey]
	if c := b.Metadata[finding.GuardDutyCreatedAtKey]; c != "" && (created == "" || c < created) {
		created = c
	}
	if u := b.Metadata[finding.GuardDutyUpdatedAtKey]; u > updated {
		updated = u
	}
	return created, updated
}

func setSpan(f *finding.Finding, created, updated string) {
	if created == "" && updated == "" {
		return
	}
	meta := maps.Clone(f.Metadata)
	if meta == nil {
		meta = map[string]string{}
	}
	if created != "" {
		meta[finding.GuardDutyCreatedAtKey] = created
	}
	if updated != "" {
		meta[finding.GuardDutyUpdatedAtKey] = updated
	}
	f.Metadata = meta
}

// eksClusterCoverageCheckID identifies the coverage finding below. It is NOT a
// checks.Registry check: the registry evaluates one asset at a time, and the
// whole point here is a resource that has NO asset.
const eksClusterCoverageCheckID = "aws-eks-cluster-not-inventoried"

// uninventoriedEKSClusterFindings reports EKS clusters that GuardDuty is
// producing findings about and that this account's inventory does not
// contain.
//
// GuardDuty names the cluster by ARN (guardDutyResource, EksClusterDetails.Arn),
// and collectEKS mints exactly that ARN as the eks_cluster asset ID, so this
// is an exact join, not a guess from a finding title. A cluster missing an
// asset is not "clean", it is unexamined — every posture check, the graph,
// blast radius and reachability all start from an asset.
//
// eksListedRegions is the set of regions where ListClusters actually
// succeeded this sweep. Absence of an asset only means something when we
// looked: a throttled or Access-Denied EKS listing must not be reported as a
// missing cluster (same rule as result.Partial, applied per region since EKS
// is regional).
func uninventoriedEKSClusterFindings(
	findings []finding.Finding, assets []asset.Asset,
	eksListedRegions map[string]bool, now time.Time,
) []finding.Finding {
	inventoried := map[string]bool{}
	for _, a := range assets {
		if a.Type == "eks_cluster" {
			inventoried[a.ID] = true
		}
	}

	type coverage struct {
		region   string
		count    int
		severity finding.Severity
		types    []string
	}
	byARN := map[string]*coverage{}
	var order []string
	for _, f := range findings {
		if f.Source != "aws_guardduty" || f.ResourceType != "eks_cluster" || f.ResourceID == "" {
			continue
		}
		if !eksListedRegions[f.Region] || inventoried[f.ResourceID] {
			continue
		}
		c, ok := byARN[f.ResourceID]
		if !ok {
			c = &coverage{region: f.Region, severity: finding.SeverityMedium}
			byARN[f.ResourceID] = c
			order = append(order, f.ResourceID)
		}
		c.count++
		if gdSeverityRank(f.Severity) > gdSeverityRank(c.severity) {
			c.severity = f.Severity
		}
		if !slices.Contains(c.types, f.CheckID) {
			c.types = append(c.types, f.CheckID)
		}
	}

	out := make([]finding.Finding, 0, len(order))
	for _, arn := range order {
		c := byARN[arn]
		name := arn
		if _, after, ok := strings.Cut(arn, ":cluster/"); ok {
			name = after
		}
		sort.Strings(c.types)
		out = append(out, finding.Finding{
			ID:           dbutil.DeterministicID(eksClusterCoverageCheckID, arn),
			Source:       "aws_guardduty",
			Type:         "coverage",
			Severity:     c.severity,
			Title:        fmt.Sprintf("EKS cluster %s has GuardDuty findings but is not in inventory", name),
			Description:  "GuardDuty is reporting threat detections against this EKS cluster, but the cluster does not exist as a collected asset — ListClusters succeeded in this region and did not return it. Nothing that starts from an asset can see this cluster: no posture check evaluates it, no graph node represents it, and no workload inventory is joined to it. Its silence in every other view is absence of collection, not absence of risk.",
			Remediation:  "Confirm whether the cluster still exists. If it does, the collecting role cannot see it (cross-account cluster, or an eks:DescribeCluster/ListClusters permission gap in that account) — grant it and re-sync so the cluster and its workloads are inventoried. If it was deleted, archive the GuardDuty findings that still name it.",
			ResourceType: "eks_cluster",
			ResourceID:   arn,
			ResourceName: name,
			Region:       c.region,
			CheckID:      eksClusterCoverageCheckID,
			DetectedAt:   now,
			Metadata: map[string]string{
				"guardduty_findings":     strconv.Itoa(c.count),
				"guardduty_max_severity": string(c.severity),
				"guardduty_types":        strings.Join(c.types, ","),
			},
		})
	}
	return out
}

// gdSeverityRank orders severities so the collapse keeps the most severe.
func gdSeverityRank(s finding.Severity) int {
	switch s {
	case finding.SeverityCritical:
		return 4
	case finding.SeverityHigh:
		return 3
	case finding.SeverityMedium:
		return 2
	case finding.SeverityLow:
		return 1
	default:
		return 0
	}
}

// listFindingIDs pages through a detector's ACTIVE finding ids: archived
// findings (suppressed by a rule or archived by an operator) are excluded, as
// are findings not updated within gdMaxAge. Without the criteria every archived
// finding was ingested as a live threat. Most severe first, capped at
// gdMaxPages pages. The bool reports whether the listing ran out of pages
// before the cap; false means the cap cut it short.
func listFindingIDs(ctx context.Context, client guardDutyAPI, detectorID string, now time.Time) ([]string, bool, error) {
	criteria := &gdtypes.FindingCriteria{Criterion: map[string]gdtypes.Condition{
		"service.archived": {Equals: []string{"false"}},
		"updatedAt":        {GreaterThanOrEqual: awssdk.Int64(now.Add(-gdMaxAge).UnixMilli())},
	}}
	var ids []string
	var token *string
	for range gdMaxPages {
		page, err := client.ListFindings(ctx, &guardduty.ListFindingsInput{
			DetectorId:      awssdk.String(detectorID),
			FindingCriteria: criteria,
			SortCriteria:    &gdtypes.SortCriteria{AttributeName: awssdk.String("severity"), OrderBy: gdtypes.OrderByDesc},
			MaxResults:      awssdk.Int32(gdBatch),
			NextToken:       token,
		})
		if err != nil {
			return nil, false, fmt.Errorf("listFindingIDs: %w", err)
		}
		ids = append(ids, page.FindingIds...)
		if lastPage(page.NextToken) {
			return ids, true, nil
		}
		if err := checkTokenAdvanced(token, page.NextToken); err != nil {
			return nil, false, fmt.Errorf("listFindingIDs: %w", err)
		}
		token = page.NextToken
	}
	log.FromContext(ctx).Warn().Str("detector_id", detectorID).Int("ids", len(ids)).
		Msg("guardduty: active finding listing capped; the least severe findings beyond the cap are not ingested this sweep")
	return ids, false, nil
}

// Keep the existing identity for attributed findings. Without a resource,
// only the provider event identifies the observation across retries.
func mapGuardDutyFinding(f gdtypes.Finding, detector, region string, now time.Time) finding.Finding {
	account := awssdk.ToString(f.AccountId)
	resourceID, resourceType := guardDutyResource(f.Resource, account, region)
	gdType := awssdk.ToString(f.Type)
	id := dbutil.DeterministicID("aws_guardduty", resourceID, gdType)
	if resourceID == "" {
		id = dbutil.DeterministicID("aws_guardduty_event", region, detector, account, awssdk.ToString(f.Id))
	}
	meta := map[string]string{}
	for k, v := range map[string]string{
		finding.AWSAccountKey:         account,
		finding.GuardDutyCreatedAtKey: awssdk.ToString(f.CreatedAt),
		finding.GuardDutyUpdatedAtKey: awssdk.ToString(f.UpdatedAt),
	} {
		if v != "" {
			meta[k] = v
		}
	}
	if len(meta) == 0 {
		meta = nil
	}
	return finding.Finding{
		ID:           id,
		Source:       "aws_guardduty",
		Type:         "threat",
		Severity:     guardDutySeverity(f.Severity),
		Title:        awssdk.ToString(f.Title),
		Description:  awssdk.ToString(f.Description),
		ResourceType: resourceType,
		ResourceID:   resourceID,
		Region:       region,
		CheckID:      gdType, // e.g. "Recon:EC2/PortProbeUnprotectedPort"
		Remediation:  "Investigate the GuardDuty detection and contain the affected resource per your IR runbook.",
		DetectedAt:   now,
		Metadata:     meta,
	}
}

// guardDutySeverity maps GuardDuty's 1.0–10.0 scale to the platform severity.
// GuardDuty bands: 9.0–10.0 Critical (Extended Threat Detection attack
// sequences), 7.0–8.9 High, 4.0–6.9 Medium, 1.0–3.9 Low.
func guardDutySeverity(sev *float64) finding.Severity {
	s := awssdk.ToFloat64(sev)
	switch {
	case s >= 9:
		return finding.SeverityCritical
	case s >= 7:
		return finding.SeverityHigh
	case s >= 4:
		return finding.SeverityMedium
	default:
		return finding.SeverityLow
	}
}

// guardDutyResource extracts the platform resource id + type from a GuardDuty
// resource so the finding links to the asset it concerns. The id is built in
// the same ARN/ID scheme our own collectors use for that resource kind, so
// the join against graph.assets actually resolves. Unknown identities retain the provider type and leave
// the resource ID empty so scoring cannot join them to another detection.
func guardDutyResource(r *gdtypes.Resource, accountID, region string) (id, typ string) {
	if r == nil {
		return "", ""
	}
	switch {
	// Container-level cases MUST be checked before the EksClusterDetails/
	// EcsClusterDetails cluster-level cases below: an EKS or ECS container
	// finding populates BOTH the cluster detail struct and ContainerDetails, and
	// a container-level finding is the more specific resource — falling through
	// to the cluster ARN would silently collapse every container finding in a
	// cluster onto one asset.
	case r.ContainerDetails != nil &&
		r.KubernetesDetails != nil && r.KubernetesDetails.KubernetesWorkloadDetails != nil &&
		r.EksClusterDetails != nil &&
		strings.EqualFold(awssdk.ToString(r.KubernetesDetails.KubernetesWorkloadDetails.Type), "Pod"):
		// Inventory keyed by a bare cluster name cannot establish which account
		// owns a pod. Use the provider's cluster identity for corroboration;
		// the sync worker moves the finding onto the Kubernetes connector's pod
		// when both clusters state the same OIDC issuer
		// (internal/jobs/guardduty_pods.go).
		wl := r.KubernetesDetails.KubernetesWorkloadDetails
		cluster := awssdk.ToString(r.EksClusterDetails.Arn)
		if cluster == "" || awssdk.ToString(wl.Namespace) == "" || awssdk.ToString(wl.Name) == "" || awssdk.ToString(r.ContainerDetails.Name) == "" {
			return "", "container"
		}
		return fmt.Sprintf("%s/pod/%s/%s/container/%s", cluster, *wl.Namespace, *wl.Name, *r.ContainerDetails.Name), "container"
	case r.ContainerDetails != nil:
		// ECS-sourced (or otherwise parent-less) container finding. GuardDuty
		// keys ECS container findings by the running TASK, but our ecs.go
		// collector only promotes containers from the task DEFINITION under
		// the owning ecs_service — a different granularity with no reliable
		// way to resolve task ARN back to the owning service. Documented gap:
		// this can't join to graph.assets, so the container id at least
		// distinguishes findings from each other.
		return awssdk.ToString(r.ContainerDetails.Id), "container"
	case r.InstanceDetails != nil && r.InstanceDetails.InstanceId != nil:
		return awssdk.ToString(r.InstanceDetails.InstanceId), "ec2_instance"
	}
	// An incomplete principal can accompany a fully identified bucket, DB, or cluster.
	if r.AccessKeyDetails != nil {
		id, typ = accessKeyPrincipal(r.AccessKeyDetails, accountID, region)
		if id != "" {
			return id, typ
		}
	}
	switch {
	case len(r.S3BucketDetails) > 0 && r.S3BucketDetails[0].Name != nil:
		return awssdk.ToString(r.S3BucketDetails[0].Name), "s3_bucket"
	case r.RdsDbInstanceDetails != nil && r.RdsDbInstanceDetails.DbInstanceArn != nil:
		return awssdk.ToString(r.RdsDbInstanceDetails.DbInstanceArn), "rds_instance"
	case r.RdsDbInstanceDetails != nil && r.RdsDbInstanceDetails.DbInstanceIdentifier != nil:
		// RDS Protection findings (e.g. login-attempt/probe detections) frequently
		// populate DbInstanceIdentifier but leave DbInstanceArn empty. Rebuild the
		// ARN in RDS's own convention (identifiers are case-insensitive, always
		// lowercase in the real ARN) so this still joins graph.assets instead of
		// falling through to the unlinkable "RDSDBInstance" placeholder below.
		if accountID == "" || region == "" || *r.RdsDbInstanceDetails.DbInstanceIdentifier == "" {
			return "", "rds_instance"
		}
		return fmt.Sprintf("arn:%s:rds:%s:%s:db:%s", partitionFor(region), region, accountID,
			strings.ToLower(awssdk.ToString(r.RdsDbInstanceDetails.DbInstanceIdentifier))), "rds_instance"
	case r.EksClusterDetails != nil && r.EksClusterDetails.Arn != nil:
		return awssdk.ToString(r.EksClusterDetails.Arn), "eks_cluster"
	case r.EcsClusterDetails != nil && r.EcsClusterDetails.Arn != nil:
		return awssdk.ToString(r.EcsClusterDetails.Arn), "ecs_cluster"
	case r.LambdaDetails != nil && r.LambdaDetails.FunctionArn != nil:
		return awssdk.ToString(r.LambdaDetails.FunctionArn), "lambda_function"
	}
	if typ != "" {
		return "", typ
	}
	return "", awssdk.ToString(r.ResourceType)
}

// accessKeyPrincipal rebuilds the ARN of the principal an access-key finding
// names, because iam_user/iam_role assets are keyed by ARN (collectUsers,
// collectRoles) and the bare user name never joined. GuardDuty reports no IAM
// path, so the ARN is built path-less; bindGuardDutyPrincipals then joins a
// principal created under a path (every SSO permission-set role, every
// service-linked role) to its inventoried ARN. A bare name cannot establish
// principal identity.
func accessKeyPrincipal(d *gdtypes.AccessKeyDetails, accountID, region string) (id, typ string) {
	name := awssdk.ToString(d.UserName)
	if accountID == "" || region == "" {
		return "", "iam_user"
	}
	prefix := "arn:" + partitionFor(region) + ":iam::" + accountID + ":"
	switch awssdk.ToString(d.UserType) {
	case "Root":
		return prefix + "root", "iam_user"
	case "IAMUser":
		if name != "" {
			return prefix + "user/" + name, "iam_user"
		}
	case "AssumedRole":
		if name != "" {
			return prefix + "role/" + name, "iam_role"
		}
		return "", "iam_role"
	}
	return "", "iam_user"
}

// ssoReservedRolePath is the fixed path IAM Identity Center creates every
// permission-set role under; the role name alone (AWSReservedSSO_*) fixes it.
const ssoReservedRolePath = "aws-reserved/sso.amazonaws.com/"

// bindGuardDutyPrincipals rewrites the path-less principal ARN of each
// GuardDuty finding (accessKeyPrincipal) to the ARN of the inventoried user or
// role it names. IAM user and role names are unique within an account
// whatever their path, so the account and name identify the principal
// exactly. A role this sweep did not inventory joins by its known path form
// when its name fixes one (AWSReservedSSO_*); otherwise the ARN is left as
// GuardDuty implies it. The finding ID is not changed: it stays the one
// identity the finding has had on every sweep.
func bindGuardDutyPrincipals(findings []finding.Finding, assets []asset.Asset) {
	byName := map[string]string{} // principalNameKey → inventoried ARN
	for _, a := range assets {
		if a.Type != "iam_role" && a.Type != "iam_user" {
			continue
		}
		if key, ok := principalNameKey(a.Type, a.ID); ok {
			byName[key] = a.ID
		}
	}
	for i := range findings {
		f := &findings[i]
		if f.Source != "aws_guardduty" || f.ResourceID == "" || f.ResourceType != "iam_role" && f.ResourceType != "iam_user" {
			continue
		}
		key, ok := principalNameKey(f.ResourceType, f.ResourceID)
		if !ok {
			continue
		}
		if arn, found := byName[key]; found {
			f.ResourceID = arn
			continue
		}
		if prefix, name, cut := strings.Cut(f.ResourceID, ":role/"); cut && f.ResourceType == "iam_role" &&
			strings.HasPrefix(name, "AWSReservedSSO_") && !strings.Contains(name, "/") {
			f.ResourceID = prefix + ":role/" + ssoReservedRolePath + name
		}
	}
}

// principalNameKey keys an IAM user or role ARN by type, account and name,
// dropping its path: arn:aws:iam::111111111111:role/aws-reserved/x/Name and
// arn:aws:iam::111111111111:role/Name share a key.
func principalNameKey(typ, arn string) (string, bool) {
	parts := strings.SplitN(arn, ":", 6)
	if len(parts) != 6 || parts[2] != "iam" || parts[4] == "" {
		return "", false
	}
	kind, rest, ok := strings.Cut(parts[5], "/")
	if !ok || kind != "role" && kind != "user" || rest == "" {
		return "", false
	}
	name := rest[strings.LastIndex(rest, "/")+1:]
	if name == "" {
		return "", false
	}
	return typ + "\x00" + parts[1] + ":" + parts[4] + ":" + kind + "/" + name, true
}

// guardDutyListingUnreadCheckID names the coverage finding an account gets
// while a region's GuardDuty listing is not proven complete.
const guardDutyListingUnreadCheckID = "aws-guardduty-listing-unread"

// guardDutyUnread collects, per region, why its GuardDuty listing was not
// proven complete this sweep, and how many regions' listings were. Safe for
// the region fan-out.
//
// It is not debounced: a single failed sweep opens the (low-severity)
// coverage finding and the next complete one closes it. The collector holds
// no state between sweeps, and a flapping listing is worth seeing.
type guardDutyUnread struct {
	mu       sync.Mutex
	regions  map[string]string
	complete int
	// regionsUnknown: the sweep did not enumerate the account's regions (it
	// fell back to the base region), so the regions it ran are not all of them.
	regionsUnknown bool
	// unreachable: the regions whose listing failed to connect, which no
	// permission would fix (the finding's remediation says so).
	unreachable map[string]bool
}

func (u *guardDutyUnread) note(region, reason string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.regions[region] = reason
}

// failed records a listing that returned err: one that could not connect is
// a network fault, any other a read the connector was refused or that broke.
func (u *guardDutyUnread) failed(region string, err error) {
	class := connectFailure(err)
	if class == "" {
		u.note(region, guardDutyErrReason(err))
		return
	}
	u.unreachableRegion(region, class)
}

// unreachableRegion records a region whose GuardDuty listing did not run or
// could not connect because the collector's network cannot reach the region.
func (u *guardDutyUnread) unreachableRegion(region, class string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.regions[region] = unreachableReason(class)
	if u.unreachable == nil {
		u.unreachable = map[string]bool{}
	}
	u.unreachable[region] = true
}

// listed records a region whose listing was complete.
func (u *guardDutyUnread) listed() {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.complete++
}

// denied marks a region the connector could make no call in at all (a
// region-deny SCP): its GuardDuty listing is still unread, and says why.
func (u *guardDutyUnread) denied(region string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if _, ok := u.regions[region]; ok {
		u.regions[region] = "region denied to the connector (every call refused)"
		delete(u.unreachable, region)
	}
}

// guardDutyErrReason is a listing error as its AWS error code and HTTP
// status, never the message, which carries a request id that would make the
// finding change on every sweep.
func guardDutyErrReason(err error) string {
	code := awsErrCode(err)
	status := 0
	var re *awshttp.ResponseError
	if errors.As(err, &re) {
		status = re.HTTPStatusCode()
	}
	switch {
	case code != "" && status != 0:
		return fmt.Sprintf("%s (HTTP %d)", code, status)
	case code != "":
		return code
	case status != 0:
		return fmt.Sprintf("HTTP %d", status)
	}
	return "the listing could not be read"
}

// apply adds the account's listing-unread coverage finding when any region's
// listing was not complete, or the closure of that finding when every region's
// was. While it is open, GuardDuty threats in those regions are neither closed
// by the listing reconcile nor for a deleted resource (listing-owned), so an
// old threat staying open is visible as a broken listing, not as a live threat
// alone.
//
// It runs after the sweep's unread scopes are in result: a region the deadline
// cut off or never let start has no GuardDuty verdict at all, so a sweep that
// left any scope unread closes nothing, whatever the regions it did read said,
// and neither does one that could not enumerate the account's regions.
func (u *guardDutyUnread) apply(result *collect.Result, accountID string, now time.Time) {
	id := dbutil.DeterministicID(guardDutyListingUnreadCheckID, accountID)
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.regions) == 0 {
		// Closed only by a sweep that read at least one region's listing in
		// full, and every scope it set out to: one that read none (no
		// credentials, no region) or stopped short proves nothing.
		if u.complete > 0 && len(result.UnreadScopes) == 0 && !u.regionsUnknown {
			result.ClosedFindings = append(result.ClosedFindings, collect.FindingClosure{
				ID: id, Source: "aws_guardduty", Reason: finding.ReasonFixed,
				Note: fmt.Sprintf("GuardDuty listing read in full in %d region(s); the sweep left no region unread", u.complete),
			})
		}
		return
	}
	regions := slices.Sorted(maps.Keys(u.regions))
	lines := make([]string, len(regions))
	for i, r := range regions {
		lines[i] = r + ": " + u.regions[r]
	}
	result.Findings = append(result.Findings, finding.Finding{
		ID:       id,
		Source:   "aws_guardduty",
		Type:     "coverage",
		Severity: finding.SeverityLow,
		Title:    fmt.Sprintf("GuardDuty findings of account %s could not be listed in full in %d region(s)", accountID, len(regions)),
		Description: "A GuardDuty listing that is not complete closes nothing: threats it would have dropped stay open, " +
			"including those on resources since deleted, and threats it did not return are not imported. A region with " +
			"GuardDuty disabled lists no detector and is complete; this is a read that failed or was capped.\n\n" +
			strings.Join(lines, "\n"),
		Remediation:  u.remediation(regions),
		ResourceType: "cloud_account",
		ResourceID:   "aws:" + accountID,
		ResourceName: accountID,
		Region:       "global",
		CheckID:      guardDutyListingUnreadCheckID,
		DetectedAt:   now,
		Metadata:     map[string]string{"guardduty_unread_regions": strings.Join(regions, ",")},
	})
}

// remediation is what fixes the unread listings: the collector's egress for
// the regions whose listing could not connect, the role's permissions or the
// page cap for the rest. Called with u.mu held.
func (u *guardDutyUnread) remediation(regions []string) string {
	var network, other []string
	for _, r := range regions {
		if u.unreachable[r] {
			network = append(network, r)
		} else {
			other = append(other, r)
		}
	}
	var parts []string
	if len(other) > 0 {
		parts = append(parts, "Grant the connector's role guardduty:ListDetectors, ListFindings and GetFindings in "+
			strings.Join(other, ", ")+", or archive old findings so the listing fits its page cap.")
	}
	if len(network) > 0 {
		parts = append(parts, "Let the collector's network reach GuardDuty in "+strings.Join(network, ", ")+
			" (firewall, proxy, routes, DNS); no permission is missing there.")
	}
	return strings.Join(parts, " ")
}
