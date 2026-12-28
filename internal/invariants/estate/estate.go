// Package estate is the invariant suite's scripted estate (ADR 118): fake
// collectors that return the real collect.Result shapes for a fictional
// company, Acme, an OSV advisory fixture and an image source, all served from
// memory or loopback. Every identifier is a placeholder (111111111111,
// acme, example.com). manifest.yaml names each subject, what about it is
// degraded, and its clean twin.
package estate

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect"
	"github.com/vulngraph/vulngraph/internal/scanner/pkginventory"
)

// The org's two member accounts.
const (
	AccountA = "111111111111"
	AccountB = "222222222222"
	Region   = "us-east-1"
)

// Subject asset ids. manifest.yaml refers to them by the same names.
const (
	EKSClusterA     = "arn:aws:eks:us-east-1:111111111111:cluster/acme-eks-a"
	EKSClusterB     = "arn:aws:eks:us-east-1:111111111111:cluster/acme-eks-b"
	KernelHost      = "i-0acme0000000kern1"
	KernelTwin      = "i-0acme0000000kern2"
	RHELHost        = "i-0acme0000000rhel9"
	GoneInstance    = "i-0acme0000000gone1"
	StayInstance    = "i-0acme0000000stay1"
	PublicRDS       = "arn:aws:rds:us-east-1:111111111111:db:acme-public-db"
	PrivateRDS      = "arn:aws:rds:us-east-1:222222222222:db:acme-private-db"
	SelfSG          = "sg-0acme000000self01"
	OpenSG          = "sg-0acme000000open01"
	WebSG           = "sg-0acme0000000web01"
	SharedSG        = "sg-0acme000000hub001"
	ECSMissingRole  = "arn:aws:ecs:us-east-1:111111111111:service/acme/orphan-role"
	ECSKnownRole    = "arn:aws:ecs:us-east-1:111111111111:service/acme/known-role"
	MissingRoleARN  = "arn:aws:iam::111111111111:role/acme-not-collected"
	KnownRoleARN    = "arn:aws:iam::111111111111:role/acme-task"
	BlastHub        = "i-0acme00000000hub00"
	SinkBucket      = "acme-data-sink"
	DecisionsHost   = "i-0acme000000decide1"
	UngraphedAsset  = "arn:aws:acm:us-east-1:111111111111:certificate/acme-ungraphed"
	Repo2000        = "acme/packages-2000"
	Repo2001        = "acme/packages-2001"
	RepoSmall       = "acme/small"
	RepoAddedSweep2 = "acme/added-later"
)

// BlastMembers is how many instances share SharedSG with BlastHub.
const BlastMembers = 25

// DecisionFindings is how many open findings DecisionsHost carries: one per
// seeded decision, so the queue can be filled to its cap and past it.
const DecisionFindings = 1001

// Sweeps counts the scripted sweeps per account, so the estate can change
// between them (an instance terminated, images listed in another order).
type Sweeps struct {
	mu sync.Mutex
	n  map[string]int
}

func (s *Sweeps) next(key string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.n == nil {
		s.n = map[string]int{}
	}
	s.n[key]++
	return s.n[key]
}

// Count is how many sweeps of key have run.
func (s *Sweeps) Count(key string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n[key]
}

// AWS is the scripted AWS collector. A member account's connector config
// names the account in its role ARN.
type AWS struct {
	Sweeps *Sweeps
	// Script is what the suite changes between sweeps (faults.go).
	Script *Script
	// Calls counts Collect calls, for the quiescence check.
	Calls atomic.Int64
}

var accountInARN = regexp.MustCompile(`\b(\d{12})\b`)

func accountOf(cfg map[string]string) string {
	for _, k := range []string{"account_id", "role_arn"} {
		if m := accountInARN.FindString(cfg[k]); m != "" {
			return m
		}
	}
	return ""
}

// Collect returns the account's estate.
func (c *AWS) Collect(_ context.Context, cfg map[string]string) (collect.Result, error) {
	c.Calls.Add(1)
	account := accountOf(cfg)
	if account != AccountA && account != AccountB {
		return collect.Result{}, fmt.Errorf("estate: no scripted account in config (%w)", collect.ErrPermanent)
	}
	sweep := c.Sweeps.next("aws:" + account)
	b := &builder{now: time.Now().UTC().Truncate(time.Second), account: account}
	if account == AccountA {
		b.accountA(sweep)
	} else {
		b.accountB()
	}
	return c.script().sweep(account, b), nil
}

func (c *AWS) script() *Script {
	if c.Script == nil {
		c.Script = &Script{}
	}
	return c.Script
}

type builder struct {
	now      time.Time
	account  string
	assets   []asset.Asset
	edges    []asset.Edge
	findings []finding.Finding
}

func (b *builder) add(a asset.Asset) {
	a.Provider = asset.ProviderAWS
	a.AccountID = b.account
	if a.Region == "" {
		a.Region = Region
	}
	a.DiscoveredAt, a.LastSeen = b.now, b.now
	b.assets = append(b.assets, a)
}

func (b *builder) edge(srcID, srcType, dstID, dstType, kind string) {
	b.edges = append(b.edges, asset.Edge{SrcID: srcID, SrcType: srcType, DstID: dstID, DstType: dstType, EdgeType: kind})
}

func sg(id, name, ingress string) asset.Asset {
	return asset.Asset{ID: id, Name: name, Type: "security_group",
		Metadata: map[string]string{"ingress": ingress, "vpc_id": "vpc-0acme000000000001"}}
}

func instance(id, name string, meta map[string]string) asset.Asset {
	m := map[string]string{"state": "running", "instance_type": "t3.micro", "http_tokens": "required", "http_endpoint": "enabled",
		"subnet_id": "subnet-0acme000000000a1", "vpc_id": "vpc-0acme000000000001",
		asset.MetaPackageInventory: asset.PackageInventoryNone, asset.MetaPackageInventoryGap: "not_managed"}
	for k, v := range meta {
		m[k] = v
	}
	return asset.Asset{ID: id, Name: name, Type: "ec2_instance", PrivateIP: "10.0.1." + strconv.Itoa(len(id)%200+10), Metadata: m}
}

func (b *builder) accountA(sweep int) {
	b.add(sg(WebSG, "acme-web", `[{"protocol":"tcp","from_port":443,"to_port":443,"cidrs":["0.0.0.0/0"]}]`))
	b.add(sg(SelfSG, "acme-self-only", `[{"protocol":"-1","from_port":0,"to_port":0,"sg_refs":["`+SelfSG+`"]}]`))
	b.add(sg(OpenSG, "acme-all-open", `[{"protocol":"-1","from_port":0,"to_port":65535,"cidrs":["0.0.0.0/0"]}]`))
	b.add(sg(SharedSG, "acme-shared", `[{"protocol":"-1","from_port":0,"to_port":0,"sg_refs":["`+SharedSG+`"]}]`))

	// Two EKS clusters with workloads on them and no Kubernetes connector: what
	// runs on them is not inventoried.
	for _, c := range []string{EKSClusterA, EKSClusterB} {
		b.add(asset.Asset{ID: c, Name: c[len(c)-10:], Type: "eks_cluster",
			Metadata: map[string]string{"status": "ACTIVE", "version": "1.31", "endpoint_public_access": "false"}})
	}

	// The kernel host: a Debian 12 VM whose inventory holds a kernel with
	// 10,050 advisories; its twin runs the same release with a clean kernel.
	b.kernelHost(KernelHost, "acme-kernel", KernelVulnerable)
	b.kernelHost(KernelTwin, "acme-kernel-twin", KernelFixed)
	b.rhelHost()

	// Open findings on an instance that is gone at sweep 2; its neighbour stays.
	b.add(instance(StayInstance, "acme-stay", map[string]string{"http_tokens": "optional", "security_groups": WebSG}))
	b.edge(StayInstance, "ec2_instance", WebSG, "security_group", "protected_by")
	if sweep < 2 {
		b.add(instance(GoneInstance, "acme-gone", map[string]string{"http_tokens": "optional", "security_groups": WebSG}))
		b.edge(GoneInstance, "ec2_instance", WebSG, "security_group", "protected_by")
	}

	// A public RDS whose only security group admits only itself.
	b.add(asset.Asset{ID: PublicRDS, Name: "acme-public-db", Type: "rds_instance", Endpoint: "acme-public-db.example.com",
		Metadata: map[string]string{"publicly_accessible": "true", "engine": "postgres", "port": "5432", "security_groups": SelfSG,
			"storage_encrypted": "true", "vpc_id": "vpc-0acme000000000001"}})
	b.edge(PublicRDS, "rds_instance", SelfSG, "security_group", "protected_by")

	// ECS services: one runs as a role the inventory does not hold, its twin as
	// a collected role. Both run the scripted images.
	b.add(asset.Asset{ID: KnownRoleARN, Name: "acme-task", Type: "iam_role",
		Metadata: map[string]string{"assume_role_policy": `{"Statement":[{"Effect":"Allow","Principal":{"Service":"ecs-tasks.amazonaws.com"},"Action":"sts:AssumeRole"}]}`}})
	images := Images()
	if sweep >= 2 {
		images = []Image{images[2], images[1], images[0]}
	}
	for _, svc := range []struct{ id, role string }{{ECSMissingRole, MissingRoleARN}, {ECSKnownRole, KnownRoleARN}} {
		b.add(asset.Asset{ID: svc.id, Name: svc.id[len(svc.id)-11:], Type: "ecs_service",
			Metadata: map[string]string{"exec_role": svc.role, "cluster": "acme", "launch_type": "FARGATE", "desired_count": "1", "running_count": "1"}})
	}
	for _, img := range images {
		ri := collect.RunningImage{Ref: img.Ref, Digest: img.Digest}
		b.assets = append(b.assets, collect.ImageAsset(ri, asset.ProviderAWS, Region, b.account, b.now))
		b.edges = append(b.edges, collect.RunsImageEdge(ECSKnownRole, "ecs_service", ri))
	}
	b.edges = append(b.edges, collect.RunsImageEdge(ECSMissingRole, "ecs_service", collect.RunningImage{Ref: images[0].Ref, Digest: images[0].Digest}))

	// A hub instance whose security group it shares with BlastMembers others,
	// and a bucket nothing leads out of (a blast sink). Their collector
	// reports them first seen two hours ago: a blast walk is measured only for
	// assets a full correlation saw past asset.FirstSeenInsertMargin, which a
	// run cannot wait for.
	established := b.now.Add(-2 * time.Hour)
	hub := instance(BlastHub, "acme-hub", map[string]string{"security_groups": SharedSG})
	hub.FirstDiscoveredAt = established
	b.add(hub)
	for i := range BlastMembers {
		id := fmt.Sprintf("i-0acme0000hubm%04d", i)
		member := instance(id, fmt.Sprintf("acme-hub-member-%02d", i), map[string]string{"security_groups": SharedSG})
		member.FirstDiscoveredAt = established
		b.add(member)
	}
	b.add(asset.Asset{ID: SinkBucket, Name: SinkBucket, Type: "s3_bucket", FirstDiscoveredAt: established,
		Metadata: map[string]string{"public_access_block": "true", "encryption": "aws:kms", "versioning": "Enabled"}})

	// An asset type the graph does not load: in the inventory, not the graph.
	b.add(asset.Asset{ID: UngraphedAsset, Name: "acme-ungraphed", Type: "acm_certificate",
		Metadata: map[string]string{"domain_name": "app.example.com", "status": "ISSUED"}})

	// The deletion subjects (faults.go): an instance with an open finding
	// in the listing a later sweep's fault loses, and a group deleted then.
	b.add(instance(FaultedInstance, "acme-faulted", map[string]string{"http_tokens": "optional", "security_groups": WebSG}))
	b.edge(FaultedInstance, "ec2_instance", WebSG, "security_group", "protected_by")
	b.add(sg(RetiredSG, "acme-retired", `[{"protocol":"tcp","from_port":22,"to_port":22,"cidrs":["10.0.0.0/16"]}]`))

	// The host the seeded decisions point at, with one open finding each.
	b.add(instance(DecisionsHost, "acme-decisions", map[string]string{"security_groups": WebSG}))
	b.edge(DecisionsHost, "ec2_instance", WebSG, "security_group", "protected_by")
	for i := range DecisionFindings {
		b.findings = append(b.findings, DecisionFinding(i, b.now))
	}
}

// DecisionFinding is the i-th provider finding on DecisionsHost. Finding 0
// is critical: it is the one the oldest decision is seeded on.
func DecisionFinding(i int, now time.Time) finding.Finding {
	sev := finding.SeverityMedium
	if i == 0 {
		sev = finding.SeverityCritical
	}
	check := fmt.Sprintf("Fixture:EC2/Decision%04d", i)
	return finding.Finding{ID: DecisionFindingID(i), Source: "aws_guardduty", Type: "threat", Region: Region,
		CheckID: check, Title: "Fixture decision finding " + strconv.Itoa(i), Severity: sev,
		ResourceID: DecisionsHost, ResourceType: "ec2_instance", ResourceName: "acme-decisions",
		DetectedAt: now.Add(-time.Duration(DecisionFindings-i) * time.Minute), Description: "Synthetic finding for the invariant suite."}
}

// DecisionFindingID is DecisionFinding(i)'s id.
func DecisionFindingID(i int) string { return fmt.Sprintf("acme-decision-%04d", i) }

func (b *builder) accountB() {
	b.add(sg("sg-0acme000000priv01", "acme-private", `[{"protocol":"tcp","from_port":5432,"to_port":5432,"cidrs":["10.0.0.0/16"]}]`))
	b.add(asset.Asset{ID: PrivateRDS, Name: "acme-private-db", Type: "rds_instance",
		Metadata: map[string]string{"publicly_accessible": "false", "engine": "postgres", "port": "5432", "security_groups": "sg-0acme000000priv01",
			"storage_encrypted": "true", "vpc_id": "vpc-0acme000000000002"}})
	b.edge(PrivateRDS, "rds_instance", "sg-0acme000000priv01", "security_group", "protected_by")
	b.add(instance(GoneInstanceB, "acme-data-gone", map[string]string{"http_tokens": "optional", "security_groups": "sg-0acme000000priv01"}))
	b.edge(GoneInstanceB, "ec2_instance", "sg-0acme000000priv01", "security_group", "protected_by")
}

// The kernel package versions: one with every synthetic advisory, one fixed.
const (
	KernelVulnerable = "6.1.0-1"
	KernelFixed      = "6.1.999-1"
)

func (b *builder) kernelHost(id, name, version string) {
	b.vmHost(id, name, "Debian:12", []pkginventory.InstalledPackage{{Ecosystem: "Debian:12", Name: "linux", Version: version, SourceName: "linux"}})
}

// rhelHost is a RHEL 9 VM whose kernel and OpenSSL versions the corpus
// recorded, so its advisories are Red Hat's own.
func (b *builder) rhelHost() {
	b.vmHost(RHELHost, "acme-rhel9", "Red Hat:9", []pkginventory.InstalledPackage{
		{Ecosystem: "Red Hat:9", Name: "kernel", Version: "5.14.0-611.5.1.el9_7"},
		{Ecosystem: "Red Hat:9", Name: "openssl-libs", Version: "1:3.0.7-27.el9"},
	})
}

// vmHost is an instance with a known SSM package inventory.
func (b *builder) vmHost(id, name, ecosystem string, pkgs []pkginventory.InstalledPackage) {
	b.add(instance(id, name, map[string]string{
		asset.MetaPackageInventory:           asset.PackageInventorySSM,
		asset.MetaPackageInventoryGap:        "",
		asset.MetaPackageInventoryObservedOn: b.now.Format(time.DateOnly),
		asset.MetaPackageEcosystem:           ecosystem,
		asset.MetaPackageCVEMatchable:        "true",
	}))
	a, e := pkginventory.InventoryGraph(id, "ec2_instance", pkgs, b.now)
	b.assets = append(b.assets, a...)
	b.edges = append(b.edges, e...)
}

// GitHub is the scripted GitHub collector: an installation with no account.
type GitHub struct {
	Sweeps *Sweeps
	Calls  atomic.Int64
}

// Collect returns the installation's repositories; sweep 2 adds one.
func (c *GitHub) Collect(_ context.Context, _ map[string]string) (collect.Result, error) {
	c.Calls.Add(1)
	sweep := c.Sweeps.next("github")
	now := time.Now().UTC().Truncate(time.Second)
	var res collect.Result
	seen := map[string]bool{}
	repo := func(id string, packages int) {
		res.Assets = append(res.Assets, asset.Asset{ID: id, Name: id, Type: "github_repo", Provider: asset.ProviderGitHub, Region: "global",
			Metadata: map[string]string{"visibility": "private", "default_branch": "main", "archived": "false"}, DiscoveredAt: now, LastSeen: now})
		// The SBOM shape the GitHub collector writes (collect/github sbom.go):
		// one package node per purl and a repo→package depends_on edge.
		for i := range packages {
			name := fmt.Sprintf("acme-pkg-%04d", i)
			purl := "pkg:npm/" + name + "@1.0.0"
			if !seen[purl] {
				seen[purl] = true
				res.Assets = append(res.Assets, asset.Asset{ID: purl, Name: name, Type: "package", Provider: asset.ProviderGitHub, Region: "global",
					Metadata: map[string]string{"ecosystem": "npm", "package": name, "version": "1.0.0"}, DiscoveredAt: now, LastSeen: now})
			}
			res.Edges = append(res.Edges, asset.Edge{SrcID: id, SrcType: "github_repo", DstID: purl, DstType: "package", EdgeType: "depends_on"})
		}
	}
	repo(Repo2000, 2000)
	repo(Repo2001, 2001)
	repo(RepoSmall, 3)
	if sweep >= 2 {
		repo(RepoAddedSweep2, 1)
	}
	res.MarkComplete("installation", []string{"github_repo"}, len(res.Assets))
	return res, nil
}

// Register puts the scripted collectors in the registry, over the
// production ones.
func Register(r *collect.Registry, aws *AWS, gh collect.Collector) {
	r.Register(connector.TypeAWS, aws)
	r.Register(connector.TypeGitHub, gh)
}

// Org is the scripted aws_org discoverer: the org lists its two accounts.
type Org struct{}

// ListAccounts lists AccountA and AccountB.
func (Org) ListAccounts(context.Context, map[string]string, bool) ([]connector.DiscoveredAccount, error) {
	return []connector.DiscoveredAccount{
		{ID: AccountA, Name: "acme-prod", Email: "prod@example.com", State: "ACTIVE", OUPath: []string{"acme"}, OUPathKnown: true},
		{ID: AccountB, Name: "acme-data", Email: "data@example.com", State: "ACTIVE", OUPath: []string{"acme"}, OUPathKnown: true},
	}, nil
}

// Test reports the org reachable.
func (Org) Test(context.Context, map[string]string) connector.OrgTestReport {
	return connector.OrgTestReport{}
}
