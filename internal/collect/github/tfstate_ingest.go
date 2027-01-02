package github

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aws/smithy-go"

	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/collect/iac"
	dbutil "github.com/vulngraph/vulngraph/pkg/db"
	"github.com/vulngraph/vulngraph/pkg/log"
)

const tfStateConcurrency = 8 // parallel repos scanned (matches collectIaC/collectWorkflowVisibility)

// maxTFBackendsPerRepo bounds how many state objects one repo may pull. A
// Terraform monorepo can legitimately declare dozens of root modules, each
// one S3 GetObject — so this is a fan-out guard, not a coverage policy.
// Truncation is logged with the skipped count: a silent cap reads as full
// coverage.
const maxTFBackendsPerRepo = 64

// Per-repo bounds on what module attribution stores in the derivation. What a
// bound drops is counted in tfStateInputs.CapDropped and degrades the repo's
// coverage, so a capped repo never reads as fully attributed.
const (
	maxModuleCallsPerRepo = 2000
	maxModuleDirAddrs     = 20000
)

// tfStateReader fetches an object's bytes from a connector-scoped S3 bucket,
// bounded by the caller's size cap. mcp.LiveAWSCallerImpl.GetObject satisfies
// this structurally — it is passed in from cmd/graph/worker.go so this
// package never imports the AWS SDK. Cross-cloud calls go through a narrow
// interface like this one.
type tfStateReader interface {
	GetObject(ctx context.Context, connectorID, bucket, key string) ([]byte, error)
}

// connByAccount resolves an AWS account id to the id of an enabled connector
// that can read it. connector.Service.ConnectorByAccountID satisfies this as
// a method value.
type connByAccount func(ctx context.Context, accountID string) (connectorID string, ok bool, err error)

// bucketAccountResolver resolves a Terraform state bucket to the AWS account
// id that owns it, so each backend bucket is read from ITS OWN account rather
// than a single operator-configured one (multi-account). cmd/graph/worker.go
// wires this as a closure over asset.Service.ByIDs: the s3_bucket asset's ID is
// the bucket name and its AccountID field is populated by the AWS S3 collector.
type bucketAccountResolver func(ctx context.Context, bucket string) (accountID string, ok bool, err error)

// resolveBucketAccount looks up the account that owns bucket via resolver (when
// wired) and falls back to the operator-configured stateAccountID otherwise —
// the single-account behavior, for callers that do not wire the
// per-bucket seam and for buckets the resolver doesn't recognize (e.g. a
// bucket with no matching s3_bucket asset yet).
func resolveBucketAccount(ctx context.Context, resolver bucketAccountResolver, bucket, stateAccountID string) (string, bool) {
	if resolver != nil {
		if accountID, ok, err := resolver(ctx, bucket); err == nil && ok && accountID != "" {
			return accountID, true
		}
	}
	if stateAccountID != "" {
		return stateAccountID, true
	}
	return "", false
}

// collectTFState scans each non-archived repo's Terraform for a static `backend
// "s3"` block, reads the referenced state object, and projects the state
// resources the repo's own .tf actually declares into declared_tf_resource
// assets.
//
// Bucket→account resolution is PER BUCKET (multi-account): bucketAcct, when
// wired, resolves each backend bucket to the AWS account that owns it, so two
// repos whose state lives in different accounts each read from the right one.
// stateAccountID is the single operator-configured fallback used when
// bucketAcct is nil or doesn't recognize a bucket. A bucket resolved to
// neither is skipped (counted, not failed) — this is supplementary ownership
// signal, never load-bearing for the rest of GitHub collection.
//
// Best-effort per repo: no backend block, an unresolvable account, a
// GetObject failure (AccessDenied, missing object, oversize), or a panic just
// skips that repo — never sets Partial.
func (c *Collector) collectTFState(ctx context.Context, baseURL, token string, repos []repo, obj tfStateReader, bucketAcct bucketAccountResolver, conn connByAccount, stateAccountID string) ([]asset.Asset, []finding.Finding) {
	assets, findings, _ := tfStateFromInputs(ctx, repos, func(r repo) tfStateInputs {
		return c.readTFStateInputs(ctx, baseURL, token, r)
	}, obj, bucketAcct, conn, stateAccountID)
	return assets, findings
}

// tfStateInputs is everything TF-state ingest takes from a repository's .tf
// files: the resource addresses they declare and the S3 backends they name.
// The state objects themselves are read from S3 on every sync, because a
// `terraform apply` changes them without changing the repository.
type tfStateInputs struct {
	HasFiles   bool
	Incomplete bool
	Declared   []string
	Backends   []iac.S3Backend
	// Modules are the module calls found in the repo's .tf files, and
	// DirDeclared the addresses each directory declares: together they
	// attribute state resources that live inside a module.
	Modules []iac.ModuleCall
	// DirDeclared holds only directories a local module call points at.
	DirDeclared map[string][]string
	// Unique declaring files, keyed by address and directory/address respectively.
	// Empty values mean multiple files declared the same address.
	DeclaredFiles map[string]string
	DirFiles      map[string]map[string]string
	// CapDropped counts module calls and addresses dropped by a bound (a
	// lower bound for a file that hit its own cap).
	CapDropped int
}

func (c *Collector) readTFStateInputs(ctx context.Context, baseURL, token string, r repo) tfStateInputs {
	if c.tfStateFiles != nil {
		return parseTFStateInputs(c.tfStateFiles(ctx, baseURL, token, r))
	}
	files, incomplete := c.fetchTerraformFiles(ctx, baseURL, token, r)
	in := parseTFStateInputs(files)
	in.Incomplete = incomplete
	return in
}

// parseTFStateInputs returns sorted, de-duplicated inputs so the result does
// not depend on map iteration order.
func parseTFStateInputs(files map[string]string) tfStateInputs {
	var in tfStateInputs
	declared := map[string]bool{}
	filesByAddress := map[string]string{}
	filesByDir := map[string]map[string]string{}
	seenBackend := map[string]bool{}
	dirAddrs := map[string]map[string]struct{}{}
	dirEntries := 0
	names := make([]string, 0, len(files))
	for name := range files {
		if strings.HasSuffix(name, ".tf") { // a variable file declares no resource and no backend
			names = append(names, name)
		}
	}
	sort.Strings(names) // so a bound truncates the same way every sweep
	for _, name := range names {
		in.HasFiles = true
		b := []byte(files[name])
		dir := path.Dir(name)
		file := path.Clean(name)
		if path.IsAbs(file) || file == ".." || strings.HasPrefix(file, "../") {
			file = ""
		}
		for _, addr := range iac.ParseTFResourceAddresses(b) {
			rememberTFFile(filesByAddress, addr, file)
			if !declared[addr] {
				declared[addr] = true
				in.Declared = append(in.Declared, addr)
			}
			if _, ok := dirAddrs[dir][addr]; ok {
				rememberTFFile(filesByDir[dir], addr, file)
				continue
			}
			if dirEntries >= maxModuleDirAddrs {
				in.CapDropped++
				continue
			}
			if dirAddrs[dir] == nil {
				dirAddrs[dir] = map[string]struct{}{}
				filesByDir[dir] = map[string]string{}
			}
			dirAddrs[dir][addr] = struct{}{}
			rememberTFFile(filesByDir[dir], addr, file)
			dirEntries++
		}
		calls, truncated := iac.ParseTFModuleCalls(name, b)
		if truncated {
			in.CapDropped++
		}
		if room := maxModuleCallsPerRepo - len(in.Modules); len(calls) > room {
			in.CapDropped += len(calls) - room
			calls = calls[:room]
		}
		in.Modules = append(in.Modules, calls...)
		for _, be := range iac.ParseTFBackend(b) {
			k := be.Bucket + "/" + be.Key
			if seenBackend[k] {
				continue
			}
			seenBackend[k] = true
			in.Backends = append(in.Backends, be)
		}
	}
	for _, c := range in.Modules {
		if c.Remote {
			continue
		}
		dir := path.Join(path.Dir(c.File), c.Source)
		if addrs := dirAddrs[dir]; len(addrs) > 0 && in.DirDeclared[dir] == nil {
			if in.DirDeclared == nil {
				in.DirDeclared = map[string][]string{}
			}
			in.DirDeclared[dir] = slices.Sorted(maps.Keys(addrs))
			if in.DirFiles == nil {
				in.DirFiles = map[string]map[string]string{}
			}
			in.DirFiles[dir] = map[string]string{}
			for addr := range addrs {
				in.DirFiles[dir][addr] = filesByDir[dir][addr]
			}
		}
	}
	in.DeclaredFiles = filesByAddress
	sort.Strings(in.Declared)
	sort.Slice(in.Modules, func(i, j int) bool {
		if in.Modules[i].File != in.Modules[j].File {
			return in.Modules[i].File < in.Modules[j].File
		}
		return in.Modules[i].Name < in.Modules[j].Name
	})
	// EVERY root module has its own backend and its own state file, so a
	// monorepo has many: an IAM-config repo may carry one state.tf per team
	// directory, and an infra repo one backend.tf per environment. Reading
	// only the first one found would leave nearly all of them invisible,
	// and WHICH one survived would depend on GitHub's file ordering.
	// Sorted so the per-repo bound truncates deterministically.
	sort.Slice(in.Backends, func(i, j int) bool {
		if in.Backends[i].Bucket != in.Backends[j].Bucket {
			return in.Backends[i].Bucket < in.Backends[j].Bucket
		}
		return in.Backends[i].Key < in.Backends[j].Key
	})
	return in
}

// A blank value is sticky: once an address is ambiguous it cannot become unique again.
func rememberTFFile(files map[string]string, key, file string) {
	if previous, ok := files[key]; !ok {
		files[key] = file
	} else if previous != file {
		files[key] = ""
	}
}

// moduleTFFile follows every possible local call chain. For a remote module,
// the path is the file containing the call, not the remote module's code.
// Different candidate paths or missing paths are ambiguous and yield no path.
func moduleTFFile(in tfStateInputs, modulePath, address string, remote bool, capHit *bool) string {
	if in.Incomplete || in.CapDropped > 0 {
		return ""
	}
	names, ok := iac.ParseModulePath(modulePath)
	if !ok {
		return ""
	}
	var candidates []string
	visited, truncated := 0, false
	var walk func(iac.ModuleCall, int)
	walk = func(c iac.ModuleCall, depth int) {
		visited++
		if visited > 4*maxModuleCallsPerRepo {
			truncated = true
			if capHit != nil {
				*capHit = true
			}
			return
		}
		if c.Remote {
			if remote {
				candidates = append(candidates, path.Clean(c.File))
			} else {
				candidates = append(candidates, "")
			}
			return
		}
		dir := path.Join(path.Dir(c.File), c.Source)
		if depth == len(names) {
			if f, exists := in.DirFiles[dir][address]; exists {
				if !remote {
					candidates = append(candidates, f)
				} else {
					candidates = append(candidates, "")
				}
			}
			return
		}
		for _, next := range in.Modules {
			if truncated {
				return
			}
			if next.Name == names[depth] && path.Dir(next.File) == dir {
				walk(next, depth+1)
			}
		}
	}
	for _, c := range in.Modules {
		if truncated {
			return ""
		}
		if c.Name == names[0] {
			walk(c, 1)
		}
	}
	if truncated || len(candidates) == 0 {
		return ""
	}
	file := candidates[0]
	if file == "" || path.IsAbs(file) || file == ".." || strings.HasPrefix(file, "../") {
		return ""
	}
	for _, candidate := range candidates[1:] {
		if candidate != file {
			return ""
		}
	}
	return file
}

// tfStateEnabled reports whether TF-state ingest is wired at all.
func tfStateEnabled(obj tfStateReader, bucketAcct bucketAccountResolver, conn connByAccount, stateAccountID string) bool {
	return obj != nil && conn != nil && (bucketAcct != nil || stateAccountID != "")
}

// tfStateFromInputs is collectTFState with each repository's inputs supplied
// by the caller, which either parses them from freshly fetched .tf files or
// takes them from the stored derivation of an unchanged tree.
//
// The map is each repository's state coverage: complete only when every
// backend it names was read and parsed, so the rows returned are all its state
// holds. A repository with no entry was not read at all (ingest unwired,
// archived, or a panic), which is unknown.
func tfStateFromInputs(ctx context.Context, repos []repo, inputs func(repo) tfStateInputs, obj tfStateReader, bucketAcct bucketAccountResolver, conn connByAccount, stateAccountID string) ([]asset.Asset, []finding.Finding, map[string]string) {
	logger := log.FromContext(ctx)
	coverage := map[string]string{}
	if !tfStateEnabled(obj, bucketAcct, conn, stateAccountID) {
		return nil, nil, coverage
	}

	sem := make(chan struct{}, tfStateConcurrency)
	var mu sync.Mutex
	var all []asset.Asset
	var findings []finding.Finding
	var noBackend, noAccount, readFailed, parseFailed, moduleUnmatched int
	var wg sync.WaitGroup

	for _, r := range repos {
		if r.Archived || r.DefaultBranch == "" {
			continue
		}
		r := r
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() {
				if rec := recover(); rec != nil {
					repositoryCache(ctx).markIncomplete()
					logger.Error().Interface("panic", rec).Str("repo", r.FullName).Msg("tfstate ingest panicked; skipped")
				}
			}()
			sem <- struct{}{}
			defer func() { <-sem }()

			in := inputs(r)
			unread := 0
			setCoverage := func(v string) {
				mu.Lock()
				coverage[r.FullName] = v
				mu.Unlock()
			}
			if !in.HasFiles {
				if in.Incomplete {
					setCoverage(coverageUnknown)
				} else {
					setCoverage(coverageComplete)
				}
				return
			}
			backends := in.Backends
			if len(backends) == 0 {
				mu.Lock()
				noBackend++
				coverage[r.FullName] = coverageComplete
				if in.Incomplete || in.CapDropped > 0 || len(in.Declared) > 0 || len(in.Modules) > 0 {
					// Resources with no S3 backend this ingest can read:
					// their state is somewhere else, not empty.
					coverage[r.FullName] = coverageUnknown
				}
				mu.Unlock()
				return
			}
			if len(in.Declared) == 0 && len(in.Modules) == 0 {
				if in.Incomplete || in.CapDropped > 0 {
					setCoverage(coverageUnknown)
				} else {
					setCoverage(coverageComplete)
				}
				return
			}
			declared := make(map[string]struct{}, len(in.Declared))
			for _, addr := range in.Declared {
				declared[addr] = struct{}{}
			}
			if len(backends) > maxTFBackendsPerRepo {
				logger.Warn().Str("repo", r.FullName).Int("backends", len(backends)).
					Int("cap", maxTFBackendsPerRepo).Int("skipped", len(backends)-maxTFBackendsPerRepo).
					Msg("tfstate: repo declares more backends than the per-repo cap; remainder not read")
				unread += len(backends) - maxTFBackendsPerRepo
				backends = backends[:maxTFBackendsPerRepo]
			}

			modules := iac.NewModuleIndex(in.Modules, in.DirDeclared)
			repoUnmatched := 0
			var kept []iac.StateResource
			paths := map[string]string{}
			pathCapHit := false
			for _, backend := range backends {
				accountID, ok := resolveBucketAccount(ctx, bucketAcct, backend.Bucket, stateAccountID)
				if !ok {
					mu.Lock()
					noAccount++
					mu.Unlock()
					logger.Debug().Str("repo", r.FullName).Str("bucket", backend.Bucket).Msg("tfstate: no account resolved for bucket; skipping backend")
					unread++
					continue
				}
				connectorID, ok, err := conn(ctx, accountID)
				if err != nil {
					logger.Warn().Err(err).Str("account_id", accountID).Str("repo", r.FullName).Msg("tfstate: resolving connector for bucket account failed; skipping backend")
					unread++
					continue
				}
				if !ok {
					logger.Warn().Str("account_id", accountID).Str("repo", r.FullName).Msg("tfstate: no enabled connector monitors the bucket's account; skipping backend")
					unread++
					continue
				}

				state, err := obj.GetObject(ctx, connectorID, backend.Bucket, backend.Key)
				if err != nil {
					unread++
					mu.Lock()
					readFailed++
					mu.Unlock()
					logger.Debug().Err(err).Str("repo", r.FullName).Str("bucket", backend.Bucket).Str("key", backend.Key).Msg("tfstate: state read failed; skipping backend")
					if f, ok := unreadableTFStateFinding(err, r.FullName, r.Name, accountID, backend.Bucket, backend.Key); ok {
						mu.Lock()
						findings = append(findings, f)
						mu.Unlock()
					}
					continue
				}

				// Root-module resources are filtered repo-wide on purpose: an address is
				// kept if ANY .tf in the repo declares it, so a root module's state
				// joins even though the address was read from a sibling directory.
				resources, err := iac.ParseTFState(state)
				if err != nil {
					unread++
					mu.Lock()
					parseFailed++
					mu.Unlock()
					logger.Warn().Err(err).Str("repo", r.FullName).Str("bucket", backend.Bucket).Str("key", backend.Key).
						Msg("tfstate: state object is not valid Terraform state JSON; skipping backend")
					continue
				}
				for _, res := range resources {
					// These AWS inventory collectors key assets by provider ID, not
					// ARN. Prefer the ID even when Terraform recorded both.
					if res.ID != "" && (strings.HasPrefix(res.Address, "aws_s3_bucket.") || strings.HasPrefix(res.Address, "aws_security_group.") || strings.HasPrefix(res.Address, "aws_instance.")) {
						res.ARN = ""
					}
					res.State = backend.Bucket + "/" + backend.Key
					if res.Module == "" {
						if _, ok := declared[res.Address]; ok {
							kept = append(kept, res)
							if !in.Incomplete && in.CapDropped == 0 {
								paths[res.State+":"+res.StateAddress()] = in.DeclaredFiles[res.Address]
							}
						}
						continue
					}
					// A module instance is not credited to the repo because some
					// root module declares the same TYPE.NAME: its module path must
					// resolve to a call in this repo.
					att, ok := modules.Attribute(res.Module, res.Address)
					if !ok {
						mu.Lock()
						moduleUnmatched++
						repoUnmatched++
						mu.Unlock()
						logger.Debug().Str("repo", r.FullName).Str("address", res.StateAddress()).
							Msg("tfstate: module path matches no module call in the repo; dropped")
						continue
					}
					res.ModuleSource, res.ModuleRef = att.Source, att.Ref
					paths[res.State+":"+res.StateAddress()] = moduleTFFile(in, res.Module, res.Address, att.Remote, &pathCapHit)
					kept = append(kept, res)
				}
			}
			if pathCapHit {
				in.CapDropped++
				clear(paths)
			}
			if in.CapDropped > 0 {
				logger.Warn().Str("repo", r.FullName).Int("dropped", in.CapDropped).
					Msg("tfstate: module or address bound reached; some module instances cannot be attributed")
			}
			// An instance dropped for want of a matching module call, or for a
			// bound, is unattributed, not unowned.
			degraded := repoUnmatched > 0 || in.CapDropped > 0 || in.Incomplete
			switch {
			case unread == 0 && !degraded:
				setCoverage(coverageComplete)
			case unread < len(in.Backends):
				setCoverage(coveragePartial)
			default:
				setCoverage(coverageUnknown)
			}
			if len(kept) == 0 {
				return
			}
			assets := iac.ProjectDeclaredTF(kept, r.FullName, time.Now())
			for i := range assets {
				if file := paths[assets[i].Metadata["state"]+":"+assets[i].Metadata["state_address"]]; file != "" {
					assets[i].Metadata["file_path"] = file
				}
			}
			mu.Lock()
			all = append(all, assets...)
			mu.Unlock()
			logger.Info().Int("assets", len(assets)).Int("backends", len(backends)).Str("repo", r.FullName).Msg("tfstate ingest: projected declared_tf_resource")
		}()
	}
	wg.Wait()
	if noBackend > 0 || noAccount > 0 || readFailed > 0 || parseFailed > 0 || moduleUnmatched > 0 {
		logger.Info().Int("no_backend", noBackend).Int("no_account", noAccount).Int("read_failed", readFailed).
			Int("parse_failed", parseFailed).Int("module_unmatched", moduleUnmatched).Msg("tfstate ingest: coverage summary")
	}
	return all, findings, coverage
}

// unreadableTFStateFinding classifies a GetObject failure and, when it is
// specifically an AccessDenied (the opt-in state-read grant is absent), builds
// the info-severity unreadable_tf_state finding. The grant exposes state
// secrets to Vulngraph's role, so the finding presents it as a choice. Any other failure (region
// mismatch redirect, object missing, oversize, transient network) is not a
// grant gap — those are supplementary skip/count signal only, never a
// finding, so this returns ok=false for them.
//
// The ID is deterministic over repo+bucket+key so re-reading the same state
// object upserts the same finding row (ClickHouse ReplacingMergeTree) rather
// than duplicating, and the deletion-reconciliation lifecycle auto-resolves it the moment a
// later sync succeeds in reading the object — no new lifecycle code needed.
func unreadableTFStateFinding(err error, repoFullName, repoName, accountID, bucket, key string) (finding.Finding, bool) {
	var apiErr smithy.APIError
	if !errors.As(err, &apiErr) || apiErr.ErrorCode() != "AccessDenied" {
		return finding.Finding{}, false
	}
	remediation := fmt.Sprintf(
		"Optional. Terraform state files often hold plaintext secrets (database passwords, private keys, tokens), "+
			"and this grant lets the role Vulngraph assumes read the whole object. Leave it ungranted if you do not "+
			"want Terraform ownership for this repo. To enable it, grant the read role s3:GetObject on "+
			"arn:aws:s3:::%s/%s (GrantTerraformStateRead=true in the org templates grants it on buckets whose "+
			"name contains terraform-state or tfstate, owned by the role's own account; for a bucket in another "+
			"account, connect that account or point the connector's tfstate_aws_account_id at it).",
		bucket, key,
	)
	return finding.Finding{
		ID:       dbutil.DeterministicID("unreadable_tf_state", repoFullName, bucket, key),
		Source:   "iac_terraform",
		Type:     "unreadable_tf_state",
		Severity: finding.SeverityInfo,
		Title:    "Terraform state not readable — ownership mapping unavailable",
		Description: fmt.Sprintf(
			"Vulngraph cannot read this repo's Terraform state (bucket %s, account %s, key %s), so it cannot map "+
				"this repo's declared resources to live ones. %s",
			bucket, accountID, key, remediation,
		),
		ResourceType: "github_repo",
		ResourceID:   repoFullName,
		ResourceName: repoName,
		Region:       "global",
		CheckID:      "unreadable_tf_state",
		Remediation:  remediation,
		DetectedAt:   time.Now(),
	}, true
}
