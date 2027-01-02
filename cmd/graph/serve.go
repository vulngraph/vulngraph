package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/vulngraph/vulngraph/internal/app/agentidentity"
	"github.com/vulngraph/vulngraph/internal/app/agentwork"
	"github.com/vulngraph/vulngraph/internal/app/alertctx"
	"github.com/vulngraph/vulngraph/internal/app/apikey"
	"github.com/vulngraph/vulngraph/internal/app/asset"
	"github.com/vulngraph/vulngraph/internal/app/assetctx"
	"github.com/vulngraph/vulngraph/internal/app/audit"
	"github.com/vulngraph/vulngraph/internal/app/auth"
	"github.com/vulngraph/vulngraph/internal/app/belief"
	"github.com/vulngraph/vulngraph/internal/app/chat"
	"github.com/vulngraph/vulngraph/internal/app/codefix"
	"github.com/vulngraph/vulngraph/internal/app/compliance"
	"github.com/vulngraph/vulngraph/internal/app/connector"
	"github.com/vulngraph/vulngraph/internal/app/correctness"
	"github.com/vulngraph/vulngraph/internal/app/costdata"
	"github.com/vulngraph/vulngraph/internal/app/driftanalysis"
	"github.com/vulngraph/vulngraph/internal/app/enrich"
	"github.com/vulngraph/vulngraph/internal/app/enrichcache"
	"github.com/vulngraph/vulngraph/internal/app/executor"
	"github.com/vulngraph/vulngraph/internal/app/explore"
	"github.com/vulngraph/vulngraph/internal/app/finding"
	"github.com/vulngraph/vulngraph/internal/app/findingctx"
	"github.com/vulngraph/vulngraph/internal/app/forget"
	"github.com/vulngraph/vulngraph/internal/app/govern"
	"github.com/vulngraph/vulngraph/internal/app/graphstore"
	"github.com/vulngraph/vulngraph/internal/app/iacplan"
	"github.com/vulngraph/vulngraph/internal/app/identity"
	"github.com/vulngraph/vulngraph/internal/app/intel"
	"github.com/vulngraph/vulngraph/internal/app/kevwatch"
	"github.com/vulngraph/vulngraph/internal/app/llmusage"
	"github.com/vulngraph/vulngraph/internal/app/loadset"
	"github.com/vulngraph/vulngraph/internal/app/mcp"
	"github.com/vulngraph/vulngraph/internal/app/memory"
	"github.com/vulngraph/vulngraph/internal/app/note"
	"github.com/vulngraph/vulngraph/internal/app/notify"
	"github.com/vulngraph/vulngraph/internal/app/overview"
	"github.com/vulngraph/vulngraph/internal/app/ownerconfig"
	"github.com/vulngraph/vulngraph/internal/app/pkginv"
	"github.com/vulngraph/vulngraph/internal/app/policy"
	"github.com/vulngraph/vulngraph/internal/app/reasoncache"
	"github.com/vulngraph/vulngraph/internal/app/respond"
	"github.com/vulngraph/vulngraph/internal/app/runtimeevent"
	"github.com/vulngraph/vulngraph/internal/app/savedquery"
	"github.com/vulngraph/vulngraph/internal/app/skill"
	"github.com/vulngraph/vulngraph/internal/app/suppress"
	"github.com/vulngraph/vulngraph/internal/app/webhook"
	"github.com/vulngraph/vulngraph/internal/checks"
	"github.com/vulngraph/vulngraph/internal/db"
	"github.com/vulngraph/vulngraph/internal/db/sqlcgen"
	"github.com/vulngraph/vulngraph/internal/httpsrv"
	"github.com/vulngraph/vulngraph/internal/intel/osv"
	"github.com/vulngraph/vulngraph/internal/jobs"
	"github.com/vulngraph/vulngraph/internal/migrate"
	"github.com/vulngraph/vulngraph/internal/obs"
	"github.com/vulngraph/vulngraph/internal/reason"
	"github.com/vulngraph/vulngraph/pkg/log"
)

// graphStatsSource is the graph-engine stats source for /api/graph/{status,stats}
// and MCP get_graph_stats: the worker's graph over RPC. The nil-ness MUST be
// checked on the concrete pointer rather than by assigning straight into the
// interface result: a nil *explore.GraphRPCRepo stored in an interface makes
// MCP's `stats != nil` registration guard pass, so the tool registers and then
// panics dereferencing the nil receiver on every call.
func graphStatsSource(graphRepo *explore.EngineRPCRepo) explore.NodeStatsProvider {
	if graphRepo == nil {
		return nil
	}
	return graphRepo
}

func serve(ctx context.Context, getenv func(string) string) error {
	pool, err := db.NewPool(ctx, pgDSN(getenv), int32(envInt(getenv, "PG_MAX_CONNS_SERVE", db.MaxConnsServe)))
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	defer pool.Close()
	ready := db.NewReadiness(pool.Config().ConnConfig)
	defer ready.Close(ctx)

	ch, err := db.NewCH(ctx, chDSN(getenv), envInt(getenv, "CH_MAX_CONCURRENT", 0))
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	defer func() { _ = ch.Close() }()

	cipher, err := newCipher(getenv)
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}

	// nil when no LLM provider is configured; every consumer below degrades.
	llmClient, err := newLLMClient(ctx, getenv)
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	// Every consumer gets the client through llmUsage.Client with its purpose,
	// so each call is budget-checked and lands in the llm_usage ledger.
	llmUsage, err := newLLMUsage(ctx, pool, getenv)
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}

	// Observability, off unless env-gated (OTEL_EXPORTER_OTLP_ENDPOINT /
	// METRICS_PORT). Sources are registered once connectorSvc exists.
	shutdownTracing, err := obs.InitTracing(ctx, getenv, "serve")
	if err != nil {
		return fmt.Errorf("serve: tracing: %w", err)
	}
	defer func() { _ = shutdownTracing(context.Background()) }()
	metrics := obs.New()

	insertClient, err := jobs.InsertClient(pool)
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}

	enqueuer := jobs.NewEnqueuer(insertClient)
	authRepo := auth.NewPGRepo(pool, cipher)
	// Admin actions (sign-in and sign-out, users, API keys, connectors, alert
	// channels, the approval policy, manual finding resolves, saved queries)
	// are written to audit_events
	// (docs/security-hardening.md#audit-trail).
	adminAudit := audit.NewService(audit.NewCHRepo(ch))
	// REQUIRE_ADMIN_TOTP=true: an admin with no TOTP enrolled cannot sign in
	// with a password. "true" or "false" only; anything else stops serve.
	requireAdminTOTP, err := jobs.SwitchFromEnv(getenv, "REQUIRE_ADMIN_TOTP")
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	authSvc := auth.NewService(authRepo).WithAudit(adminAudit).WithRequireAdminTOTP(requireAdminTOTP)
	bypassAuth, err := bypassAuthEnabled(getenv)
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	// API_KEY_MAX_LIFETIME_DAYS caps every key's life (default 90); keys
	// created without an expiry before the cap existed expire at created_at+cap.
	apiKeySvc := apikey.NewService(apikey.NewPGRepo(pool)).WithAudit(adminAudit).
		WithMaxLifetime(time.Duration(envInt(getenv, "API_KEY_MAX_LIFETIME_DAYS", 90)) * 24 * time.Hour)
	agentSvc := newAgentIdentityService(ctx, getenv, pool, adminAudit, bypassAuth)
	authHandler, err := newAuthHandler(ctx, getenv, authSvc, apiKeySvc, agentSvc, bypassAuth)
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	mcpAuthSvc, mcpAuthHandler, err := newMCPAuth(ctx, getenv, pool, adminAudit, authHandler, bypassAuth)
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	agentIdentityHandler := agentidentity.NewHandler(agentSvc, authHandler.ClientAddr,
		auth.NewKeyedLimiter(agentidentity.DefaultExchangePerIPPerMinute, agentidentity.DefaultExchangePerIPPerMinute))
	// Expired-session reaper. Deliberately a serve-pod ticker rather than a River
	// periodic: sessions are a serve-pod concern, this is a single indexed DELETE,
	// and a periodic that never fires is a known failure mode. It runs on boot
	// (so a restart always clears any backlog of expired sessions) and hourly
	// thereafter.
	safego(ctx, "expired-session-reaper", func() {
		purge := func() {
			n, err := authSvc.PurgeExpiredSessions(ctx)
			if err != nil {
				log.FromContext(ctx).Warn().Err(err).Msg("serve: expired-session purge failed")
				return
			}
			if n > 0 {
				log.FromContext(ctx).Info().Int64("deleted", n).Msg("serve: purged expired sessions")
			}
		}
		purge()
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				purge()
			}
		}
	})

	assetCHRepo := asset.NewCHRepo(ch)
	// One drift source serves the estate overview, the Drift view and the MCP
	// drift tools: all three count its one cached window, so they agree. The
	// overview applies no mute, so its per-kind count is the Drift view's
	// total plus hidden.
	driftSource := asset.NewDriftSource(assetCHRepo, pool)
	driftView := asset.NewDriftViewService(driftSource, asset.NewDriftMuteRepo(pool))
	// The serve pod writes assets and edges too (package inventory submissions,
	// the connector purge). They must reach the worker's load-set marker.
	assetSvc := asset.NewService(assetCHRepo).WithLoadSetMarker(loadset.NewService(loadset.NewPGRepo(pool)))
	connectorSvc := connector.NewService(connector.NewPGRepo(pool), cipher).WithKubernetesTester(eksTester{}).WithOrgDiscoverer(newOrgDiscoverer()).
		WithAudit(adminAudit).
		WithGCPOrgDiscoverer(newGCPOrgDiscoverer()).WithAzureTenantDiscoverer(newAzureTenantDiscoverer())
	assetSvc.WithDeletionProofs(connectorSvc).WithConnectorNames(connectorNames(connectorSvc)).
		WithKubernetesScopes(kubernetesScopes(connectorSvc))
	// Settings → Ownership: stored owner tag keys and alias groups, consulted
	// by every owner resolution, filter and facet on this pod.
	ownerCfgSvc := ownerconfig.NewService(ownerconfig.NewPGRepo(pool), ownerTagKeys(getenv)).WithAudit(adminAudit)
	assetSvc.WithOwnerConfig(ownerCfgSvc)
	findingRepo := finding.NewCHRepo(ch)
	enrichCache := enrichcache.NewService(enrichcache.NewPGRepo(pool))
	findingSvc := finding.NewService(findingRepo).WithOwnerConfig(ownerCfgSvc).
		// A resolve ends the finding's alert episode, so a regression re-alerts.
		WithResolveObserver(enrichCache).
		// The summary counts the findings still on an older enrichment logic.
		WithStaleLogic(enrichCache).
		// A manual resolve is audited; on an API key it must pass the same
		// rule as MCP suppress_finding.
		WithAudit(adminAudit).WithAgentGuard(enrich.AgentRefusal).
		// Findings in an admin-excluded region are last known: they fail no control.
		WithExcludedScopes(excludedFindingScopes(connectorSvc)).
		// The findings list folds binary siblings by the Assets list's source groups.
		WithSourceGroups(assetSvc)
	// PurgeAndDelete (the confirmed-dead-account admin action) needs both
	// domains; every other connector operation on this server never touches
	// them, which is why this is a separate wiring step rather than a
	// NewService parameter every caller would have to satisfy.
	connectorSvc.WithPurge(assetSvc, findingSvc)
	// Suppression state is Postgres; its audit trail is the shared ClickHouse
	// audit_events table, alongside every other audited human action.
	suppressSvc := suppress.NewService(suppress.NewPGRepo(pool)).WithAudit(suppress.NewCHAuditRepo(ch)).
		WithFindingGate(suppressAgentGate{findings: findingSvc})
	// Notes are Postgres rows with the same audit trail.
	noteRepo := note.NewPGRepo(pool)
	noteSvc := note.NewService(noteRepo).WithAudit(note.NewCHAuditRepo(ch)).WithAttribution(assetSvc).WithAssetAccounts(assetSvc).
		WithEvidence(note.NewEvidenceReader(assetSvc, findingSvc)).WithGaps(noteRepo)
	// Fix-location lookups that found nothing are counted behind a bounded buffer: a full one drops, never waits.
	knowledgeGaps := note.NewGapRecorder(noteRepo)
	safego(ctx, "knowledge-gaps", func() { knowledgeGaps.Run(ctx) })
	// Skills are built-in (shipped in the binary) and estate (Postgres), audited like other admin actions.
	builtinSkills, err := skill.Builtins()
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	skillSvc := skill.NewService(skill.NewPGRepo(pool), builtinSkills).WithAudit(adminAudit)
	complianceCatalog, err := compliance.LoadCatalog(getenv("FRAMEWORKS_DIR"))
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	complianceOptIn, err := compliance.ParseFrameworkOptIn(getenv("COMPLIANCE_FRAMEWORKS"))
	if err != nil {
		return fmt.Errorf("serve: COMPLIANCE_FRAMEWORKS: %w", err)
	}
	complianceSvc := compliance.NewService(findingSvc, compliance.NewCHInventory(ch), checks.Default(), connectorSvc).
		WithRequirements(complianceCatalog, findingSvc).WithFrameworkOptIn(complianceOptIn).
		WithExceptions(compliance.NewPGExceptionRepo(pool), adminAudit).WithDrilldown(findingSvc, assetSvc)
	metrics.RegisterSources(obs.Sources{
		QueueDepth: func(ctx context.Context) []obs.QueueStat { return jobs.QueueDepths(ctx, pool) },
		Connectors: func(ctx context.Context) []obs.ConnectorStat {
			cs, err := connectorSvc.List(ctx, true)
			if err != nil {
				return nil
			}
			now := time.Now()
			out := make([]obs.ConnectorStat, len(cs))
			for i, c := range cs {
				out[i] = obs.ConnectorStat{Name: c.Name, Stale: c.Stale(now, connector.DefaultStaleAfter), PartialStreak: c.PartialStreak}
			}
			return out
		},
		// River queue-age and migration version: same sources as the worker pod,
		// mirrored here rather than shared, since serve has its own pool/getenv in
		// scope and no cross-pod plumbing exists to share the closures.
		QueueOldestAvailable: func(ctx context.Context) []obs.QueueAgeStat {
			return jobs.QueueOldestAvailable(ctx, pool)
		},
		// On migrate.Status error, omit the series rather than publish a
		// zero/Pending-false stat that would read as healthy — same convention as
		// QueueOldestAvailable and the worker pod's identical wiring.
		Migration: func(ctx context.Context) []obs.MigrationStat {
			statuses, err := migrate.Status(ctx, pgDSN(getenv), chDSN(getenv))
			if err != nil {
				log.FromContext(ctx).Warn().Err(err).Msg("migrate.Status failed — migration metrics skipped this scrape")
				return nil
			}
			out := make([]obs.MigrationStat, len(statuses))
			for i, s := range statuses {
				out[i] = obs.MigrationStat{DB: s.DB, Applied: s.Applied, Target: s.Target, Pending: s.Pending}
			}
			return out
		},
	})
	if metricsPort := getenv("METRICS_PORT"); metricsPort != "" {
		safego(ctx, "metrics-listener", func() {
			if err := metrics.ListenAndServe(ctx, ":"+metricsPort); err != nil {
				log.FromContext(ctx).Error().Err(err).Msg("serve: metrics listener exited")
			}
		})
	}

	// Graph engine: the worker's in-memory graph over RPC, with the ClickHouse
	// BFS behind it for Explore traversals (Cypher has no fallback).
	chRepo := explore.NewCHRepo(ch).WithDeletionVerifier(assetSvc)
	var exploreRepo explore.Repo = chRepo
	var cypherRunner explore.CypherRunner
	var engineRepo *explore.EngineRPCRepo // hoisted so serve.go can use it for NodeStats
	if url := getenv("GRAPH_RPC_URL"); url != "" {
		engineRepo = explore.NewEngineRPCRepo(url, getenv("GRAPH_RPC_SECRET")).WithHealthURL(getenv("GRAPH_HEALTH_URL"))
		exploreRepo = explore.NewFallbackRepo(engineRepo, chRepo, metrics)
		cypherRunner = engineRepo
	}
	if msg := serveGraphOffWarning(getenv); msg != "" {
		log.FromContext(ctx).Warn().Msg(msg)
	}
	// NL→query translation only when an LLM is configured: the explore
	// service answers ErrTranslateUnavailable for a nil translator.
	samlDirectories, err := identity.ParseSAMLDirectories(getenv("IDENTITY_SAML_DIRECTORIES"))
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	identitySvc := identity.NewService(identity.NewCHRepo(ch)).WithSAMLDirectories(samlDirectories).WithAWSAccounts(connectorSvc)
	// An admin answer names what it leaves out with the identity census's numbers.
	exploreOpts := []explore.Option{explore.WithAddressReader(chRepo), explore.WithAdminCensus(identityAdminCensus{identitySvc})}
	if llmClient != nil {
		nlClient := llmUsage.Client(llmClient, llmusage.PurposeNLQuery)
		exploreOpts = append(exploreOpts,
			explore.WithTranslator(reason.NewGraphTranslator(nlClient)),
			explore.WithCypherTranslator(reason.NewCypherTranslator(nlClient)))
	}
	exploreSvc := explore.NewService(exploreRepo, exploreOpts...)
	reasonCacheSvc := reasoncache.NewService(reasoncache.NewPGRepo(pool))
	// Finding-detail context: read-only assembler over the existing services
	// (graph context from respond, reasoning from the cache, factors from signals).
	// Blast radius uses the graph engine when available (in-memory traversal, far faster than a multi-hop CH BFS).
	feeds, err := jobs.FeedsFromEnv(getenv)
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	signalRepo := enrich.NewSignalCHRepo(ch)
	var findingCtxBlast respond.BlastRadiusProvider = assetSvc
	// The finding rollup is the one risk every reachable-asset list ranks by.
	assetRisk := httpsrv.AssetRiskProvider(findingSvc)
	assetList := asset.NewLister(assetSvc, assetCHRepo, assetRisk, httpsrv.AssetRiskRanker(findingSvc), ownerTagKeys(getenv)).
		WithExcludedRegions(excludedRegionsByConnector(connectorSvc)).
		WithScoreWriteMarker(connectorScoreMarker{connectors: connectorSvc})
	ownerCfgSvc.WithSuggester(assetList)
	findingRead := newFindingReadService(workloadAwareBlast{BlastRadiusProvider: findingCtxBlast, workloads: newWorkloadBlast(assetSvc)}, findingSvc, assetSvc, signalRepo, serveEPSS(ctx, feeds), ownerTagKeys(getenv)).WithRisk(assetRisk)
	findingCtxSvc := findingctx.NewService(findingSvc, findingRead, reasonCacheSvc, signalRepo).
		WithSuppressions(suppressSvc) // detail toggle reflects the real suppression standing
	findingCtxSvc.WithNotes(noteSvc).WithCodeLinks(assetSvc, findingSvc).WithInstalls(assetSvc).WithInventory(assetSvc).WithSupersessions(supersedeService(pool)).WithScoreLogic(enrichCache).
		WithRequeuer(enqueuer, llmClient != nil) // a plan decided under older reasoning logic is re-decided
	// Alert context: resolves SIEM alert identifiers to assets and summarizes their
	// graph context. Same blast provider as finding detail (graph engine when available).
	// Risk score is the graph-engine-served post-BFS one where a graph engine tier holds the asset.
	// Owner is the asset API's resolver with the same tag keys, so both agree.
	alertCtxSvc := alertctx.NewService(alertctx.NewCHRepo(ch), assetSvc, findingCtxBlast, findingSvc).WithRisk(assetRisk).
		WithOwners(assetSvc, ownerTagKeys(getenv)).WithFindingCounts(findingSvc)
	// Asset context for the assistants (MCP and chat): findings with their
	// suppression standing, plus the blast radius.
	runtimeEventRepo := runtimeevent.NewCHRepo(ch)
	runtimeExpectRepo := runtimeevent.NewExpectationPGRepo(pool)
	runtimeEventReader := runtimeevent.NewReader(runtimeEventRepo, assetSvc).WithExpectations(runtimeExpectRepo)
	kevRepo := kevwatch.NewPGRepo(pool)
	kevSvc := kevwatch.NewService(kevRepo).WithFeedEnabled(feeds.KEV)
	packageRollupSvc := finding.NewPackageRollupService(assetSvc, findingRepo).WithSuppressions(suppressSvc).
		WithKEVFeed(kevSvc)
	assetCtxSvc := assetctx.NewService(assetSvc, findingSvc).WithFindingCounts(findingSvc).WithSuppressions(suppressSvc).WithNotes(noteSvc).WithKnowledge(noteSvc).
		WithRuntimeEvents(runtimeEventReader).WithWorkloads(assetSvc, findingSvc).WithRuntimeImpact(assetSvc).
		WithFixLocations(assetSvc, ownerTagKeys(getenv)).WithPackageFindings(packageRollupSvc).WithRisk(assetRisk)
	var riskTiers []explore.Repo
	if engineRepo != nil {
		riskTiers = append(riskTiers, engineRepo)
	}
	if len(riskTiers) > 0 {
		alertCtxSvc = alertCtxSvc.WithPropagatedScores(&engineRiskScores{tiers: riskTiers})
	}
	// Executor — cloud remediation (executor/plan.go specs). The service
	// resolves connector credentials at call-time, so no extra deps beyond the
	// connector service itself.
	// Every cloud mutation this service performs is written to audit_events. The
	// audit sink is mandatory here, not optional: these are the only routes in
	// the product that change a customer's cloud configuration.
	// The destructive subset (ec2_stop, ec2_start, gcp_firewall_remove,
	// azure_nsg_rule_remove and the delete variant of iam_key_disable)
	// additionally needs a grant from a second admin. Without the approver
	// those actions are refused outright, so this wiring is not optional in the
	// serve pod.
	executorApprover, err := executor.NewApprover(getenv("GRAPH_SECRET_KEY"))
	if err != nil {
		return fmt.Errorf("serve: executor approvals: %w", err)
	}
	// Each grant runs at most one execution, across every serve replica.
	executorApprover.WithLedger(executor.NewPGGrantLedger(pool))
	approverMinAge := executor.DefaultMinApproverAccountAge
	if v := getenv("EXECUTOR_APPROVER_MIN_ACCOUNT_AGE"); v != "" {
		if approverMinAge, err = time.ParseDuration(v); err != nil || approverMinAge < 0 {
			return fmt.Errorf("serve: EXECUTOR_APPROVER_MIN_ACCOUNT_AGE must be a non-negative duration, got %q", v)
		}
	}
	executorAudit := executor.NewCHAuditRepo(ch)
	executorSvc := executor.NewService(connectorSvc).
		WithAudit(executorAudit).
		WithApprovals(executorApprover).
		WithMinApproverAge(approverMinAge).
		WithPrincipals(authRepo).
		WithRunHistory(executorAudit)
	agentApprovalTTL := agentwork.DefaultApprovalTTL
	if v := getenv("AGENT_APPROVAL_TTL"); v != "" {
		if agentApprovalTTL, err = time.ParseDuration(v); err != nil || agentApprovalTTL <= 0 || agentApprovalTTL > agentwork.MaxApprovalTTL {
			return fmt.Errorf("serve: AGENT_APPROVAL_TTL must be a duration above 0 and at most %s, got %q", agentwork.MaxApprovalTTL, v)
		}
	}
	agentWorkSvc := agentwork.NewService(agentwork.NewPGRepo(pool), executorSvc).
		WithAudit(agentwork.NewCHAuditRepo(ch)).WithApprovalTTL(agentApprovalTTL)
	proposalNames := agentwork.Sources{ConnectorSvc: connectorSvc, FindingSvc: findingSvc, KeySvc: apiKeySvc, IdentitySvc: agentSvc}
	if mcpAuthSvc != nil {
		proposalNames.GrantSvc = mcpAuthSvc
	}
	agentWorkSvc.WithDirectory(proposalNames)
	// Runs cut off by a crash read as outcome_unknown, never executing forever.
	safego(ctx, "agent-work-stale-runs", func() {
		ticker := time.NewTicker(15 * time.Minute)
		defer ticker.Stop()
		for {
			if err := agentWorkSvc.SweepStaleExecutions(ctx); err != nil {
				log.FromContext(ctx).Warn().Err(err).Msg("serve: stale agent run sweep failed")
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	})

	// Governor queue: surfaces parked/escalated decisions for human approval and
	// feeds denials back into decaying memory (executed fixes arrive via the executor).
	governRepo := govern.NewPGRepo(pool)
	memorySvc := memory.NewService(memory.NewPGRepo(pool))
	governSvc := govern.NewService(governRepo, reasonCacheSvc, findingSvc, memorySvc, respond.NewCHRepo(ch)).
		WithConfidence(memorySvc).                 // teaching-value queue ordering
		WithSupersessions(supersedeService(pool)). // a re-keyed successor carries the decision
		// Pattern-level verdicts: the serve pod only WRITES these (via governor
		// approve/deny actions below); the worker pod is what CONSULTS them,
		// wiring its own respond.Service.WithPatternVerdicts over this same
		// govern.Service.PatternVerdict — see cmd/graph/worker.go.
		WithPatterns(governRepo)
	// Approve-and-run from the decision panel: the same executor, approval and
	// audit path as the admin endpoints, plus the decision context. Only a fix
	// that actually ran reaches govern's outcome ledger.
	executorSvc.WithDecisions(executor.DecisionDeps{
		Targets:  decisionTargets{decisions: respond.NewCHRepo(ch), findings: findingSvc},
		Owners:   connectorSvc,
		Runs:     executor.NewPGDecisionRuns(pool),
		Outcomes: decisionOutcomes{govern: governSvc},
		Audit:    executor.NewCHAuditRepo(ch),
	})
	// Outbound alerting hub (Slack, …). Reuses the connector cipher to decrypt
	// channel secrets. Nil-safe — no channels configured means Dispatch no-ops.
	notifySvc := notify.NewService(notify.NewPGRepo(pool, cipher)).WithMetrics(metrics).WithAudit(adminAudit)

	// Saved-query detection-as-code (serve side): CRUD + manual "run now". The
	// scheduled execution + change alerting runs in the worker pod (which holds
	// the graph engine primary). A serve-side runner backs the run-now button; a
	// manual run is history only and never moves the scheduled change baseline
	// (savedquery.Service.Run), so it cannot swallow a change the next scheduled
	// run should alert on.
	savedQuerySvc := savedquery.NewService(savedquery.NewPGRepo(pool)).WithAudit(adminAudit)
	if cypherRunner != nil {
		savedQuerySvc = savedQuerySvc.WithRunner(savedQueryCypherAdapter{runner: cypherRunner})
	}

	// Approval notifiers fan out so several can fire on one approval: the
	// webhook, the JIT email link, and Slack alerts all coexist. They go through
	// one multiApprovalNotifier because WithApprovalNotifier holds a single
	// notifier, so a call per channel would let the last one silently win.
	var approvalNotifiers multiApprovalNotifier
	approvalHook, err := approvalWebhookFromEnv(ctx, getenv)
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	if approvalHook != nil {
		approvalNotifiers = append(approvalNotifiers, approvalHook)
	}
	// Email approval REQUESTS are sent by the worker when a decision is parked
	// (see worker.go); serve only verifies the links, with the same secret.
	approvalTokenSecret := getenv("APPROVAL_TOKEN_SECRET")
	if approvalTokenSecret != "" {
		if err := govern.ValidateTokenSecret(approvalTokenSecret); err != nil {
			return fmt.Errorf("serve: %w", err)
		}
		governSvc.WithLinkNonces(governRepo)
	}
	approvalNotifiers = append(approvalNotifiers, &slackApprovalNotifier{notify: notifySvc})
	governSvc.WithApprovalNotifier(approvalNotifiers)

	policySvc := policy.NewService(policy.NewPGRepo(pool)).WithAudit(adminAudit)

	// Cost data — snapshots from AWS Cost Explorer + anomaly detection. The
	// worker collects (jobs.CostCollectWorker); serve only reads.
	costdataSvc := costdata.NewService(costdata.NewPGRepo(pool)).WithIdleSource(assetSvc).WithResourceFindings(findingSvc)
	// The security spend rules, evaluated here for the page and MCP with the
	// same thresholds the worker records findings under.
	costSecurity, err := costSecurityThresholds(getenv)
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	costdataSvc.WithSecurityUsage(costdata.NewPGRepo(pool), costSecurity)
	governSvc.WithPolicy(&governPolicyAdapter{svc: policySvc})

	// liveAWS is shared between MCP and chat — both can make real-time cloud
	// calls. The worker makes them: connector roles trust only the worker's
	// identity, so serve asks it over the internal RPC. No RPC, no live reads.
	// Targeting sends each read to the resource's region and refuses one in
	// another account than the connector's (a connector syncs many regions).
	var liveAWS mcp.LiveAWSCaller
	if url := getenv("GRAPH_RPC_URL"); url != "" {
		liveAWS = mcp.NewLiveAWSTargeting(mcp.NewLiveAWSRPCClient(url, getenv("GRAPH_RPC_SECRET")), assetSvc, connectorSvc)
	}

	// Live cloud reads (MCP and chat) are limited to LIVE_CLOUD_TOOLS_ROLE
	// (default admin) and every call is written to audit_events.
	liveRole := auth.RoleAdmin
	if v := getenv("LIVE_CLOUD_TOOLS_ROLE"); v != "" {
		if liveRole = auth.Role(v); !liveRole.Valid() {
			return fmt.Errorf("serve: LIVE_CLOUD_TOOLS_ROLE must be admin, analyst or viewer, got %q", v)
		}
	}
	liveAudit := executor.NewCHAuditRepo(ch)

	graphStats := graphStatsSource(engineRepo)
	overviewSvc := overview.NewService(overview.Sources{
		Findings:     findingSvc,
		Graph:        graphStats,
		Connectors:   connectorSvc,
		Drift:        driftSource,
		Suppressions: suppressSvc,
	})

	var chatHandler *chat.Handler
	var chatSvc *chat.Service
	if llmClient != nil {
		chatLimits, err := chatLimitsFromEnv(getenv)
		if err != nil {
			return fmt.Errorf("serve: %w", err)
		}
		chatSvc = chat.NewService(llmUsage.Client(llmClient, llmusage.PurposeChat), findingSvc, assetSvc, complianceSvc).
			WithLimits(chatLimits).
			WithInvestigation(alertCtxSvc, assetCtxSvc).
			WithAssetSearch(assetSvc).
			WithFindingContext(findingCtxSvc).
			WithFindingAnnotator(assetCtxSvc).
			WithOverview(overviewSvc)
		// Graph: run Cypher queries against the graph engine.
		if cypherRunner != nil {
			chatSvc = chatSvc.WithCypher(chatCypherAdapter{cypherRunner})
		}
		// Live cloud: fall back to real-time AWS/cloud APIs when graph is inconclusive.
		chatSvc = chatSvc.WithLiveCaller(liveAWS).
			WithConnectors(chatConnectorAdapter{connectorSvc}).
			WithLiveRole(liveRole).WithAudit(liveAudit)
		chatHandler = chat.NewHandler(chatSvc)
	}

	governHandler := govern.NewHandler(governSvc)
	if approvalTokenSecret != "" {
		governHandler.WithTokenSecret(approvalTokenSecret)
	}

	addr := envOr(getenv, "ADDR", ":8080")
	security, err := securityConfigFromEnv(ctx, getenv, addr, bypassAuth)
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	driftAnalyses, err := newDriftReader(getenv, pool)
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	// 120 a minute per key (bursting 240) before the body is read; 60 an hour per key and asset (bursting 10).
	pkgInvSvc := pkginv.NewService(pkginv.NewPGRepo(pool), assetSvc, connectorSvc, forget.NewPGRepo(pool),
		adminAudit, auth.NewKeyedLimiter(120, 240), auth.NewKeyedLimiter(1, 10), feeds.AdvisorySources)
	runtimeEventSvc, err := runtimeEventService(getenv, runtimeEventRepo, runtimeExpectRepo, assetSvc, adminAudit, findingSvc, enqueuer)
	if err != nil {
		return fmt.Errorf("serve: %w", err)
	}
	runtimeExpectSvc := runtimeevent.NewExpectService(runtimeExpectRepo, assetSvc, runtimeEventRepo, adminAudit)
	diskScanSvc := serveDiskScan(pool)
	codeFixSvc := codeFixService(codeFixDeps{
		Pool: pool, Assets: assetSvc, Findings: findingSvc, Knowledge: noteSvc, Proposals: agentWorkSvc, Approvers: authRepo,
		Connectors: connectorSvc, SyncInterval: parseDuration(getenv("SYNC_INTERVAL")), TagKeys: ownerTagKeys(getenv),
	})
	respondHandler := respond.NewHandler(respond.NewCHRepo(ch), findingSvc).
		WithRemediationGuide(respond.RemediationGuideFunc(remediationGuide)).
		WithCurrentPlans(reasonCacheSvc) // a trail row offers an approval only while it is the pending plan
	intelSvc := intel.NewService(intel.NewPGRepo(pool), intel.NewCHRepo(ch), llmUsage.Client(llmClient, llmusage.PurposeCTTriage)).WithScanEnabled(feeds.DomainMonitor).
		WithNotifier(notifySvc)
	beliefSvc := belief.NewService(belief.NewCHRepo(ch)).WithFindings(findingSvc)
	// Whether a package, or a repository's SBOM packages, were checked against
	// advisories yet: the same reader for the asset page, get_asset_context and
	// investigate_resource's summary.
	advisoryChecks := osv.NewCheckReader(sqlcgen.New(pool), assetSvc)
	assetCtxSvc.WithAdvisoryChecks(advisoryChecks)
	exploreHandler := func() *explore.Handler {
		h := explore.NewHandler(exploreSvc, cypherRunner)
		qs := make([]explore.NamedQueryEntry, len(graphstore.NamedQueries))
		for i, q := range graphstore.NamedQueries {
			qs[i] = explore.NamedQueryEntry{Name: q.Name, Query: q.Query, Params: q.Params, Inventory: q.Inventory, GoWalk: q.GoWalk}
		}
		return h.WithNamedQueries(qs).WithNodeStats(graphStats).WithExamples(graphstore.AgentExamples()).WithInventoryCounts(assetSvc)
	}()
	// The graph's internet reach beside exposure_tier on the single-asset read.
	// Its failed calls are not enrich fallbacks, so they are not counted there.
	assetReach := serveReachReader(getenv)
	mcpHandler := mcp.NewHandler(assetSvc, findingSvc, findingCtxSvc, complianceSvc, exploreSvc, cypherRunner, graphStats, suppressSvc, liveAWS, connectorSvc, executorSvc).
		WithOwnerTagKeys(ownerTagKeys(getenv)).WithLiveRole(liveRole).WithAudit(liveAudit).WithAlertContext(alertCtxSvc).
		WithResourceResolver(alertCtxSvc, assetCtxSvc).WithFindingAnnotator(assetCtxSvc).WithNotes(noteSvc).WithKnowledge(noteSvc).WithProposals(noteSvc).WithGaps(knowledgeGaps).WithRuntimeExpected(runtimeExpectSvc).
		WithDriftAnalysis(driftAnalyses).WithPackageInventory(pkgInvSvc).WithEstateOverview(overviewSvc).WithFindingSummary(findingSvc).WithAssetSummary(assetSvc).WithQueueClusters(governSvc).
		WithResourceRefresh(enqueuer, assetSvc, connectorSvc, auth.NewKeyedLimiter(1, 2)).
		WithDiskScan(diskScanSvc, diskScanStamps{assets: assetSvc, scans: diskScanSvc}).WithGraphExamples(graphstore.AgentExamples()).
		WithAgentWork(agentWorkSvc, executorSvc).WithDecisionExecution(executorSvc).WithCodeFix(codeFixSvc, agentWorkSvc).WithPrecedents(codeFixSvc).WithLocations(assetSvc).WithAssetDetail(assetSvc, assetRisk).WithWorkloadReach(assetctx.NewWorkloadReach(assetSvc)).WithAssetPackageRisk(httpsrv.AssetPackageRisk(packageRollupSvc)).WithAssetAdvisoryChecks(advisoryChecks).WithAssetPage(assetSvc).WithAssetList(assetList).WithPackageFindings(packageRollupSvc).WithSkills(skillSvc).
		WithIdentitySummary(identitySvc).WithDSPMSummary(cypherRunner).WithCostSummary(costdataSvc, findingSvc, costdataSvc, costdataSvc).WithLLMUsage(llmUsage).
		WithDecisions(respondHandler, governSvc).WithDriftEvents(driftSource).WithDriftView(driftView).WithSuppressionList(suppressSvc).
		WithFindingClusters(findingSvc).WithBeliefs(beliefSvc).WithSavedQueries(savedQuerySvc).WithPolicy(policySvc).WithOwnershipSettings(ownerCfgSvc).WithIntel(intelSvc).WithNoteReads(noteSvc).
		WithKEVAdditions(kevSvc).WithQueryHealth(exploreHandler).WithConnectorDetails(connectorSvc).WithAssetFacets(assetList).
		WithClusterCoverage(assetSvc).WithAssetInternetReach(assetReach)
	if chatSvc != nil {
		chatSvc.WithTriageReader(mcpHandler)
	}
	correctnessSvc := correctnessService(pool, probeFindingContext(findingSvc, findingRead, reasonCacheSvc, signalRepo, assetSvc, suppressSvc, noteSvc), assetSvc, beliefSvc, connectorSvc).
		WithProposals(agentWorkSvc).WithLimiters(auth.NewKeyedLimiter(correctnessReportsPerMinute, correctnessReportsBurst),
		auth.NewKeyedLimiter(correctnessRechecksPerMinute, correctnessRechecksBurst))
	mcpHandler.WithCostSecurityAnomalies(costdataSvc).WithCorrectness(correctnessSvc)
	// A credential's tool limit may name only the tools MCP serves, and a skill may need only those.
	skillSvc.WithKnownTools(mcpHandler.IsTool)
	apiKeySvc.WithKnownTools(mcpHandler.IsTool)
	agentSvc.WithKnownTools(mcpHandler.IsTool)
	if mcpAuthSvc != nil {
		mcpAuthSvc.WithKnownTools(mcpHandler.IsTool)
	}
	srv := httpsrv.New(addr, httpsrv.Handlers{
		Security: security,
		Auth:     authHandler,
		Asset: asset.NewHandler(assetSvc, assetRisk).WithOwnerTagKeys(ownerTagKeys(getenv)).WithPackageRisk(httpsrv.AssetPackageRisk(packageRollupSvc)).WithAdvisoryChecks(advisoryChecks).
			WithWorkloadReach(assetctx.NewWorkloadReach(assetSvc)).WithLister(assetList).WithInternetReach(assetReach),
		Connector: connector.NewHandler(connectorSvc, enqueuer).WithActor(func(ctx context.Context) string {
			if u, ok := auth.UserFromContext(ctx); ok {
				return u.ID
			}
			return ""
		}),
		Finding:         finding.NewHandler(findingSvc, suppressSvc).WithQueueClusters(governSvc),
		PackageFindings: finding.NewPackageRollupHandler(packageRollupSvc),
		FindingCtx:      findingctx.NewHandler(findingCtxSvc),
		Belief:          belief.NewHandler(beliefSvc),
		Suppress:        suppress.NewHandler(suppressSvc),
		Note:            note.NewHandler(noteSvc),
		Skill:           skill.NewHandler(skillSvc),
		Respond:         respondHandler,
		Refine:          respond.NewRefineHandler(respond.NewCHRepo(ch), findingSvc, llmUsage.Client(llmClient, llmusage.PurposeRefine)),
		Compliance:      compliance.NewHandler(complianceSvc),
		Govern:          governHandler,
		MCP:             mcpHandler,
		AgentWork:       agentwork.NewHandler(agentWorkSvc),
		CodeFix:         codefix.NewHandler(codeFixSvc),
		Correctness:     correctness.NewHandler(correctnessSvc),
		DriftAnalysis:   driftanalysis.NewHandler(driftAnalyses),
		PkgInv:          pkginv.NewHandler(pkgInvSvc),
		// 30 plans a minute per key, bursting 5, charged before the body is read.
		IaCPlan:       iacplan.NewHandler(iacplan.NewService(adminAudit, auth.NewKeyedLimiter(30, 5))),
		RuntimeEvents: runtimeevent.NewHandler(runtimeEventSvc, runtimeEventReader.WithImpact(assetCtxSvc)).WithExpectations(runtimeExpectSvc),
		DiskScan:      newDiskScanHandler(diskScanSvc, connectorSvc, assetSvc),
		AlertCtx:      alertctx.NewHandler(alertCtxSvc),
		Explore:       exploreHandler,
		ChangeWebhook: webhook.NewChangeHandler(connectorSvc, enqueuer),
		Webhook:       webhook.NewHandler(connectorSvc, enqueuer),
		Executor:      executor.NewHandler(executorSvc),
		Policy:        policy.NewHandler(policySvc),
		APIKey:        apikey.NewHandler(apiKeySvc),
		AgentIdentity: agentIdentityHandler,
		MCPAuth:       mcpAuthHandler,
		Chat:          chatHandler,
		CostData:      costdata.NewHandler(costdataSvc),
		CostSecurity:  costdata.NewSecurityHandler(costdataSvc),
		DriftData:     asset.NewDriftHandler(driftSource, driftView).WithActor(auth.SessionActor),
		Intel:         intel.NewHandler(intelSvc),
		Alert:         notify.NewHandler(notifySvc),
		Identity:      identity.NewHandler(identitySvc),
		SavedQuery:    savedquery.NewHandler(savedQuerySvc),
		LLMUsage:      llmusage.NewHandler(llmUsage),
		OwnerConfig:   ownerconfig.NewHandler(ownerCfgSvc),
		KEV:           kevwatch.NewHandler(kevSvc),
		// Readiness: DB reachable. (Graph readiness is deliberately excluded — the
		// serve pod stays ready and falls back to ClickHouse BFS when the graph engine is down.)
		Ready: ready.Check,
	})

	errCh := make(chan error, 1)
	go func() {
		defer func() {
			if rec := recover(); rec != nil {
				log.FromContext(ctx).Error().Any("panic", rec).Msg("serve goroutine panicked")
				errCh <- fmt.Errorf("serve: panic: %v", rec)
			}
		}()
		log.FromContext(ctx).Info().Str("addr", srv.Addr).Msg("graph serving")
		errCh <- srv.ListenAndServe()
	}()

	select {
	case err := <-errCh:
		return fmt.Errorf("serve: %w", err)
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("serve: shutdown: %w", err)
		}
		return nil
	}
}
